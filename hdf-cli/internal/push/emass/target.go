package emass

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
)

// TargetName identifies this target in the receipt and in `hdf push <target>`.
const TargetName = "emass"

// Target implements push.Target and push.BatchWriter against eMASS.
type Target struct {
	api   API
	files fs.FS
	// ids maps a POA&M's externalUid to the identifier pair eMASS requires on an
	// update. They are recorded by Read rather than carried in the comparison
	// content: a POA&M not yet created has neither, so comparing them would make
	// every POA&M differ on every push.
	ids map[string]poamIDs
	// systems holds what resolve read, shared with every bound copy so a push
	// reads its system once however many entry points it passes through.
	systems map[string]System
	// system is the eMASS system id, resolved by the caller from the package's
	// hdf-system identifier before the push begins.
	system string
}

// New returns a Target over an API implementation and the evidence package's
// filesystem, which is where artifact bytes are read from at write time. Those
// bytes are deliberately not in an entity's content: content is what the
// reconciler compares, and a file's bytes have no business in a diff.
func New(api API, files fs.FS) *Target {
	return &Target{api: api, files: files, ids: map[string]poamIDs{}, systems: map[string]System{}}
}

// poamIDs is the identifier pair a POA&M update must carry.
type poamIDs struct {
	PoamID        int64
	DisplayPoamID int64
	// Milestones is what the target currently holds: scheduled date by
	// description, the milestone's natural key. An update needs to know which
	// remote milestones its own list no longer carries, and must echo the date
	// of each one it retires, because that field is required even on a retiral.
	Milestones map[string]int64
}

// ForSystem returns a Target bound to one eMASS system id.
func (t *Target) ForSystem(systemID string) *Target {
	bound := *t
	bound.system = systemID
	return &bound
}

// systemID is the bound system. The steps are accepted so a future per-entity
// system can be threaded without changing every call site.
func (t *Target) systemID(...push.Step) string { return t.system }

// resolve confirms eMASS holds the system before anything is read from or
// written to it. Read and both write paths call it, so the guarantee does not
// depend on a caller reading first. Only a success is remembered.
func (t *Target) resolve(ctx context.Context, systemID string) error {
	if _, done := t.systems[systemID]; done {
		return nil
	}
	system, err := t.api.GetSystem(ctx, systemID)
	switch {
	case errors.Is(err, ErrSystemNotFound):
		return fmt.Errorf("system identifier %q resolves to no eMASS system: %w", systemID, err)
	case err != nil:
		return fmt.Errorf("resolving system identifier %q: %w", systemID, err)
	}
	t.systems[systemID] = system
	return nil
}

// Name implements push.Target.
func (t *Target) Name() string { return TargetName }

// Read assembles the target's current entities. Reads need only an API key, so
// this works for a caller with no write approval, which is what makes a dry run
// available to anyone who can read the system.
func (t *Target) Read(ctx context.Context, systemID string) ([]push.Entity, error) {
	if err := t.resolve(ctx, systemID); err != nil {
		return nil, err
	}
	var entities []push.Entity

	results, err := t.api.GetTestResults(ctx, systemID)
	if err != nil {
		return nil, fmt.Errorf("reading test results: %w", err)
	}
	for _, r := range results {
		entities = append(entities, push.Entity{
			Kind:    push.KindTestResult,
			Key:     TestResultKey(r.Control, r.AssessmentProcedure),
			Content: testResultContent(r),
		})
	}

	poams, err := t.api.GetPoams(ctx, systemID)
	if err != nil {
		return nil, fmt.Errorf("reading POA&M items: %w", err)
	}
	for _, p := range poams {
		if p.ExternalUID != "" {
			remote := make(map[string]int64, len(p.Milestones))
			for _, m := range p.Milestones {
				remote[m.Description] = m.ScheduledCompletionDate
			}
			t.ids[p.ExternalUID] = poamIDs{
				PoamID: p.PoamID, DisplayPoamID: p.DisplayPoamID, Milestones: remote,
			}
		}
		// An empty key is deliberate for a POA&M eMASS already held: it carries
		// no externalUid, so nothing in the package can be matched to it. It is
		// still returned so the plan can name it rather than ignoring it.
		entities = append(entities, push.Entity{
			Kind:      push.KindPOAM,
			Key:       p.ExternalUID,
			ID:        strconv.FormatInt(p.PoamID, 10),
			Content:   poamContent(p),
			CreatedAt: unixOrZero(p.CreatedDate),
		})
	}

	artifacts, err := t.api.GetArtifacts(ctx, systemID)
	if err != nil {
		return nil, fmt.Errorf("reading artifacts: %w", err)
	}
	for _, a := range artifacts {
		entities = append(entities, push.Entity{
			Kind:    push.KindArtifact,
			Key:     a.Filename,
			Content: artifactContent(a),
		})
	}

	return entities, nil
}

// TestResultKey is the crosswalk's natural key for a test result: the control
// acronym and the assessment procedure together.
func TestResultKey(control, assessmentProcedure string) string {
	return control + "/" + assessmentProcedure
}
