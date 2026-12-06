package emass_test

import (
	"context"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAPI stands in for the eMASS client. The adapter speaks to this narrow
// interface rather than to a generated client, so a change to the generated
// surface lands in one wrapper instead of across the adapter.
type fakeAPI struct {
	testResults []emass.TestResult
	poams       []emass.Poam
	artifacts   []emass.Artifact

	sentTestResults  []emass.TestResult
	sentPoams        []emass.Poam
	updatedPoams     []emass.Poam
	sentArtifacts    []emass.Artifact
	updatedArtifacts []emass.Artifact
	artifactBytes    [][]byte
	writeErr         error
	// updateErr fails only the update leg, so a test can see what happens to the
	// outcomes of creates eMASS already accepted.
	updateErr error
	// rejectKey makes eMASS reject one entity of a batch, which it reports per
	// object rather than failing the request.
	rejectKey map[string]error
	// rejectIndex rejects the nth entity of a batch, for responses that carry no
	// key and can only be matched by order.
	rejectIndex map[int]error
	// dropOutcomes omits the last n outcomes, modelling a target that reports on
	// fewer entities than it was sent.
	dropOutcomes int
}

// trim drops the last dropOutcomes entries, so a test can model a response that
// does not account for everything submitted.
func (f *fakeAPI) trim(out []emass.ObjectOutcome) []emass.ObjectOutcome {
	if f.dropOutcomes <= 0 || f.dropOutcomes > len(out) {
		return out
	}
	return out[:len(out)-f.dropOutcomes]
}

func (f *fakeAPI) GetTestResults(context.Context, string) ([]emass.TestResult, error) {
	return f.testResults, nil
}
func (f *fakeAPI) GetPoams(context.Context, string) ([]emass.Poam, error) { return f.poams, nil }
func (f *fakeAPI) GetArtifacts(context.Context, string) ([]emass.Artifact, error) {
	return f.artifacts, nil
}

// The write side records what the adapter sent, so a test asserts on the request
// rather than on the adapter's own idea of it.
// AddTestResults returns outcomes carrying NO key, which is what eMASS does: its
// response echoes only cci, success and errors, so the adapter can match them to
// submitted entities by position alone.
func (f *fakeAPI) AddTestResults(_ context.Context, _ string, r []emass.TestResult) ([]emass.ObjectOutcome, error) {
	f.sentTestResults = append(f.sentTestResults, r...)
	out := make([]emass.ObjectOutcome, 0, len(r))
	for i := range r {
		outcome := emass.ObjectOutcome{}
		if err, bad := f.rejectIndex[i]; bad {
			outcome.Err = err
		}
		out = append(out, outcome)
	}
	return f.trim(out), f.writeErr
}

func (f *fakeAPI) AddPoams(_ context.Context, _ string, p []emass.Poam) ([]emass.ObjectOutcome, error) {
	f.sentPoams = append(f.sentPoams, p...)
	out := f.outcomesFor(len(p), func(i int) string { return p[i].ExternalUID })
	for i := range out {
		out[i].PoamID = 900 + int64(i)
	}
	return f.trim(out), f.writeErr
}

func (f *fakeAPI) UpdatePoams(_ context.Context, _ string, p []emass.Poam) ([]emass.ObjectOutcome, error) {
	f.updatedPoams = append(f.updatedPoams, p...)
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	return f.outcomesFor(len(p), func(i int) string { return p[i].ExternalUID }), f.writeErr
}

func (f *fakeAPI) AddArtifact(_ context.Context, _ string, a emass.Artifact, content []byte) (emass.ObjectOutcome, error) {
	// Refused before recording, so sentArtifacts holds only what eMASS accepted
	// — which is what a partial-failure receipt has to agree with.
	if err, refused := f.rejectKey[a.Filename]; refused {
		return emass.ObjectOutcome{}, err
	}
	f.sentArtifacts = append(f.sentArtifacts, a)
	f.artifactBytes = append(f.artifactBytes, content)
	return emass.ObjectOutcome{Key: a.Filename}, f.writeErr
}

func (f *fakeAPI) UpdateArtifact(_ context.Context, _ string, a emass.Artifact) (emass.ObjectOutcome, error) {
	f.updatedArtifacts = append(f.updatedArtifacts, a)
	return emass.ObjectOutcome{Key: a.Filename}, f.writeErr
}

func (f *fakeAPI) outcomesFor(n int, key func(int) string) []emass.ObjectOutcome {
	out := make([]emass.ObjectOutcome, 0, n)
	for i := range n {
		outcome := emass.ObjectOutcome{Key: key(i)}
		if err, bad := f.rejectKey[outcome.Key]; bad {
			outcome.Err = err
		}
		out = append(out, outcome)
	}
	return out
}

// The crosswalk states each entity's natural key, and the adapter must derive
// exactly those: a test result is control acronym plus assessment procedure, a
// milestone is its parent POA&M plus description, an artifact is its filename,
// and a POA&M is keyed by the externalUid we wrote — eMASS's own field "for use
// with associating POA&Ms" — because the POA&M has no natural key of its own.
func TestEmassTarget_ReadReturnsEntitiesKeyedAsTheCrosswalkStates(t *testing.T) {
	api := &fakeAPI{
		testResults: []emass.TestResult{
			{Control: "AC-1", AssessmentProcedure: "AC-1.1", ComplianceStatus: "Compliant", Description: "verified"},
		},
		poams: []emass.Poam{
			{PoamID: 77, ExternalUID: "RHEL-08-010010", Status: "Ongoing", VulnerabilityDescription: "finding"},
		},
		artifacts: []emass.Artifact{
			{Filename: "scan.json", Type: "Scan Result", Category: "Evidence"},
		},
	}

	entities, err := emass.New(api, packageFS()).Read(context.Background(), "36")
	require.NoError(t, err)

	byKind := map[push.EntityKind][]push.Entity{}
	for _, e := range entities {
		byKind[e.Kind] = append(byKind[e.Kind], e)
	}

	require.Len(t, byKind[push.KindTestResult], 1)
	assert.Equal(t, "AC-1/AC-1.1", byKind[push.KindTestResult][0].Key,
		"control acronym plus assessment procedure")

	require.Len(t, byKind[push.KindPOAM], 1)
	assert.Equal(t, "RHEL-08-010010", byKind[push.KindPOAM][0].Key,
		"the externalUid we wrote is the only handle on a POA&M")
	assert.Equal(t, "77", byKind[push.KindPOAM][0].ID)

	require.Len(t, byKind[push.KindArtifact], 1)
	assert.Equal(t, "scan.json", byKind[push.KindArtifact][0].Key, "filename")
}

// A POA&M eMASS already held carries no externalUid, so it cannot be correlated
// to anything in the package. It must still come back with its id, because
// Reconcile reports it in Plan.Unmatchable so an operator sees it before
// confirming — but it must not be keyed as if it were ours, or a push would
// silently update someone else's record.
func TestEmassTarget_ReadMarksUncorrelatablePoams(t *testing.T) {
	api := &fakeAPI{poams: []emass.Poam{
		{PoamID: 12, ExternalUID: "", Status: "Ongoing", VulnerabilityDescription: "pre-existing"},
	}}

	entities, err := emass.New(api, packageFS()).Read(context.Background(), "36")
	require.NoError(t, err)
	require.Len(t, entities, 1)

	assert.Empty(t, entities[0].Key, "no externalUid means no key this push can match")
	assert.Equal(t, "12", entities[0].ID, "but the id is kept so the plan can name it")
}
