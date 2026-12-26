package emass

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"sort"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
)

// Write sends one entity. Only artifacts take this path: eMASS accepts the
// others several per request, so they go through WriteBatch.
func (t *Target) Write(ctx context.Context, step push.Step) (push.WriteResult, error) {
	if err := ValidateStep(step); err != nil {
		return push.WriteResult{}, err
	}
	if step.Entity.Kind != push.KindArtifact {
		return push.WriteResult{}, fmt.Errorf(
			"a %s goes to eMASS in a batch, not one at a time; use WriteBatch", step.Entity.Kind)
	}
	if err := t.resolve(ctx, t.systemID(step)); err != nil {
		return push.WriteResult{}, err
	}

	artifact, err := artifactFrom(step.Entity.Content)
	if err != nil {
		return push.WriteResult{}, err
	}

	// A POST carries the file; the specification directs a PUT for anything
	// other than the file itself, so an update sends metadata only.
	if step.Action == push.ActionUpdate {
		if _, err := t.api.UpdateArtifact(ctx, t.systemID(step), artifact); err != nil {
			return push.WriteResult{}, fmt.Errorf("updating artifact %q: %w", artifact.Filename, err)
		}
		return push.WriteResult{RemoteState: step.Entity.Content}, nil
	}

	content, err := fs.ReadFile(t.files, path.Clean(artifact.Filename))
	if err != nil {
		return push.WriteResult{}, fmt.Errorf(
			"reading %q to upload as an artifact: %w", artifact.Filename, err)
	}
	if _, err := t.api.AddArtifact(ctx, t.systemID(step), artifact, content); err != nil {
		return push.WriteResult{}, fmt.Errorf("uploading artifact %q: %w", artifact.Filename, err)
	}
	return push.WriteResult{RemoteState: step.Entity.Content}, nil
}

// WriteBatch sends every step of one kind in a single request, which ADR-0026
// Decision 4 requires where eMASS offers it. eMASS reports an outcome per
// object, so one rejected entity leaves the rest of the batch's outcomes intact.
func (t *Target) WriteBatch(ctx context.Context, kind push.EntityKind, steps []push.Step) ([]push.BatchOutcome, error) {
	// Pre-flight before anything is sent: nothing on the eMASS side would
	// reject a malformed body, so a bad one must not leave here.
	for _, step := range steps {
		if err := ValidateStep(step); err != nil {
			return nil, err
		}
	}
	if err := t.resolve(ctx, t.systemID(steps...)); err != nil {
		return nil, err
	}

	switch kind {
	case push.KindTestResult:
		return t.writeTestResults(ctx, steps)
	case push.KindPOAM:
		return t.writePoams(ctx, steps)
	case push.KindArtifact:
		// eMASS takes one file per request, but Execute prefers a BatchWriter
		// whenever the target implements one — so refusing here would leave
		// artifacts unwritable rather than written singly.
		return t.writeArtifactsSingly(ctx, steps)
	case push.KindMilestone:
		return nil, fmt.Errorf(
			"a milestone is carried inside its POA&M's body, so it is never written on its own")
	default:
		return nil, fmt.Errorf("no eMASS operation writes a %s", kind)
	}
}

// writeTestResults posts the batch. There is no update operation: eMASS
// accumulates results, which its latestOnly read parameter is evidence of, so an
// update action appends another result rather than replacing one.
func (t *Target) writeTestResults(ctx context.Context, steps []push.Step) ([]push.BatchOutcome, error) {
	results := make([]TestResult, 0, len(steps))
	for _, step := range steps {
		results = append(results, testResultFrom(step.Entity.Content))
	}

	outcomes, err := t.api.AddTestResults(ctx, t.systemID(steps...), results)
	if err != nil {
		return nil, fmt.Errorf("writing %d test results: %w", len(results), err)
	}
	return matchByPosition(steps, outcomes)
}

// writePoams splits the batch by action: a create goes to the add operation and
// takes the id eMASS assigns, an update to the update operation and carries the
// ids the previous push's receipt recorded.
func (t *Target) writePoams(ctx context.Context, steps []push.Step) ([]push.BatchOutcome, error) {
	var creates, updates []push.Step
	for _, step := range steps {
		if step.Action == push.ActionUpdate {
			updates = append(updates, step)
			continue
		}
		creates = append(creates, step)
	}

	// Both groups' bodies are built before either is sent. An update whose ids
	// the read did not supply would otherwise fail after the creates had already
	// landed, and the error discarded their outcomes — recording writes that
	// happened as failures.
	createBodies := t.poamBodies(creates)
	updateBodies, err := t.poamBodiesWithIDs(updates)
	if err != nil {
		return nil, err
	}

	var all []push.BatchOutcome
	for _, group := range []struct {
		steps []push.Step
		poams []Poam
		send  func(context.Context, string, []Poam) ([]ObjectOutcome, error)
		verb  string
	}{
		{creates, createBodies, t.api.AddPoams, "creating"},
		{updates, updateBodies, t.api.UpdatePoams, "updating"},
	} {
		if len(group.steps) == 0 {
			continue
		}
		outcomes, err := group.send(ctx, t.systemID(group.steps...), group.poams)
		if err != nil {
			// The outcomes already collected go back with the error, so a group
			// that landed is still reported as landed. This group's own steps are
			// failures rather than unattempted: the request went out, and a
			// request that errors may still have applied part of itself.
			wrapped := fmt.Errorf("%s %d POA&M items: %w", group.verb, len(group.poams), err)
			for _, attempted := range group.steps {
				all = append(all, push.BatchOutcome{Key: attempted.Entity.Key, Err: wrapped})
			}
			return all, wrapped
		}
		all = append(all, matchOutcomes(group.steps, outcomes)...)
	}
	return all, nil
}

// poamBodies builds the write bodies for a create group, which need nothing the
// target holds.
func (t *Target) poamBodies(steps []push.Step) []Poam {
	poams := make([]Poam, 0, len(steps))
	for _, step := range steps {
		poams = append(poams, poamFrom(step.Entity.Content))
	}
	return poams
}

// poamBodiesWithIDs builds an update group's bodies, taking the ids eMASS
// requires from the read. A missing one fails here, before anything is sent.
func (t *Target) poamBodiesWithIDs(steps []push.Step) ([]Poam, error) {
	poams := make([]Poam, 0, len(steps))
	for _, step := range steps {
		poam := poamFrom(step.Entity.Content)
		ids, known := t.ids[poam.ExternalUID]
		if !known {
			return nil, fmt.Errorf(
				"updating POA&M %q needs the poamId and displayPoamId eMASS requires, which come from reading the target first",
				poam.ExternalUID)
		}
		poam.PoamID, poam.DisplayPoamID = ids.PoamID, ids.DisplayPoamID
		poam.Milestones = reconcileMilestones(poam.Milestones, ids.Milestones)
		poams = append(poams, poam)
	}
	return poams, nil
}

// matchByPosition pairs a test-result batch's outcomes to its steps by order,
// because nothing else can: the POST response echoes only cci, success and
// errors — neither the assessment procedure nor the control the natural key is
// built from. Order is the only correspondence available, and the specification
// does not state that it holds.
//
// So the length is checked first and a mismatch refuses to attribute anything.
// Guessing would put one entity's failure against another's name in the audit
// record, which is worse than reporting that we cannot tell. Whether eMASS
// really preserves order is on the live campaign's list.
func matchByPosition(steps []push.Step, outcomes []ObjectOutcome) ([]push.BatchOutcome, error) {
	if len(outcomes) != len(steps) {
		return nil, fmt.Errorf(
			"eMASS returned %d outcomes for %d test results; its response carries no key to match them by, so none can be attributed",
			len(outcomes), len(steps))
	}

	matched := make([]push.BatchOutcome, 0, len(steps))
	for i, step := range steps {
		outcome := push.BatchOutcome{Key: step.Entity.Key, Err: outcomes[i].Err}
		if outcome.Err == nil {
			outcome.Result = push.WriteResult{RemoteState: step.Entity.Content}
		}
		matched = append(matched, outcome)
	}
	return matched, nil
}

// matchOutcomes pairs eMASS's per-object results back to the steps by natural
// key, which works where the response echoes externalUid. An entity eMASS
// reported nothing for is a failure we can see rather than one that looks
// unattempted.
func matchOutcomes(steps []push.Step, outcomes []ObjectOutcome) []push.BatchOutcome {
	byKey := make(map[string]ObjectOutcome, len(outcomes))
	for _, outcome := range outcomes {
		byKey[outcome.Key] = outcome
	}

	matched := make([]push.BatchOutcome, 0, len(steps))
	for _, step := range steps {
		outcome, reported := byKey[step.Entity.Key]
		switch {
		case !reported:
			matched = append(matched, push.BatchOutcome{
				Key: step.Entity.Key,
				Err: fmt.Errorf("eMASS reported no outcome for %s %q", step.Entity.Kind, step.Entity.Key),
			})
		case outcome.Err != nil:
			matched = append(matched, push.BatchOutcome{Key: step.Entity.Key, Err: outcome.Err})
		default:
			matched = append(matched, push.BatchOutcome{
				Key: step.Entity.Key,
				Result: push.WriteResult{
					RemoteID:    assignedID(outcome),
					RemoteState: step.Entity.Content,
				},
			})
		}
	}
	return matched
}

func assignedID(o ObjectOutcome) string {
	switch {
	case o.PoamID != 0:
		return fmt.Sprintf("%d", o.PoamID)
	case o.MilestoneID != 0:
		return fmt.Sprintf("%d", o.MilestoneID)
	default:
		return ""
	}
}

// reconcileMilestones prepares the milestones array of a POA&M update.
//
// The package's list is the desired state, and isActive is how eMASS converges
// to it: each milestone we carry goes with isActive true, and each one the
// target holds that we no longer carry goes with isActive false, the documented
// way to remove it. Without the second half a milestone could never be retired,
// and without the first a re-push would duplicate every one.
//
// A retired entry echoes the date the target holds for it: the field is required
// inside MilestonesRequiredPut's items, so sending a zero would record 1970.
func reconcileMilestones(desired []Milestone, remote map[string]int64) []Milestone {
	keep, drop := true, false
	out := make([]Milestone, 0, len(desired)+len(remote))
	carried := make(map[string]bool, len(desired))

	for _, m := range desired {
		carried[m.Description] = true
		m.IsActive = &keep
		out = append(out, m)
	}

	// Sorted, because iterating the remote map would otherwise leak its order
	// into the request body and make two identical pushes differ.
	retire := make([]string, 0, len(remote))
	for description := range remote {
		if !carried[description] {
			retire = append(retire, description)
		}
	}
	sort.Strings(retire)
	for _, description := range retire {
		out = append(out, Milestone{
			Description:             description,
			ScheduledCompletionDate: remote[description],
			IsActive:                &drop,
		})
	}
	return out
}

// writeArtifactsSingly sends each artifact on its own request, because eMASS
// takes one file per call. It stops at the first failure and reports an outcome
// for EVERY step — what landed, what failed, and what was never attempted — so
// the receipt records what is actually in eMASS rather than failing the batch
// wholesale. A re-push reads that receipt.
func (t *Target) writeArtifactsSingly(ctx context.Context, steps []push.Step) ([]push.BatchOutcome, error) {
	outcomes := make([]push.BatchOutcome, 0, len(steps))
	for i, step := range steps {
		result, err := t.Write(ctx, step)
		if err != nil {
			outcomes = append(outcomes, push.BatchOutcome{Key: step.Entity.Key, Err: err})
			for _, untried := range steps[i+1:] {
				outcomes = append(outcomes, push.BatchOutcome{Key: untried.Entity.Key, NotAttempted: true})
			}
			return outcomes, err
		}
		outcomes = append(outcomes, push.BatchOutcome{Key: step.Entity.Key, Result: result})
	}
	return outcomes, nil
}
