package emass_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var preparedAtForTest = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

// poamEntity reads a POA&M carrying the given milestones back through the
// adapter, so the entity under comparison is the one Read actually produces
// rather than one the test assembled.
func poamEntity(t *testing.T, ms []emass.Milestone) push.Entity {
	t.Helper()
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID: 77, ExternalUID: "RHEL-08-010010", Status: "Ongoing",
		VulnerabilityDescription: "finding", Milestones: ms,
	}}}
	entities, err := emass.New(api, packageFS()).Read(context.Background(), "36")
	require.NoError(t, err)
	require.Len(t, entities, 1)
	return entities[0]
}

// Milestones ride inside the POA&M body rather than being their own entity.
// Both PoamRequestPostBody and PoamRequestPutBody compose the milestones array,
// while the standalone endpoint needs a {poamId} in its path — which a POA&M
// being created in this same push does not have yet, an ordering the plan
// cannot express. So the POA&M carries them and the endpoint goes unused.
func TestEmassTarget_ReadFoldsMilestonesIntoThePoam(t *testing.T) {
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID:                   77,
		ExternalUID:              "RHEL-08-010010",
		Status:                   "Ongoing",
		VulnerabilityDescription: "finding",
		Milestones: []emass.Milestone{
			{MilestoneID: 5, Description: "patch the host", ScheduledCompletionDate: 1764547200},
			{MilestoneID: 6, Description: "verify", ScheduledCompletionDate: 1767139200},
		},
	}}}

	entities, err := emass.New(api, packageFS()).Read(context.Background(), "36")
	require.NoError(t, err)

	require.Len(t, entities, 1, "one POA&M entity, not one plus two milestones")
	assert.Equal(t, push.KindPOAM, entities[0].Kind)

	milestones, ok := entities[0].Content["milestones"].([]any)
	require.True(t, ok, "the milestones are part of what content equality compares")
	assert.Len(t, milestones, 2)
}

// A milestone change therefore shows up as a POA&M difference, which is what
// makes the whole item re-push through the PUT that carries isActive.
func TestEmassTarget_AMilestoneChangeMakesThePoamDiffer(t *testing.T) {
	remote := poamEntity(t, []emass.Milestone{{Description: "patch the host", ScheduledCompletionDate: 1764547200}})
	desired := poamEntity(t, []emass.Milestone{{Description: "patch the host", ScheduledCompletionDate: 1767139200}})

	plan, err := push.Reconcile(
		push.Desired{PreparedAt: preparedAtForTest, Entities: []push.Entity{desired}},
		[]push.Entity{remote}, push.Policy{})
	require.NoError(t, err)
	assert.Equal(t, push.ActionUpdate, plan.Steps[0].Action,
		"a rescheduled milestone must not look like an unchanged POA&M")
}

func TestEmassTarget_IdenticalMilestonesLeaveThePoamUnchanged(t *testing.T) {
	ms := []emass.Milestone{{Description: "patch the host", ScheduledCompletionDate: 1764547200}}
	plan, err := push.Reconcile(
		push.Desired{PreparedAt: preparedAtForTest, Entities: []push.Entity{poamEntity(t, ms)}},
		[]push.Entity{poamEntity(t, ms)}, push.Policy{})
	require.NoError(t, err)
	assert.Equal(t, push.ActionSkipUnchanged, plan.Steps[0].Action)
}

// A milestone's own required fields still have to be enforced; they are now
// checked inside the POA&M body rather than on a separate entity.
func TestValidate_EmbeddedMilestonesAreChecked(t *testing.T) {
	t.Run("a milestone missing its description is rejected", func(t *testing.T) {
		content := validPoam()
		content["milestones"] = []any{map[string]any{"scheduledCompletionDate": int64(1764547200)}}

		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "description")
		assert.Contains(t, err.Error(), "milestone")
	})

	// isActive is no longer the validator's business: the adapter sets it, since
	// the comparison content deliberately omits it. The guarantee is asserted
	// where it now lives, in TestWriteBatch_UpdateSetsIsActiveToConverge below.

	t.Run("a milestone description over its limit is rejected", func(t *testing.T) {
		content := validPoam()
		content["milestones"] = []any{map[string]any{
			"description":             strings.Repeat("x", 2001),
			"scheduledCompletionDate": int64(1764547200),
		}}
		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "2000")
	})

	t.Run("a well-formed create passes", func(t *testing.T) {
		content := validPoam()
		content["milestones"] = []any{map[string]any{
			"description": "patch the host", "scheduledCompletionDate": int64(1764547200),
		}}
		assert.NoError(t, emass.ValidateStep(stepFor(push.KindPOAM, "k", content)))
	})
}

// A POA&M with no milestones must not carry an empty array in its content, or it
// would differ from one whose array eMASS omitted and update on every push.
func TestEmassTarget_PoamWithoutMilestonesOmitsTheKey(t *testing.T) {
	entity := poamEntity(t, nil)
	_, present := entity.Content["milestones"]
	assert.False(t, present, "an empty milestone list is an absence, not a value")

	plan, err := push.Reconcile(
		push.Desired{PreparedAt: preparedAtForTest, Entities: []push.Entity{poamEntity(t, nil)}},
		[]push.Entity{entity}, push.Policy{})
	require.NoError(t, err)
	assert.Equal(t, push.ActionSkipUnchanged, plan.Steps[0].Action)
}

// isActive is how eMASS converges to the package's milestone list: a milestone
// we carry goes active with the id the target assigned, and one the target holds
// that we no longer carry goes inactive, which is the documented way to remove
// it. Without the first a re-push duplicates; without the second a retired
// milestone could never be dropped.
func TestWriteBatch_UpdateSetsIsActiveToConverge(t *testing.T) {
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID: 77, DisplayPoamID: 42, ExternalUID: "k", Status: "Ongoing",
		Milestones: []emass.Milestone{
			{MilestoneID: 5, Description: "still wanted", ScheduledCompletionDate: 1764547200},
			{MilestoneID: 6, Description: "no longer wanted", ScheduledCompletionDate: 1764547200},
		},
	}}}
	adapter := emass.New(api, packageFS())
	_, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)

	content := validPoam()
	content["externalUid"] = "k"
	content["milestones"] = []any{
		map[string]any{"description": "still wanted", "scheduledCompletionDate": int64(1764547200)},
		map[string]any{"description": "newly added", "scheduledCompletionDate": int64(1767139200)},
	}
	step := stepFor(push.KindPOAM, "k", content)
	step.Action = push.ActionUpdate

	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.NoError(t, err)

	require.Len(t, api.updatedPoams, 1)
	sent := map[string]emass.Milestone{}
	for _, m := range api.updatedPoams[0].Milestones {
		sent[m.Description] = m
	}
	require.Len(t, sent, 3, "the two we carry plus the one being retired")

	require.NotNil(t, sent["still wanted"].IsActive)
	assert.True(t, *sent["still wanted"].IsActive)

	require.NotNil(t, sent["newly added"].IsActive)
	assert.True(t, *sent["newly added"].IsActive)

	require.NotNil(t, sent["no longer wanted"].IsActive)
	assert.False(t, *sent["no longer wanted"].IsActive, "isActive false is how eMASS removes it")

	// No milestone carries an id: MilestonesRequiredPut's items set
	// additionalProperties:false and allow only description,
	// scheduledCompletionDate and isActive, so eMASS matches on the description
	// and an id in the body would be rejected.
	for description, milestone := range sent {
		assert.Zero(t, milestone.MilestoneID, "%s must carry no id", description)
	}
}

// scheduledCompletionDate is required inside MilestonesRequiredPut's items, and
// that schema is one the specification nests correctly, so it is enforced. A
// retired milestone therefore cannot be sent with a zero: it would be recorded
// as 1970 against an item in an authorization package.
func TestWriteBatch_ARetiredMilestoneEchoesTheDateTheTargetHolds(t *testing.T) {
	const heldDate = int64(1764547200)
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID: 77, DisplayPoamID: 42, ExternalUID: "k", Status: "Ongoing",
		Milestones: []emass.Milestone{
			{MilestoneID: 6, Description: "no longer wanted", ScheduledCompletionDate: heldDate},
		},
	}}}
	adapter := emass.New(api, packageFS())
	_, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)

	content := validPoam()
	content["externalUid"] = "k"
	content["milestones"] = []any{map[string]any{
		"description": "something else", "scheduledCompletionDate": int64(1767139200),
	}}
	step := stepFor(push.KindPOAM, "k", content)
	step.Action = push.ActionUpdate

	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.NoError(t, err)

	require.Len(t, api.updatedPoams, 1)
	var retired *emass.Milestone
	for i, m := range api.updatedPoams[0].Milestones {
		if m.Description == "no longer wanted" {
			retired = &api.updatedPoams[0].Milestones[i]
		}
	}
	require.NotNil(t, retired, "the milestone being retired must still be in the body")

	require.NotNil(t, retired.IsActive)
	assert.False(t, *retired.IsActive, "isActive false is how eMASS removes it")
	assert.Equal(t, heldDate, retired.ScheduledCompletionDate,
		"the date the target holds, not a zero that would read as 1970")
}
