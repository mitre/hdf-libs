package emass_test

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"testing/fstest"
	"time"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This drives the whole adapter against a REAL amendments document from the
// shared corpus, not a map written to match the implementation. That difference
// matters: the unit fixtures above were hand-built, and one of them encoded a
// mapping bug — HDF's milestone title instead of its description — which passed
// every unit test and only surfaced when a real document went through.
func realOverrides(t *testing.T) []map[string]any {
	t.Helper()
	var doc struct {
		Overrides []map[string]any `json:"overrides"`
	}
	require.NoError(t, json.Unmarshal(fixtures.Amendments.UC01Fixed, &doc))
	require.NotEmpty(t, doc.Overrides, "the fixture carries no overrides, so this proves nothing")
	return doc.Overrides
}

func TestEndToEnd_RealAmendmentsDocumentThroughTheWholeAdapter(t *testing.T) {
	overrides := realOverrides(t)
	preparedAt := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

	derivedPoams, err := emass.DerivePoams(overrides, operatorInput())
	require.NoError(t, err)
	require.Empty(t, derivedPoams.Unmapped, "the real fixture must derive cleanly")
	require.NotEmpty(t, derivedPoams.Entities, "a poam-type override must derive to a POA&M")
	desired := derivedPoams.Entities

	t.Run("the real document's fields reach the entity", func(t *testing.T) {
		entity := desired[0]
		assert.Equal(t, "CVE-2021-44228", entity.Key, "the requirement id is the handle")
		assert.Equal(t, "Ongoing", entity.Content["status"], "its milestone is pending")
		assert.Contains(t, entity.Content["vulnerabilityDescription"], "Log4j")

		milestones, ok := entity.Content["milestones"].([]any)
		require.True(t, ok, "the real override carries a milestone")
		require.Len(t, milestones, 1)
		first := milestones[0].(map[string]any)
		assert.Contains(t, first["description"], "vendor reports fix",
			"the milestone's description must survive; mapping from title silently lost it")
		assert.NotZero(t, first["scheduledCompletionDate"])
	})

	t.Run("first push creates it and the receipt records what eMASS assigned", func(t *testing.T) {
		api := &fakeAPI{}
		adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")

		remote, err := adapter.Read(context.Background(), "36")
		require.NoError(t, err)
		plan, err := push.Reconcile(push.Desired{PreparedAt: preparedAt, Entities: desired}, remote, push.Policy{})
		require.NoError(t, err)
		require.Len(t, plan.Writes(), 1)
		assert.Equal(t, push.ActionCreate, plan.Steps[0].Action)

		receipt, err := push.Execute(context.Background(), adapter, "36",
			push.PackageRef{Name: "uc-01-fixed", Integrity: "sha256:fixture"}, plan)
		require.NoError(t, err)

		entry := receipt.Lookup(push.KindPOAM, "CVE-2021-44228")
		require.NotNil(t, entry)
		assert.Equal(t, push.OutcomeCreated, entry.Outcome)
		assert.Equal(t, "900", entry.RemoteID, "the id eMASS assigned, which the next push needs")
		assert.Equal(t, "overrides[0]", entry.Source, "traceable back to the document")
		assert.Equal(t, push.ExitSuccess, push.ExitCode(receipt))
		t.Log(dump(t, "plan", plan), dump(t, "receipt", receipt))
	})

	t.Run("re-pushing the same document writes nothing", func(t *testing.T) {
		// The target now holds what the first push left, which is what content
		// equality compares against.
		api := &fakeAPI{poams: poamsHolding(t, desired)}
		adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")

		remote, err := adapter.Read(context.Background(), "36")
		require.NoError(t, err)
		plan, err := push.Reconcile(push.Desired{PreparedAt: preparedAt, Entities: desired}, remote, push.Policy{})
		require.NoError(t, err)

		assert.True(t, plan.NothingToDo(), "a clean re-push must be a no-op")
		receipt, err := push.Execute(context.Background(), adapter, "36", push.PackageRef{Name: "uc-01-fixed"}, plan)
		require.NoError(t, err)
		assert.Empty(t, api.sentPoams)
		assert.Empty(t, api.updatedPoams)
		assert.Equal(t, push.ExitNothingToDo, push.ExitCode(receipt))
		t.Log(dump(t, "receipt", receipt))
	})

	t.Run("a remote edit since the package was prepared leaves the remote alone", func(t *testing.T) {
		held := poamsHolding(t, desired)
		held[0].VulnerabilityDescription = "someone edited this in eMASS"
		held[0].CreatedDate = preparedAt.Add(-48 * time.Hour).Unix() // older, so only layer 1 and 3 apply
		api := &fakeAPI{poams: held}
		adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")

		remote, err := adapter.Read(context.Background(), "36")
		require.NoError(t, err)

		// With a receipt from the first push, layer 3 sees the target no longer
		// carries what that push left.
		prior := push.NewReceipt(push.PackageRef{Name: "uc-01-fixed"}, "emass", "36", push.Plan{})
		prior.Entries = []push.Entry{{
			Kind: push.KindPOAM, Key: "CVE-2021-44228", Outcome: push.OutcomeCreated,
			RemoteID: "900", RemoteState: desired[0].Content,
		}}

		plan, err := push.Reconcile(
			push.Desired{PreparedAt: preparedAt, Entities: desired, Prior: prior}, remote, push.Policy{})
		require.NoError(t, err)
		assert.Equal(t, push.ActionSkipConflicted, plan.Steps[0].Action)
		assert.Contains(t, plan.Steps[0].Reason, "edited on the target")
	})
}

// poamsHolding builds the eMASS state a target would hold after the given
// entities were written, so a re-push compares against a real round trip.
func poamsHolding(t *testing.T, entities []push.Entity) []emass.Poam {
	t.Helper()
	out := make([]emass.Poam, 0, len(entities))
	for i, entity := range entities {
		poam := emass.Poam{
			PoamID:        int64(900 + i),
			DisplayPoamID: int64(900 + i),
			ExternalUID:   entity.Key,
		}
		raw, err := json.Marshal(entity.Content)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, &poam))
		out = append(out, poam)
	}
	return out
}

func dump(t *testing.T, label string, v any) string {
	t.Helper()
	out, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	return "\n" + label + ": " + string(out)
}

// A pre-existing eMASS POA&M, through the whole chain. This is the case the
// adapter exists to not get wrong: the target holds a record nothing in the
// package can be matched to, and the push must name it rather than create
// alongside it unremarked.
func TestEndToEnd_PreExistingPoamIsNamedNotSilentlyDuplicated(t *testing.T) {
	derived, err := emass.DerivePoams(realOverrides(t), operatorInput())
	require.NoError(t, err)

	api := &fakeAPI{poams: []emass.Poam{
		{PoamID: 12, ExternalUID: "", Status: "Ongoing", VulnerabilityDescription: "created by hand in eMASS"},
	}}
	adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")

	remote, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)
	plan, err := push.Reconcile(
		push.Desired{PreparedAt: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), Entities: derived.Entities},
		remote, push.Policy{})
	require.NoError(t, err)

	require.Len(t, plan.Unmatchable, 1, "the hand-created POA&M must be reported")
	assert.Equal(t, "12", plan.Unmatchable[0].RemoteID)
	t.Log(dump(t, "plan", plan))
}

// A results document and external evidence through the whole chain. The POA&M
// path above went end to end from the start; these two did not, which is why an
// artifact being unwritable through Execute survived every test.
func TestEndToEnd_ResultsAndArtifactsThroughTheWholeAdapter(t *testing.T) {
	var doc struct {
		Baselines []struct {
			Requirements []map[string]any `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(fixtures.Results.InspecMultilayered, &doc))
	require.Greater(t, len(doc.Baselines), 3, "the fixture's layered baselines are what this test reads")

	// The RHEL 9 STIG layer, which carries real assessed statuses. It has no
	// effectiveStatus field at all — that is optional in HDF — so this is also
	// the case that proves the status roll-up fallback works on a real document.
	requirements := doc.Baselines[3].Requirements
	require.NotEmpty(t, requirements)
	for _, req := range requirements {
		require.NotContains(t, req, "effectiveStatus",
			"this fixture must carry none, or it is not exercising the roll-up")
	}

	// eMASS derives the control and CCI from the assessment procedure, which HDF
	// does not carry, so the operator supplies the mapping. Two are enough to
	// prove the path and leave the rest reported as unmapped.
	input := resultsInput()
	input.AssessmentProcedure = map[string]string{}
	for _, req := range requirements {
		if len(input.AssessmentProcedure) == 2 {
			break
		}
		// Chosen by status rather than by position: a requirement whose results
		// are all notReviewed is reported as unverifiable, which is correct and
		// would make this assert nothing.
		if assessed(req) {
			input.AssessmentProcedure[req["id"].(string)] = "AC-1." + strconv.Itoa(len(input.AssessmentProcedure)+1)
		}
	}
	require.Len(t, input.AssessmentProcedure, 2, "the fixture must carry two assessed requirements")

	results, err := emass.DeriveTestResults(requirements, input)
	require.NoError(t, err)

	require.Len(t, results.Entities, 2, "the two with a configured procedure derive")
	assert.NotEmpty(t, results.Unmapped, "the rest are named, not dropped")
	assert.NotEmpty(t, results.Unverifiable, "and the notReviewed ones are reported separately")

	for _, entity := range results.Entities {
		assert.Contains(t, []any{"Compliant", "Non-Compliant", "Not Applicable"},
			entity.Content["complianceStatus"], "a real status must have rolled up")
		assert.NotZero(t, entity.Content["testDate"], "from the result's own startTime")
	}

	evidence := []map[string]any{{"uri": "/tmp/scan-output.json", "description": "the scanner's own output"}}
	artifacts, err := emass.DeriveArtifacts(evidence, input)
	require.NoError(t, err)
	require.Len(t, artifacts, 1)

	files := fstest.MapFS{"scan-output.json": &fstest.MapFile{Data: []byte(`{"ok":true}`)}}
	api := &fakeAPI{}
	adapter := emass.New(api, files).ForSystem("36")

	remote, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)
	plan, err := push.Reconcile(push.Desired{
		PreparedAt: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC),
		Entities:   append(results.Entities, artifacts...),
	}, remote, push.Policy{})
	require.NoError(t, err)

	receipt, err := push.Execute(context.Background(), adapter, "36",
		push.PackageRef{Name: "inspec-multilayered"}, plan)
	require.NoError(t, err)

	assert.NotEmpty(t, api.sentTestResults, "the test results must reach the API")
	require.Len(t, api.sentArtifacts, 1, "and so must the artifact, through the batch path")
	assert.Equal(t, "scan-output.json", api.sentArtifacts[0].Filename)

	entry := receipt.Lookup(push.KindArtifact, "scan-output.json")
	require.NotNil(t, entry)
	assert.Equal(t, push.OutcomeCreated, entry.Outcome)
	assert.Equal(t, push.ExitSuccess, push.ExitCode(receipt))
	t.Log(dump(t, "plan", plan), dump(t, "receipt", receipt))
}

// assessed reports whether any of a requirement's results carries a status
// eMASS can express. One that does not is reported as unverifiable.
func assessed(req map[string]any) bool {
	results, ok := req["results"].([]any)
	if !ok {
		return false
	}
	for _, entry := range results {
		r, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		switch r["status"] {
		case "passed", "failed", "notApplicable":
			return true
		}
	}
	return false
}
