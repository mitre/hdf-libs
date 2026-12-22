package emass_test

import (
	"context"
	"testing"
	"testing/fstest"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The derive functions take raw map[string]any from the documents rather than
// the generated HDF types, which keeps the adapter uncoupled from them but means
// the HDF side is unvalidated: a shape change reads as an absence. That is how
// the milestone title/description bug stayed invisible to every unit test.
//
// So the shapes a drifting or hand-edited document could present are exercised
// here. The requirement is not that every shape works — it is that none panics,
// and that a value the adapter cannot read becomes a visible absence rather than
// a wrong value written into an authorization package.
func TestMalformed_DerivationDegradesWithoutPanicking(t *testing.T) {
	cases := []struct {
		name     string
		override map[string]any
	}{
		{"milestones is not an array", map[string]any{"milestones": "not an array"}},
		{"a milestone is not an object", map[string]any{"milestones": []any{"just a string", 42}}},
		{"a milestone has no dates at all", map[string]any{"milestones": []any{
			map[string]any{"description": "undated", "status": "pending"},
		}}},
		{"a milestone date is unparseable", map[string]any{"milestones": []any{
			map[string]any{"description": "bad date", "estimatedCompletion": "not-a-timestamp"},
		}}},
		{"status is not a string", map[string]any{"status": 7}},
		{"type is not a string", map[string]any{"type": []any{"poam"}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// driftedOverride, not override: these shapes are invalid on purpose,
			// so the schema guard would reject the fixture instead of the
			// derivation being tested.
			derivedPoams, err := emass.DerivePoams([]map[string]any{driftedOverride(tc.override)}, operatorInput())
			// Either outcome is acceptable; a panic is not, and neither is a
			// malformed body reaching a request.
			if err != nil {
				return
			}
			for _, entity := range derivedPoams.Entities {
				assert.NoError(t, emass.ValidateStep(push.Step{Entity: entity, Action: push.ActionCreate}),
					"whatever was derived must still be a body eMASS would accept")
			}
		})
	}
}

func TestMalformed_TestResultDerivationDegrades(t *testing.T) {
	cases := []struct {
		name string
		req  map[string]any
	}{
		{"tags is a bare string", map[string]any{"tags": "AC-1"}},
		{"nist is a bare string", map[string]any{"tags": map[string]any{"nist": "AC-1"}}},
		{"nist is an empty array", map[string]any{"tags": map[string]any{"nist": []any{}}}},
		{"nist holds a non-string", map[string]any{"tags": map[string]any{"nist": []any{42}}}},
		{"no tags at all", map[string]any{"tags": nil}},
		{"results is not an array", map[string]any{"results": "not an array"}},
		{"a result is not an object", map[string]any{"results": []any{"string"}}},
		{"no startTime anywhere", map[string]any{"results": []any{map[string]any{"codeDesc": "no time"}}}},
		{"an unparseable startTime", map[string]any{"results": []any{map[string]any{"startTime": "nope"}}}},
		{"a result carries message rather than codeDesc", map[string]any{"results": []any{
			map[string]any{"message": "the failure detail", "startTime": "2026-01-15T12:00:00Z"},
		}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// driftedRequirement, not requirement: these shapes are invalid on
			// purpose, so the schema guard would reject the fixture instead of
			// the derivation being tested.
			derived, err := emass.DeriveTestResults([]map[string]any{driftedRequirement(tc.req)}, resultsInput())
			require.NoError(t, err)
			for _, entity := range derived.Entities {
				assert.NoError(t, emass.ValidateStep(push.Step{Entity: entity, Action: push.ActionCreate}),
					"a derived test result must be a body eMASS would accept")
			}
		})
	}
}

// A requirement with no id cannot be correlated to anything, so it is refused
// rather than written under an empty key.
func TestMalformed_RequirementWithNoIDIsRefused(t *testing.T) {
	_, err := emass.DeriveTestResults([]map[string]any{{"effectiveStatus": "passed"}}, resultsInput())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no id")
}

// codeDesc is required on every HDF result and message is optional, so a
// message-only result is a drifted shape rather than a real one. It still
// produces prose rather than an empty description.
func TestMalformed_AMessageOnlyResultStillCarriesProse(t *testing.T) {
	derived, err := emass.DeriveTestResults([]map[string]any{driftedRequirement(map[string]any{
		"results": []any{map[string]any{
			"status": "failed", "message": "the failure detail", "startTime": "2026-01-15T12:00:00Z",
		}},
	})}, resultsInput())
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)
	assert.Equal(t, "the failure detail", derived.Entities[0].Content["description"])
}

// A content map that lost its filename cannot be uploaded, and the adapter must
// say so rather than POSTing a nameless artifact.
func TestMalformed_ArtifactWithoutAFilenameIsRefused(t *testing.T) {
	step := push.Step{
		Entity: push.Entity{Kind: push.KindArtifact, Key: "k", Content: map[string]any{"type": "Other"}},
		Action: push.ActionCreate,
	}
	_, err := emass.New(&fakeAPI{}, fstest.MapFS{}).Write(context.Background(), step)
	require.Error(t, err)
}

// A number arriving as a string is not a number. Coercing it would write a
// timestamp of zero, which reads as 1970 in an authorization package.
func TestMalformed_StringWhereANumberIsExpectedDoesNotBecomeZeroSilently(t *testing.T) {
	content := validTestResult()
	content["testDate"] = "1764547200" // a string, as a hand-edited document might carry

	step := push.Step{
		Entity: push.Entity{Kind: push.KindTestResult, Key: "k", Content: content},
		Action: push.ActionCreate,
	}
	api := &fakeAPI{}
	_, err := emass.New(api, fstest.MapFS{}).WriteBatch(context.Background(), push.KindTestResult, []push.Step{step})
	require.Error(t, err, "a test date that did not convert must not be sent as the epoch")
	assert.Contains(t, err.Error(), "types it as a number",
		"the type check must be what caught it, not a later accident")
	assert.Empty(t, api.sentTestResults)
}

// driftedOverride builds an override WITHOUT schema-validating it. Every other
// test uses override(), which validates; this one exists because these inputs
// are deliberately not valid HDF.
func driftedOverride(fields map[string]any) map[string]any {
	return overrideFields(fields)
}

// driftedRequirement builds a requirement WITHOUT schema-validating it, the
// results-side twin of driftedOverride.
func driftedRequirement(fields map[string]any) map[string]any {
	return requirementFields(fields)
}
