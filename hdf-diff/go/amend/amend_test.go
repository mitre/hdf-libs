package amend

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"

	diff "github.com/mitre/hdf-libs/hdf-diff/go/v3"
	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalResults = `{
  "baselines": [{
    "name": "test-baseline",
    "checksum": {"algorithm": "sha256", "value": "abc123"},
    "depends": [],
    "description": "Test baseline",
    "groups": [],
    "inspecVersion": "5.0.0",
    "requirements": [{
      "id": "AC-1",
      "impact": 0.5,
      "title": "Access Control Policy",
      "descriptions": [{"label": "default", "data": "test"}],
      "results": [{"status": "failed", "codeDesc": "test", "startTime": "2026-01-01T00:00:00Z", "backtrace": []}],
      "tags": {},
      "code": null,
      "refs": [],
      "sourceLocation": {"line": 1, "ref": "test.rb"},
      "statusOverrides": [],
      "evidence": [],
      "poams": []
    }],
    "supports": []
  }],
  "statistics": {"duration": 0.1}
}`

const minimalAmendments = `{
  "name": "test-waivers",
  "overrides": [{
    "type": "waiver",
    "requirementId": "AC-1",
    "status": "passed",
    "reason": "Risk accepted",
    "appliedBy": {"type": "email", "identifier": "admin@example.com"},
    "appliedAt": "2026-03-01T00:00:00Z",
    "expiresAt": "2099-12-31T00:00:00Z"
  }]
}`

const multiOverrideAmendments = `{
  "name": "multi-waivers",
  "overrides": [
    {
      "type": "waiver",
      "requirementId": "AC-1",
      "status": "passed",
      "reason": "Risk accepted",
      "appliedBy": {"type": "email", "identifier": "admin@example.com"},
      "appliedAt": "2026-03-01T00:00:00Z",
      "expiresAt": "2099-12-31T00:00:00Z"
    },
    {
      "type": "attestation",
      "requirementId": "AC-2",
      "status": "passed",
      "reason": "Manually verified",
      "appliedBy": {"type": "email", "identifier": "auditor@example.com"},
      "appliedAt": "2026-03-01T00:00:00Z",
      "expiresAt": "2099-12-31T00:00:00Z"
    }
  ]
}`

const resultsWithTwoRequirements = `{
  "baselines": [{
    "name": "test-baseline",
    "checksum": {"algorithm": "sha256", "value": "abc123"},
    "depends": [],
    "description": "Test baseline",
    "groups": [],
    "inspecVersion": "5.0.0",
    "requirements": [
      {
        "id": "AC-1",
        "impact": 0.5,
        "title": "Access Control Policy",
        "descriptions": [{"label": "default", "data": "test"}],
        "results": [{"status": "failed", "codeDesc": "test", "startTime": "2026-01-01T00:00:00Z", "backtrace": []}],
        "tags": {},
        "code": null,
        "refs": [],
        "sourceLocation": {"line": 1, "ref": "test.rb"},
        "statusOverrides": [],
        "evidence": [],
        "poams": []
      },
      {
        "id": "AC-2",
        "impact": 0.7,
        "title": "Account Management",
        "descriptions": [{"label": "default", "data": "test"}],
        "results": [{"status": "failed", "codeDesc": "test", "startTime": "2026-01-01T00:00:00Z", "backtrace": []}],
        "tags": {},
        "code": null,
        "refs": [],
        "sourceLocation": {"line": 10, "ref": "test.rb"},
        "statusOverrides": [],
        "evidence": [],
        "poams": []
      }
    ],
    "supports": []
  }],
  "statistics": {"duration": 0.1}
}`

// mergeBytes adapts MergeAmendments to the (bytes, error) shape most tests
// assert on; the count-bearing MergeResult is exercised directly in
// TestMergeAmendments_ReportsAppliedAndTotal.
func mergeBytes(results, amendments []byte) ([]byte, error) {
	res, err := MergeAmendments(results, amendments)
	return res.Output, err
}

// TestMergeAmendments_ReportsAppliedAndTotal: the merge reports how
// many overrides applied out of how many were present, so callers can surface
// "applied N/M" instead of silently succeeding. A zero-match is NOT an error
// (a fleet amendments file legitimately matches nothing on some hosts).
func TestMergeAmendments_ReportsAppliedAndTotal(t *testing.T) {
	t.Run("a matching override reports applied 1 of 1", func(t *testing.T) {
		res, err := MergeAmendments([]byte(minimalResults), []byte(minimalAmendments))
		require.NoError(t, err)
		assert.Equal(t, 1, res.Total)
		assert.Equal(t, 1, res.Applied)
	})

	t.Run("zero matches reports applied 0 of N without error", func(t *testing.T) {
		amendments := `{
			"name": "no-match",
			"overrides": [{
				"type": "waiver",
				"requirementId": "ZZ-999",
				"status": "passed",
				"reason": "No match",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		res, err := MergeAmendments([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 1, res.Total)
		assert.Equal(t, 0, res.Applied, "zero-match is a legitimate fleet outcome, not an error")
	})
}

func TestMergeAmendments_RefusesDraft(t *testing.T) {
	draft := `{
		"_draft": true,
		"name": "draft",
		"overrides": [{
			"type": "waiver",
			"requirementId": "AC-1",
			"status": "passed",
			"reason": "",
			"appliedBy": {"type": "", "identifier": ""},
			"appliedAt": "2026-03-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z"
		}]
	}`
	_, err := mergeBytes([]byte(minimalResults), []byte(draft))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "draft")
}

func TestMergeAmendments(t *testing.T) {
	t.Run("merge with matching requirement sets effectiveStatus", func(t *testing.T) {
		merged, err := mergeBytes([]byte(minimalResults), []byte(minimalAmendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})
		req := reqs[0].(map[string]interface{})

		assert.Equal(t, "passed", req["effectiveStatus"])

		overrides := req["statusOverrides"].([]interface{})
		require.Len(t, overrides, 1)
		so := overrides[0].(map[string]interface{})
		assert.Equal(t, "waiver", so["type"])
		assert.Equal(t, "passed", so["status"])
		assert.Equal(t, "Risk accepted", so["reason"])
	})

	t.Run("merge with no matching requirement leaves results unchanged", func(t *testing.T) {
		amendments := `{
			"name": "no-match",
			"overrides": [{
				"type": "waiver",
				"requirementId": "ZZ-999",
				"status": "passed",
				"reason": "No match",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})
		req := reqs[0].(map[string]interface{})

		// effectiveStatus should not be set (no match applied).
		_, hasEffective := req["effectiveStatus"]
		assert.False(t, hasEffective)

		overrides := req["statusOverrides"].([]interface{})
		assert.Empty(t, overrides)
	})

	t.Run("merge with empty overrides returns results unchanged", func(t *testing.T) {
		amendments := `{"name": "empty", "overrides": []}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		// No preAmendmentChecksum should be set when no overrides were applied.
		_, hasPrev := doc["preAmendmentChecksum"]
		assert.False(t, hasPrev)
	})

	t.Run("merge with multiple overrides applies all", func(t *testing.T) {
		merged, err := mergeBytes([]byte(resultsWithTwoRequirements), []byte(multiOverrideAmendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})

		// AC-1 should have the waiver applied.
		req0 := reqs[0].(map[string]interface{})
		assert.Equal(t, "passed", req0["effectiveStatus"])

		// AC-2 should have the attestation applied.
		req1 := reqs[1].(map[string]interface{})
		assert.Equal(t, "passed", req1["effectiveStatus"])
	})

	t.Run("previousChecksum is set on merged output", func(t *testing.T) {
		merged, err := mergeBytes([]byte(minimalResults), []byte(minimalAmendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		prevRaw, ok := doc["preAmendmentChecksum"]
		require.True(t, ok, "preAmendmentChecksum should be set")

		prev := prevRaw.(map[string]interface{})
		assert.Equal(t, "sha256", prev["algorithm"])
		assert.NotEmpty(t, prev["value"])

		// The checksum should be deterministic for the same input.
		expectedChecksum := computeSHA256([]byte(minimalResults))
		assert.Equal(t, expectedChecksum, prev["value"])
	})

	t.Run("invalid results JSON returns error", func(t *testing.T) {
		_, err := mergeBytes([]byte("not json"), []byte(minimalAmendments))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse results JSON")
	})

	t.Run("invalid amendments JSON returns error", func(t *testing.T) {
		_, err := mergeBytes([]byte(minimalResults), []byte("not json"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse amendments JSON")
	})

	t.Run("amendments with no overrides key returns results unchanged", func(t *testing.T) {
		amendments := `{"name": "no-overrides-key"}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		// Should still be valid JSON.
		baselines := doc["baselines"].([]interface{})
		require.Len(t, baselines, 1)
	})

	t.Run("merge respects baselineRef", func(t *testing.T) {
		resultsWithTwoBaselines := `{
			"baselines": [
				{
					"name": "baseline-a",
					"checksum": {"algorithm": "sha256", "value": "abc"},
					"depends": [], "description": "A", "groups": [],
					"inspecVersion": "5.0.0",
					"requirements": [{
						"id": "AC-1", "impact": 0.5,
						"descriptions": [{"label": "default", "data": "test"}],
						"results": [{"status": "failed", "codeDesc": "test", "startTime": "2026-01-01T00:00:00Z", "backtrace": []}],
						"tags": {}, "code": null, "refs": [],
						"sourceLocation": {"line": 1, "ref": "test.rb"},
						"statusOverrides": [], "evidence": [], "poams": []
					}],
					"supports": []
				},
				{
					"name": "baseline-b",
					"checksum": {"algorithm": "sha256", "value": "def"},
					"depends": [], "description": "B", "groups": [],
					"inspecVersion": "5.0.0",
					"requirements": [{
						"id": "AC-1", "impact": 0.5,
						"descriptions": [{"label": "default", "data": "test"}],
						"results": [{"status": "failed", "codeDesc": "test", "startTime": "2026-01-01T00:00:00Z", "backtrace": []}],
						"tags": {}, "code": null, "refs": [],
						"sourceLocation": {"line": 1, "ref": "test.rb"},
						"statusOverrides": [], "evidence": [], "poams": []
					}],
					"supports": []
				}
			],
			"statistics": {"duration": 0.1}
		}`

		amendments := `{
			"name": "targeted",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"baselineRef": "baseline-b",
				"status": "passed",
				"reason": "Risk accepted",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`

		merged, err := mergeBytes([]byte(resultsWithTwoBaselines), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})

		// baseline-a AC-1 must receive no override — that is what baselineRef
		// targeting means — and so, carrying no cache either, no effective fields.
		bA := baselines[0].(map[string]interface{})
		reqA := bA["requirements"].([]interface{})[0].(map[string]interface{})
		assert.Empty(t, reqA["statusOverrides"], "baseline-a AC-1 must not receive the baseline-b override")
		assert.NotContains(t, reqA, "effectiveStatus", "nothing amended baseline-a AC-1, so it gains no cached status")

		// baseline-b AC-1 SHOULD be modified.
		bB := baselines[1].(map[string]interface{})
		reqB := bB["requirements"].([]interface{})[0].(map[string]interface{})
		assert.Equal(t, "passed", reqB["effectiveStatus"])
	})
}

func TestListOverrides(t *testing.T) {
	t.Run("lists overrides from amendments", func(t *testing.T) {
		amendments := `{
			"name": "Q1 Waivers",
			"systemRef": "portal-prod.hdf-system.json",
			"overrides": [
				{
					"type": "waiver",
					"requirementId": "AC-1",
					"status": "passed",
					"reason": "Risk accepted",
					"appliedBy": {"type": "email", "identifier": "admin@example.com"},
					"appliedAt": "2026-03-01T00:00:00Z",
					"expiresAt": "2099-12-31T00:00:00Z"
				}
			]
		}`
		name, sysRef, overrides, err := ListOverrides([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, "Q1 Waivers", name)
		assert.Equal(t, "portal-prod.hdf-system.json", sysRef)
		require.Len(t, overrides, 1)
		assert.Equal(t, "AC-1", overrides[0].RequirementID)
		assert.Equal(t, "waiver", overrides[0].Type)
		assert.Equal(t, "passed", overrides[0].Status)
	})

	t.Run("returns empty list for no overrides", func(t *testing.T) {
		amendments := `{"name": "empty"}`
		name, _, overrides, err := ListOverrides([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, "empty", name)
		assert.Empty(t, overrides)
	})

	t.Run("returns error for invalid JSON", func(t *testing.T) {
		_, _, _, err := ListOverrides([]byte("not json"))
		require.Error(t, err)
	})
}

func TestVerifyAmendments(t *testing.T) {
	t.Run("all overrides valid (future expiration)", func(t *testing.T) {
		amendments := `{
			"name": "valid",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"reason": "test",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 1, result.TotalOverrides)
		assert.Equal(t, 1, result.ValidOverrides)
		assert.Equal(t, 0, result.ExpiredCount)
		assert.False(t, result.HasErrors)
	})

	t.Run("expired override detected", func(t *testing.T) {
		amendments := `{
			"name": "expired",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"reason": "test",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2020-01-01T00:00:00Z",
				"expiresAt": "2020-06-30T00:00:00Z"
			}]
		}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 1, result.TotalOverrides)
		assert.Equal(t, 0, result.ValidOverrides)
		assert.Equal(t, 1, result.ExpiredCount)
		assert.True(t, result.HasErrors)
	})

	t.Run("empty overrides", func(t *testing.T) {
		amendments := `{"name": "empty"}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 0, result.TotalOverrides)
	})

	t.Run("invalid JSON returns error", func(t *testing.T) {
		_, err := VerifyAmendments([]byte("bad"))
		require.Error(t, err)
	})
}

func TestMergeAmendments_ImpactOverride(t *testing.T) {
	t.Run("risk adjustment sets effectiveImpact and disposition", func(t *testing.T) {
		amendments := `{
			"name": "risk-adjustments",
			"overrides": [{
				"type": "riskAdjustment",
				"requirementId": "AC-1",
				"impact": {"value": 0.3},
				"reason": "Dead code path",
				"appliedBy": {"type": "email", "identifier": "dev@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})
		req := reqs[0].(map[string]interface{})

		// An impact-only override leaves the status to the results roll-up, which
		// the merge still writes: the ladder always has an answer for this field.
		assert.Equal(t, "failed", req["effectiveStatus"],
			"no override carries a status, so the roll-up governs")

		// effectiveImpact should be set
		assert.Equal(t, 0.3, req["effectiveImpact"])

		// disposition should be set
		assert.Equal(t, "riskAdjustment", req["disposition"])

		// statusOverrides should include the impact field
		overrides := req["statusOverrides"].([]interface{})
		require.Len(t, overrides, 1)
		so := overrides[0].(map[string]interface{})
		assert.Equal(t, "riskAdjustment", so["type"])
		impactObj := so["impact"].(map[string]interface{})
		assert.Equal(t, 0.3, impactObj["value"])
	})

	t.Run("override with both status and impact sets all three fields", func(t *testing.T) {
		amendments := `{
			"name": "combined",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"impact": {"value": 0.3},
				"reason": "AO accepted risk with severity lowered",
				"appliedBy": {"type": "email", "identifier": "ao@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})
		req := reqs[0].(map[string]interface{})

		assert.Equal(t, "passed", req["effectiveStatus"])
		assert.Equal(t, 0.3, req["effectiveImpact"])
		assert.Equal(t, "waiver", req["disposition"])
	})

	t.Run("falsePositive override sets disposition", func(t *testing.T) {
		amendments := `{
			"name": "fp-test",
			"overrides": [{
				"type": "falsePositive",
				"requirementId": "AC-1",
				"status": "notApplicable",
				"reason": "Scanner was wrong",
				"appliedBy": {"type": "email", "identifier": "dev@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(merged, &doc))

		baselines := doc["baselines"].([]interface{})
		baseline := baselines[0].(map[string]interface{})
		reqs := baseline["requirements"].([]interface{})
		req := reqs[0].(map[string]interface{})

		assert.Equal(t, "notApplicable", req["effectiveStatus"])
		assert.Equal(t, "falsePositive", req["disposition"])
	})
}

func TestListOverrides_WithImpact(t *testing.T) {
	amendments := `{
		"name": "impact-test",
		"overrides": [{
			"type": "riskAdjustment",
			"requirementId": "AC-1",
			"impact": {"value": 0.3},
			"reason": "Dead code path",
			"appliedBy": {"type": "email", "identifier": "dev@example.com"},
			"appliedAt": "2026-03-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z"
		}]
	}`
	_, _, overrides, err := ListOverrides([]byte(amendments))
	require.NoError(t, err)
	require.Len(t, overrides, 1)
	assert.Equal(t, "riskAdjustment", overrides[0].Type)
	assert.Equal(t, "", overrides[0].Status)
	require.NotNil(t, overrides[0].Impact)
	assert.Equal(t, 0.3, *overrides[0].Impact)
}

func TestMergeAmendments_InvalidStatusValues(t *testing.T) {
	tests := []struct {
		name       string
		statusJSON string
		desc       string
	}{
		{"invalid string", `"EVIL_INJECTION"`, "an out-of-enum status must be refused, not written or dropped"},
		{"non-string type", `42`, "a non-string status must be refused, not written or dropped"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			amendments := fmt.Sprintf(`{
				"name": "bad-status-test",
				"overrides": [{
					"type": "waiver",
					"requirementId": "AC-1",
					"status": %s,
					"reason": "test",
					"appliedBy": {"type": "email", "identifier": "admin@example.com"},
					"appliedAt": "2026-03-01T00:00:00Z",
					"expiresAt": "2099-12-31T00:00:00Z"
				}]
			}`, tc.statusJSON)
			// Neither writing the value (off the Result_Status enum) nor dropping
			// it (Status_Override's anyOf requires a status or an impact, so a
			// status-only override left with neither is invalid) can produce a
			// schema-valid document, so the merge refuses instead.
			merged, err := mergeBytes([]byte(minimalResults), []byte(amendments))
			require.Error(t, err, tc.desc)
			assert.Contains(t, err.Error(), "status")
			assert.Nil(t, merged, "a refused merge must emit no document")
		})
	}
}

func TestMergeAmendments_StampsEffectiveChecksum(t *testing.T) {
	merged, err := mergeBytes([]byte(minimalResults), []byte(minimalAmendments))
	require.NoError(t, err)

	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(merged, &doc))
	baselines := doc["baselines"].([]interface{})
	reqs := baselines[0].(map[string]interface{})["requirements"].([]interface{})
	req := reqs[0].(map[string]interface{})

	csRaw, ok := req["effectiveChecksum"]
	require.True(t, ok, "merged requirement must carry effectiveChecksum")
	cs := csRaw.(map[string]interface{})
	assert.Equal(t, "sha256", cs["algorithm"])
	// waiver: status passed, impact 0.5, disposition waiver
	// sha256 of {"status":"passed","impact":0.5,"disposition":"waiver"}
	assert.Equal(t, "d11c074ab9131807816013a71d986f1ceb2e5871a8a01dee4043391b7a6bf37b", cs["value"])
}

// chainedAmendments builds an amendments document whose overrides are linked by
// previousChecksum, exactly as `hdf amend create` writes them.
func chainedAmendments(t *testing.T, overrides ...map[string]interface{}) []byte {
	t.Helper()
	prev := ""
	for _, ov := range overrides {
		if prev != "" {
			ov["previousChecksum"] = map[string]interface{}{"algorithm": "sha256", "value": prev}
		}
		prev = ChecksumOverride(ov)
	}
	doc := map[string]interface{}{"name": "chained", "overrides": overrides}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

// waiverOverride returns a schema-valid waiver with the given id and reason.
func waiverOverride(id, reason string) map[string]interface{} {
	return map[string]interface{}{
		"type":          "waiver",
		"requirementId": id,
		"status":        "passed",
		"reason":        reason,
		"appliedBy":     map[string]interface{}{"type": "email", "identifier": "admin@example.com"},
		"appliedAt":     "2026-03-01T00:00:00Z",
		"expiresAt":     "2099-12-31T00:00:00Z",
	}
}

// retamper rewrites one field of one override and returns the document with the
// recorded previousChecksum values left untouched — the edit-in-place attack.
func retamper(t *testing.T, doc []byte, index int, key string, value interface{}) []byte {
	t.Helper()
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(doc, &parsed))
	overrides, ok := parsed["overrides"].([]interface{})
	require.True(t, ok)
	ov, ok := overrides[index].(map[string]interface{})
	require.True(t, ok)
	ov[key] = value
	raw, err := json.Marshal(parsed)
	require.NoError(t, err)
	return raw
}

func TestChecksumOverride(t *testing.T) {
	// Pins the canonical form the chain hashes. If this constant has to change,
	// every previously written chain stops verifying — treat a failure here as a
	// compatibility break, not a stale expectation.
	t.Run("canonical form is pinned", func(t *testing.T) {
		ov := waiverOverride("AC-1", "Risk accepted")
		assert.Equal(t,
			"01e3f4089976acdb66b08b277a3f96dd9072c6aab11d0ce78bf5769a688b185a",
			ChecksumOverride(ov))
	})

	t.Run("key order and whitespace do not change the checksum", func(t *testing.T) {
		compact := `{"type":"waiver","requirementId":"AC-1","reason":"r"}`
		reordered := "{\n  \"reason\"  :  \"r\",\n  \"requirementId\": \"AC-1\",\n\n  \"type\": \"waiver\"\n}"
		var a, b map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(compact), &a))
		require.NoError(t, json.Unmarshal([]byte(reordered), &b))
		assert.Equal(t, ChecksumOverride(a), ChecksumOverride(b))
	})

	t.Run("characters Go escapes in JSON round-trip identically", func(t *testing.T) {
		ov := waiverOverride("AC-1", "vendor A&B says x<y — accepted é")
		raw, err := json.Marshal(map[string]interface{}{"overrides": []interface{}{ov}})
		require.NoError(t, err)
		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &parsed))
		roundTripped := parsed["overrides"].([]interface{})[0].(map[string]interface{})
		assert.Equal(t, ChecksumOverride(ov), ChecksumOverride(roundTripped))
	})
}

func TestVerifyAmendments_Chain(t *testing.T) {
	t.Run("intact chain verifies", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"),
			waiverOverride("AC-3", "third reason"))

		result, err := VerifyAmendments(doc)
		require.NoError(t, err)
		assert.True(t, result.Chain.Established)
		assert.True(t, result.Chain.Valid)
		assert.Empty(t, result.Chain.Breaks)
		assert.False(t, result.HasErrors)
	})

	// The bug this card exists for: rewriting a justification after the fact
	// while leaving the stale previousChecksum in place.
	t.Run("tampered reason is detected", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"),
			waiverOverride("AC-3", "third reason"))
		tampered := retamper(t, doc, 1, "reason", "TAMPERED - actually we just wanted it gone")

		result, err := VerifyAmendments(tampered)
		require.NoError(t, err)
		assert.False(t, result.Chain.Valid)
		require.Len(t, result.Chain.Breaks, 1)
		assert.Contains(t, result.Chain.Breaks[0], "AC-3")
		assert.True(t, result.HasErrors)
	})

	t.Run("tampered author is detected", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))
		tampered := retamper(t, doc, 0, "appliedBy",
			map[string]interface{}{"type": "email", "identifier": "someone-else@example.com"})

		result, err := VerifyAmendments(tampered)
		require.NoError(t, err)
		assert.False(t, result.Chain.Valid)
		assert.True(t, result.HasErrors)
	})

	t.Run("tampered status is detected", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))
		tampered := retamper(t, doc, 0, "status", "notApplicable")

		result, err := VerifyAmendments(tampered)
		require.NoError(t, err)
		assert.False(t, result.Chain.Valid)
		assert.True(t, result.HasErrors)
	})

	t.Run("reserialization does not false-positive", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"),
			waiverOverride("AC-3", "third reason"))

		// Round-trip through indented JSON: same content, different key order on
		// the wire and different whitespace.
		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(doc, &parsed))
		reserialized, err := json.MarshalIndent(parsed, "", "    ")
		require.NoError(t, err)
		require.NotEqual(t, doc, reserialized)

		result, err := VerifyAmendments(reserialized)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid)
		assert.Empty(t, result.Chain.Breaks)
		assert.False(t, result.HasErrors)
	})

	t.Run("first override without previousChecksum passes", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))

		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(doc, &parsed))
		first := parsed["overrides"].([]interface{})[0].(map[string]interface{})
		_, hasChecksum := first["previousChecksum"]
		require.False(t, hasChecksum, "fixture precondition: first override starts the chain")

		result, err := VerifyAmendments(doc)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid)
		assert.False(t, result.HasErrors)
	})

	// The schema types previousChecksum as an object, so spelling "no prior
	// amendment" as an explicit null is a structural error rather than a chain
	// break. Hashing still ignores it, so the chain itself stays intact.
	t.Run("explicit null on the first override is structural, not a chain break", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))
		withNull := retamper(t, doc, 0, "previousChecksum", nil)

		result, err := VerifyAmendments(withNull)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid)
		assert.Empty(t, result.Chain.Breaks)
		assert.Equal(t, 1, result.InvalidCount)
	})

	t.Run("no chain at all is not a failure", func(t *testing.T) {
		result, err := VerifyAmendments([]byte(multiOverrideAmendments))
		require.NoError(t, err)
		assert.False(t, result.Chain.Established)
		assert.Empty(t, result.Chain.Breaks)
		assert.False(t, result.HasErrors)
	})

	// A chain that stops partway is a deleted link, not an absent chain.
	t.Run("dropped link in an established chain is a break", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"),
			waiverOverride("AC-3", "third reason"))

		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(doc, &parsed))
		third := parsed["overrides"].([]interface{})[2].(map[string]interface{})
		delete(third, "previousChecksum")
		stripped, err := json.Marshal(parsed)
		require.NoError(t, err)

		result, err := VerifyAmendments(stripped)
		require.NoError(t, err)
		assert.True(t, result.Chain.Established)
		assert.False(t, result.Chain.Valid)
		assert.True(t, result.HasErrors)
	})

	t.Run("single override cannot establish a chain", func(t *testing.T) {
		result, err := VerifyAmendments([]byte(minimalAmendments))
		require.NoError(t, err)
		assert.False(t, result.Chain.Established)
		assert.False(t, result.HasErrors)
	})
}

func TestVerifyAmendments_Structural(t *testing.T) {
	t.Run("missing required field counts as invalid, not expired", func(t *testing.T) {
		amendments := `{
			"name": "malformed",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "2099-12-31T00:00:00Z"
			}]
		}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 1, result.TotalOverrides)
		assert.Equal(t, 1, result.InvalidCount)
		assert.Equal(t, 0, result.ExpiredCount)
		assert.Equal(t, 0, result.ValidOverrides)
		assert.True(t, result.HasErrors)
		assert.NotEmpty(t, result.SchemaErrors)
	})

	t.Run("unparseable expiresAt counts as invalid", func(t *testing.T) {
		amendments := `{
			"name": "bad-date",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"reason": "test",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2026-03-01T00:00:00Z",
				"expiresAt": "whenever"
			}]
		}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 1, result.InvalidCount)
		assert.Equal(t, 0, result.ExpiredCount)
		assert.True(t, result.HasErrors)
	})

	t.Run("expired and invalid are counted separately", func(t *testing.T) {
		amendments := `{
			"name": "mixed",
			"overrides": [
				{
					"type": "waiver",
					"requirementId": "AC-1",
					"status": "passed",
					"reason": "lapsed",
					"appliedBy": {"type": "email", "identifier": "admin@example.com"},
					"appliedAt": "2020-01-01T00:00:00Z",
					"expiresAt": "2020-06-30T00:00:00Z"
				},
				{
					"type": "waiver",
					"requirementId": "AC-2",
					"status": "passed",
					"appliedBy": {"type": "email", "identifier": "admin@example.com"},
					"appliedAt": "2026-03-01T00:00:00Z",
					"expiresAt": "2099-12-31T00:00:00Z"
				},
				{
					"type": "waiver",
					"requirementId": "AC-3",
					"status": "passed",
					"reason": "live",
					"appliedBy": {"type": "email", "identifier": "admin@example.com"},
					"appliedAt": "2026-03-01T00:00:00Z",
					"expiresAt": "2099-12-31T00:00:00Z"
				}
			]
		}`
		result, err := VerifyAmendments([]byte(amendments))
		require.NoError(t, err)
		assert.Equal(t, 3, result.TotalOverrides)
		assert.Equal(t, 1, result.ExpiredCount)
		assert.Equal(t, 1, result.InvalidCount)
		assert.Equal(t, 1, result.ValidOverrides)
		assert.True(t, result.HasErrors)
	})

	// Keeps the three counts a partition of the total, so a summary can never
	// silently drop an override.
	t.Run("counts partition the total", func(t *testing.T) {
		for _, doc := range []string{minimalAmendments, multiOverrideAmendments} {
			result, err := VerifyAmendments([]byte(doc))
			require.NoError(t, err)
			assert.Equal(t, result.TotalOverrides,
				result.ValidOverrides+result.ExpiredCount+result.InvalidCount)
		}
	})

	// The schema requires at least one override; a file with none is not a
	// clean bill of health.
	t.Run("document with no overrides has errors", func(t *testing.T) {
		result, err := VerifyAmendments([]byte(`{"name": "empty"}`))
		require.NoError(t, err)
		assert.Equal(t, 0, result.TotalOverrides)
		assert.True(t, result.HasErrors)
		assert.NotEmpty(t, result.SchemaErrors)
	})
}

func TestVerifyAmendments_MalformedShapes(t *testing.T) {
	t.Run("overrides that is not an array returns an error", func(t *testing.T) {
		_, err := VerifyAmendments([]byte(`{"name": "x", "overrides": "not-an-array"}`))
		require.Error(t, err)
	})

	t.Run("override that is not an object counts as invalid", func(t *testing.T) {
		result, err := VerifyAmendments([]byte(`{"name": "x", "overrides": [42]}`))
		require.NoError(t, err)
		assert.Equal(t, 1, result.TotalOverrides)
		assert.Equal(t, 1, result.InvalidCount)
		assert.True(t, result.HasErrors)
	})

	t.Run("previousChecksum without a string value reads as absent", func(t *testing.T) {
		_, present := recordedPreviousChecksum(map[string]interface{}{
			"previousChecksum": map[string]interface{}{"algorithm": "sha256", "value": 7},
		})
		assert.False(t, present)

		_, present = recordedPreviousChecksum("not-an-object")
		assert.False(t, present)

		_, present = recordedPreviousChecksum(map[string]interface{}{"previousChecksum": "bare-string"})
		assert.False(t, present)
	})

	t.Run("override with no requirementId still gets a position label", func(t *testing.T) {
		assert.Equal(t, "override 3", overrideLabel(map[string]interface{}{}, 2))
		assert.Equal(t, "override 1", overrideLabel("not-an-object", 0))
	})
}

func TestChecksumOverride_NestedValues(t *testing.T) {
	// Nulls nested inside an array element are dropped too, so an override
	// carrying evidence[] hashes the same whether or not its optional fields
	// are spelled out as nulls.
	t.Run("nulls nested inside arrays are dropped", func(t *testing.T) {
		withNulls := map[string]interface{}{
			"type":      "waiver",
			"evidence":  []interface{}{map[string]interface{}{"type": "url", "value": "https://example.com", "caption": nil}},
			"signature": nil,
		}
		without := map[string]interface{}{
			"type":     "waiver",
			"evidence": []interface{}{map[string]interface{}{"type": "url", "value": "https://example.com"}},
		}
		assert.Equal(t, ChecksumOverride(without), ChecksumOverride(withNulls))
	})

	t.Run("array order still matters", func(t *testing.T) {
		forward := map[string]interface{}{"refs": []interface{}{"a", "b"}}
		reversed := map[string]interface{}{"refs": []interface{}{"b", "a"}}
		assert.NotEqual(t, ChecksumOverride(forward), ChecksumOverride(reversed))
	})
}

// The chain hash is a cross-language contract. These pin the two properties a
// reimplementation is most likely to get wrong.
func TestChecksumOverride_CrossLanguageContract(t *testing.T) {
	// Pinned THROUGH ChecksumOverride, not through a re-composition of the
	// primitives it uses: asserting on json.Marshal(withoutNulls(x)) here would
	// restate the implementation rather than test it, and would not notice
	// ChecksumOverride switching to a non-escaping encoder.
	t.Run("HTML escaping is part of the canonical form", func(t *testing.T) {
		ov := map[string]interface{}{"reason": "vendor A & B, version < 3 > 1"}
		assert.Equal(t,
			"31649cbc90c142c596cf2126c825aa6d8da74a3b36bc4254475945b3f51ba7ca",
			ChecksumOverride(ov),
			"canonical bytes HTML-escape &, < and > as \\u0026, \\u003c, \\u003e; "+
				"a reimplementation must reproduce that or chains will disagree")
	})

	t.Run("keys are sorted regardless of insertion order", func(t *testing.T) {
		forward := map[string]interface{}{"zeta": "1", "alpha": "2", "mid": "3"}
		reordered := map[string]interface{}{"mid": "3", "zeta": "1", "alpha": "2"}
		assert.Equal(t, ChecksumOverride(forward), ChecksumOverride(reordered))
	})
}

// A hash chain with no signed anchor cannot detect everything, and the docs make
// claims about what it does detect. These pin the gaps so the wording and the
// code cannot drift apart: if any of these starts being detected, the docs
// should say so; until then they must not promise it.
func TestVerifyAmendments_ChainLimits(t *testing.T) {
	build := func(t *testing.T) []byte {
		t.Helper()
		return chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"),
			waiverOverride("AC-3", "third reason"))
	}

	// Nothing chains after the last amendment, so nothing records its content.
	t.Run("UNDETECTED: the last amendment can be edited freely", func(t *testing.T) {
		tampered := retamper(t, build(t), 2, "reason", "TAMPERED")
		result, err := VerifyAmendments(tampered)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid, "known limit: the final link has no successor to record it")
	})

	// Truncation leaves every surviving link consistent.
	t.Run("UNDETECTED: trailing amendments can be dropped", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(build(t), &doc))
		doc["overrides"] = doc["overrides"].([]interface{})[:2]
		truncated, err := json.Marshal(doc)
		require.NoError(t, err)

		result, err := VerifyAmendments(truncated)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid, "known limit: truncation cannot be seen without an anchored head")
	})

	// Stripping every link disarms the check rather than failing it, because an
	// un-chained document is a legitimate shape (the VEX importers emit one).
	t.Run("UNDETECTED: deleting the whole chain disarms the check", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(build(t), &doc))
		for _, ovRaw := range doc["overrides"].([]interface{}) {
			delete(ovRaw.(map[string]interface{}), "previousChecksum")
		}
		doc["overrides"].([]interface{})[1].(map[string]interface{})["reason"] = "TAMPERED"
		stripped, err := json.Marshal(doc)
		require.NoError(t, err)

		result, err := VerifyAmendments(stripped)
		require.NoError(t, err)
		assert.False(t, result.Chain.Established, "known limit: no chain means nothing to contradict")
		assert.True(t, result.Chain.Valid)
	})

	// The hash covers overrides only, never the envelope around them.
	t.Run("UNDETECTED: document-level fields are outside the hash", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(build(t), &doc))
		doc["name"] = "Renamed after the fact"
		doc["approvedBy"] = map[string]interface{}{"type": "email", "identifier": "attacker@example.com"}
		altered, err := json.Marshal(doc)
		require.NoError(t, err)

		result, err := VerifyAmendments(altered)
		require.NoError(t, err)
		assert.True(t, result.Chain.Valid, "known limit: the chain hashes overrides, not the envelope")
	})

	// A single override has no link at all — the shape of most fixtures.
	t.Run("UNDETECTED: a one-override document has no chain to check", func(t *testing.T) {
		result, err := VerifyAmendments([]byte(minimalAmendments))
		require.NoError(t, err)
		assert.False(t, result.Chain.Established)
	})
}

func TestRefuseUnverified(t *testing.T) {
	t.Run("a verifying document is accepted", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))
		assert.NoError(t, RefuseUnverified(doc))
	})

	t.Run("expired is refused and the reason names the expiry", func(t *testing.T) {
		expired := waiverOverride("AC-1", "lapsed")
		expired["expiresAt"] = "2020-06-30T00:00:00Z"
		expired["appliedAt"] = "2020-01-01T00:00:00Z"
		doc, err := json.Marshal(map[string]interface{}{
			"name": "expired", "overrides": []interface{}{expired},
		})
		require.NoError(t, err)

		refuseErr := RefuseUnverified(doc)
		require.Error(t, refuseErr)
		assert.Contains(t, refuseErr.Error(), "expired")
	})

	t.Run("a broken chain is refused and the reason names the link", func(t *testing.T) {
		doc := chainedAmendments(t,
			waiverOverride("AC-1", "first reason"),
			waiverOverride("AC-2", "second reason"))
		tampered := retamper(t, doc, 0, "reason", "TAMPERED")

		refuseErr := RefuseUnverified(tampered)
		require.Error(t, refuseErr)
		assert.Contains(t, refuseErr.Error(), "chain is broken")
		assert.Contains(t, refuseErr.Error(), "AC-2")
	})

	t.Run("structurally invalid is refused and the reason names the field", func(t *testing.T) {
		invalid := waiverOverride("AC-1", "")
		delete(invalid, "reason")
		doc, err := json.Marshal(map[string]interface{}{
			"name": "malformed", "overrides": []interface{}{invalid},
		})
		require.NoError(t, err)

		refuseErr := RefuseUnverified(doc)
		require.Error(t, refuseErr)
		assert.Contains(t, refuseErr.Error(), "reason is required")
	})

	// A draft's stubs are deliberately incomplete, so its own remedy is more
	// useful than the schema errors they produce.
	t.Run("a draft keeps its own more specific refusal", func(t *testing.T) {
		doc, err := json.Marshal(map[string]interface{}{
			"_draft": true, "name": "draft",
			"overrides": []interface{}{map[string]interface{}{"type": "waiver"}},
		})
		require.NoError(t, err)

		refuseErr := RefuseUnverified(doc)
		require.Error(t, refuseErr)
		assert.Contains(t, refuseErr.Error(), "draft")
		assert.NotContains(t, refuseErr.Error(), "does not verify")
	})

	t.Run("unparseable JSON is refused", func(t *testing.T) {
		require.Error(t, RefuseUnverified([]byte("not json")))
	})

	// The whole point of the gate: the two commands cannot disagree.
	t.Run("refuses exactly what verify reports as failing", func(t *testing.T) {
		cases := map[string][]byte{
			"clean": chainedAmendments(t, waiverOverride("AC-1", "a"), waiverOverride("AC-2", "b")),
			"tampered": retamper(t, chainedAmendments(t,
				waiverOverride("AC-1", "a"), waiverOverride("AC-2", "b")), 0, "reason", "T"),
			"noOverrides": []byte(`{"name": "empty"}`),
			"unchained":   []byte(multiOverrideAmendments),
		}
		for name, doc := range cases {
			result, err := VerifyAmendments(doc)
			require.NoError(t, err, name)
			if result.HasErrors {
				assert.Errorf(t, RefuseUnverified(doc), "%s: verify failed but apply allowed it", name)
			} else {
				assert.NoErrorf(t, RefuseUnverified(doc), "%s: verify passed but apply refused it", name)
			}
		}
	})
}

func TestVerifyResult_FailureSummary(t *testing.T) {
	t.Run("empty when the document verifies", func(t *testing.T) {
		assert.Empty(t, (&VerifyResult{}).FailureSummary())
	})

	t.Run("names every failing dimension", func(t *testing.T) {
		r := &VerifyResult{
			ExpiredCount: 2,
			InvalidCount: 1,
			SchemaErrors: []string{"overrides.0: reason is required"},
			Chain:        ChainStatus{Established: true, Valid: false},
		}
		assert.Equal(t, "2 expired, 1 invalid, amendment chain is broken", r.FailureSummary())
	})

	t.Run("a document-level schema error is named when no override owns it", func(t *testing.T) {
		r := &VerifyResult{SchemaErrors: []string{"overrides is required"}}
		assert.Equal(t, "document is invalid", r.FailureSummary())
	})

	t.Run("an unestablished chain is not a failure", func(t *testing.T) {
		r := &VerifyResult{Chain: ChainStatus{Established: false, Valid: true}}
		assert.Empty(t, r.FailureSummary())
	})
}

// The application chain lives on the RESULTS document and accumulates: a second
// application records the once-amended state, not the original. This is the
// concept the results schema now declares, as distinct from the retired
// amendments-side "results link".
func TestMergeAmendments_ApplicationChainAccumulates(t *testing.T) {
	first, err := mergeBytes([]byte(minimalResults), []byte(minimalAmendments))
	require.NoError(t, err)

	var firstDoc map[string]interface{}
	require.NoError(t, json.Unmarshal(first, &firstDoc))
	firstLink, ok := firstDoc["preAmendmentChecksum"].(map[string]interface{})
	require.True(t, ok, "apply must stamp a root preAmendmentChecksum")
	assert.Equal(t, computeSHA256([]byte(minimalResults)), firstLink["value"],
		"the first application records the ORIGINAL document")

	second, err := mergeBytes(first, []byte(minimalAmendments))
	require.NoError(t, err)

	var secondDoc map[string]interface{}
	require.NoError(t, json.Unmarshal(second, &secondDoc))
	secondLink, ok := secondDoc["preAmendmentChecksum"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, computeSHA256(first), secondLink["value"],
		"the second application records the ONCE-AMENDED document, not the original")
	assert.NotEqual(t, firstLink["value"], secondLink["value"],
		"a second application must not leave the original hash in place")
}

// The schema contract says an apply that matches nothing leaves the document
// untouched. It did not: overrides that matched no requirement still stamped
// preAmendmentChecksum and re-stamped every effective checksum, so a fleet-wide
// amendments file applied to a host it does not cover silently rewrote that
// host's results. This is the same shape as that silent-no-op bug.
func TestMergeAmendments_NoMatchLeavesTheDocumentUntouched(t *testing.T) {
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalAmendments), &doc))
	overrides := doc["overrides"].([]interface{})
	overrides[0].(map[string]interface{})["requirementId"] = "NO-SUCH-REQUIREMENT"
	unmatched, err := json.Marshal(doc)
	require.NoError(t, err)

	out, err := mergeBytes([]byte(minimalResults), unmatched)
	require.NoError(t, err)

	var before, after map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalResults), &before))
	require.NoError(t, json.Unmarshal(out, &after))

	_, stamped := after["preAmendmentChecksum"]
	assert.False(t, stamped, "nothing matched, so nothing was amended to record")
	assert.Equal(t, before, after, "a no-match apply must not rewrite the document")
}

// The amendments-side results link is retired: one amendments document may be
// applied to many results files, so it cannot carry a single results hash.
// Nothing ever wrote the field, so the check could never fire.
func TestVerifyChain_IgnoresAnAmendmentsSideResultsLink(t *testing.T) {
	sum := computeSHA256([]byte(minimalResults))
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalAmendments), &doc))
	doc["previousChecksum"] = map[string]interface{}{"algorithm": "sha256", "value": sum}
	linked, err := json.Marshal(doc)
	require.NoError(t, err)

	matching, err := VerifyChain([]byte(minimalResults), linked)
	require.NoError(t, err)

	doc["previousChecksum"] = map[string]interface{}{
		"algorithm": "sha256",
		"value":     "0000000000000000000000000000000000000000000000000000000000000000",
	}
	mismatched, err := json.Marshal(doc)
	require.NoError(t, err)
	notMatching, err := VerifyChain([]byte(minimalResults), mismatched)
	require.NoError(t, err)

	// A field nothing writes must not change the verdict at all — not merely
	// agree on one sub-check. Deep equality is what makes this non-vacuous:
	// before the retirement these two documents produced different results.
	assert.Equal(t, matching, notMatching,
		"an amendments-side previousChecksum must not affect verification")
	assert.Empty(t, matching.MissingReqIDs)
}

func TestVerifyChain(t *testing.T) {
	// One amendments document may cover a fleet and be applied per host, so an
	// override naming an absent requirement is reported, not treated as fatal
	// by apply. Verify still surfaces it.
	t.Run("requirementIds absent from the results are listed", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(minimalAmendments), &doc))
		doc["overrides"].([]interface{})[0].(map[string]interface{})["requirementId"] = "NOT-THERE-1"
		altered, err := json.Marshal(doc)
		require.NoError(t, err)

		result, err := VerifyChain([]byte(minimalResults), altered)
		require.NoError(t, err)
		assert.Equal(t, []string{"NOT-THERE-1"}, result.MissingReqIDs)
		// Apply's gate is document-scoped and does not adopt this check.
		assert.NoError(t, RefuseUnverified(altered))
	})

	t.Run("expiry is carried through from the document check", func(t *testing.T) {
		expired := waiverOverride("AC-1", "lapsed")
		expired["expiresAt"] = "2020-06-30T00:00:00Z"
		doc, err := json.Marshal(map[string]interface{}{
			"name": "expired", "overrides": []interface{}{expired},
		})
		require.NoError(t, err)

		result, err := VerifyChain([]byte(minimalResults), doc)
		require.NoError(t, err)
		assert.Equal(t, 1, result.ExpirationResult.ExpiredCount)
		assert.True(t, result.ExpirationResult.HasErrors)
	})

	t.Run("unparseable input returns an error", func(t *testing.T) {
		_, err := VerifyChain([]byte(minimalResults), []byte("nope"))
		require.Error(t, err)

		_, err = VerifyChain([]byte("nope"), []byte(minimalAmendments))
		require.Error(t, err)
	})

	// Malformed entries in the results are skipped rather than panicking, so a
	// junk document still produces a verdict.
	t.Run("non-object baselines and requirements are skipped", func(t *testing.T) {
		junk := `{"baselines": [42, {"requirements": [7, {"id": "AC-1"}]}], "statistics": {"duration": 0.1}}`
		result, err := VerifyChain([]byte(junk), []byte(minimalAmendments))
		require.NoError(t, err)
		assert.Empty(t, result.MissingReqIDs, "AC-1 is present despite the junk entries")
	})
}

func TestChainOverrides(t *testing.T) {
	build := func() []map[string]interface{} {
		return []map[string]interface{}{
			waiverOverride("AC-1", "first"),
			waiverOverride("AC-2", "second"),
			waiverOverride("AC-3", "third"),
		}
	}

	t.Run("leaves the first unlinked and chains the rest", func(t *testing.T) {
		overrides := build()
		require.NoError(t, ChainOverrides(overrides))

		_, first := overrides[0]["previousChecksum"]
		assert.False(t, first)
		for i := 1; i < len(overrides); i++ {
			link, ok := overrides[i]["previousChecksum"].(map[string]interface{})
			require.Truef(t, ok, "override %d", i)
			assert.Equal(t, "sha256", link["algorithm"])
			assert.Equal(t, ChecksumOverride(overrides[i-1]), link["value"])
		}
	})

	t.Run("what it writes is what verify accepts", func(t *testing.T) {
		overrides := build()
		require.NoError(t, ChainOverrides(overrides))
		raw, err := json.Marshal(map[string]interface{}{"name": "chained", "overrides": overrides})
		require.NoError(t, err)

		result, err := VerifyAmendments(raw)
		require.NoError(t, err)
		assert.True(t, result.Chain.Established)
		assert.True(t, result.Chain.Valid, "%v", result.Chain.Breaks)
	})

	// A stale link on the first override would otherwise survive re-chaining and
	// be hashed into every downstream link.
	t.Run("a stale link on the first override is cleared", func(t *testing.T) {
		overrides := build()
		overrides[0]["previousChecksum"] = map[string]interface{}{"algorithm": "sha256", "value": "stale"}
		require.NoError(t, ChainOverrides(overrides))
		_, first := overrides[0]["previousChecksum"]
		assert.False(t, first)
	})

	t.Run("re-chaining is stable", func(t *testing.T) {
		overrides := build()
		require.NoError(t, ChainOverrides(overrides))
		before := overrides[2]["previousChecksum"]
		require.NoError(t, ChainOverrides(overrides))
		assert.Equal(t, before, overrides[2]["previousChecksum"])
	})

	t.Run("an empty set is a no-op", func(t *testing.T) {
		assert.NoError(t, ChainOverrides(nil))
	})

	// Fails closed: an unhashable override must abort rather than silently leave
	// the rest of the document unchained.
	t.Run("an unhashable override aborts", func(t *testing.T) {
		overrides := []map[string]interface{}{
			waiverOverride("AC-1", "first"),
			{"bad": make(chan int)},
		}
		err := ChainOverrides(overrides)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "chaining override 1")
	})
}

// MergeResult names the overrides that matched nothing, so a caller that
// expects every override to land can say which did not — the CLI's
// --require-match and the MCP tool both report them.
func TestMergeAmendments_NamesUnmatchedOverrides(t *testing.T) {
	results := []byte(`{"baselines":[{"name":"b","requirements":[{"id":"V-1","impact":0.5,"results":[{"status":"failed","startTime":"2025-01-01T00:00:00Z"}]}]}]}`)
	override := func(id string) string {
		return `{"type":"waiver","requirementId":"` + id + `","status":"passed","reason":"r","appliedBy":{"type":"email","identifier":"a@example.gov"},"appliedAt":"2025-01-01T00:00:00Z","expiresAt":"2099-12-31T00:00:00Z"}`
	}
	t.Run("an override naming an absent requirement is listed", func(t *testing.T) {
		res, err := MergeAmendments(results, []byte(`{"name":"n","overrides":[`+override("V-1")+`,`+override("ZZ-999")+`]}`))
		require.NoError(t, err)
		assert.Equal(t, 1, res.Applied)
		assert.Equal(t, 2, res.Total)
		assert.Equal(t, []string{"ZZ-999"}, res.Unmatched)
	})
	t.Run("nothing unmatched when every override lands", func(t *testing.T) {
		res, err := MergeAmendments(results, []byte(`{"name":"n","overrides":[`+override("V-1")+`]}`))
		require.NoError(t, err)
		assert.Empty(t, res.Unmatched)
	})
}

// requirementAfterMerge applies overrides to AC-1 of a timestamped minimal document
// and returns the merged requirement.
func requirementAfterMerge(t *testing.T, overrides string) map[string]interface{} {
	t.Helper()
	return requirementAfterMergeSeeded(t, nil, overrides)
}

// requirementAfterMergeSeeded is requirementAfterMerge with cached fields planted
// on AC-1 first, so a test can prove the merge replaces a stale cache rather
// than merely never writing one.
func requirementAfterMergeSeeded(t *testing.T, seed map[string]interface{}, overrides string) map[string]interface{} {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalResults), &doc))
	doc["timestamp"] = "2026-06-01T00:00:00Z"
	if len(seed) > 0 {
		target := doc["baselines"].([]interface{})[0].(map[string]interface{})
		req := target["requirements"].([]interface{})[0].(map[string]interface{})
		for k, v := range seed {
			req[k] = v
		}
	}
	results, err := json.Marshal(doc)
	require.NoError(t, err)

	merged, err := mergeBytes(results, []byte(`{"name": "conflicting", "overrides": `+overrides+`}`))
	require.NoError(t, err)
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(merged, &out))
	baseline := out["baselines"].([]interface{})[0].(map[string]interface{})
	return baseline["requirements"].([]interface{})[0].(map[string]interface{})
}

// The cached effective fields are resolved from every override the requirement
// carries, so the answer does not depend on the order overrides are applied in.
func TestMergeAmendments_GoverningOverrideSetsTheEffectiveFields(t *testing.T) {
	const applier = `"appliedBy": {"type": "email", "identifier": "admin@example.com"}`

	t.Run("the newer override governs status and disposition when it is applied first", func(t *testing.T) {
		req := requirementAfterMerge(t, `[
			{"type": "attestation", "requirementId": "AC-1", "status": "failed", "reason": "Re-tested, still failing", `+applier+`,
			 "appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"},
			{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted", `+applier+`,
			 "appliedAt": "2026-04-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}
		]`)

		require.Len(t, req["statusOverrides"], 2)
		assert.Equal(t, "failed", req["effectiveStatus"])
		assert.Equal(t, "attestation", req["disposition"])
	})

	t.Run("the newer impact override governs when it is applied first", func(t *testing.T) {
		req := requirementAfterMerge(t, `[
			{"type": "riskAdjustment", "requirementId": "AC-1", "reason": "Internet-facing", `+applier+`,
			 "impact": {"value": 0.9, "justification": "Exposed"},
			 "appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"},
			{"type": "riskAdjustment", "requirementId": "AC-1", "reason": "Isolated network", `+applier+`,
			 "impact": {"value": 0.3, "justification": "Air-gapped"},
			 "appliedAt": "2026-04-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}
		]`)

		assert.InDelta(t, 0.9, req["effectiveImpact"], 1e-9)
		assert.Equal(t, "riskAdjustment", req["disposition"])
		assert.Equal(t, "failed", req["effectiveStatus"],
			"no override carries a status, so the roll-up governs")
	})

	t.Run("an override that expired before the document timestamp governs nothing", func(t *testing.T) {
		// The requirement arrives carrying a cache from an earlier producer, so
		// the assertions below fail if the merge merely declines to write these
		// fields instead of clearing what no longer governs.
		req := requirementAfterMergeSeeded(t, map[string]interface{}{
			"effectiveImpact": 0.1,
			"disposition":     "waiver",
			"effectiveStatus": "passed",
		}, `[
			{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted", `+applier+`,
			 "impact": {"value": 0.1, "justification": "Compensating control"},
			 "appliedAt": "2026-01-01T00:00:00Z", "expiresAt": "2026-03-01T00:00:00Z"}
		]`)

		require.Len(t, req["statusOverrides"], 1, "the lapsed override stays on the record")
		assert.Equal(t, "failed", req["effectiveStatus"])
		assert.InDelta(t, 0.5, req["effectiveImpact"], 1e-9,
			"the lapsed re-score is discarded for the requirement's own impact")
		assert.NotContains(t, req, "disposition")
	})
}

// The cached effective fields are an output cache the merge must bring in line
// with the ladder, so a value a previous producer left behind is replaced, not
// preserved. Without this the cache and the effectiveChecksum stamped in the
// same merge can describe different impacts.
func TestMergeAmendments_StaleEffectiveFieldsAreReplaced(t *testing.T) {
	const applier = `"appliedBy": {"type": "email", "identifier": "admin@example.com"}`

	t.Run("a stale effectiveImpact is replaced when no override carries an impact", func(t *testing.T) {
		req := requirementAfterMergeSeeded(t, map[string]interface{}{"effectiveImpact": 0.1}, `[
			{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted", `+applier+`,
			 "appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}
		]`)

		assert.InDelta(t, 0.5, req["effectiveImpact"], 1e-9,
			"the requirement's own impact governs when no override re-scores it")

		// The cache and the checksum are two producers of the same answer, and
		// the defect this guards against was them disagreeing inside one
		// document: the cache kept 0.1 while the checksum hashed 0.5. Pinning
		// both here fails if either drifts.
		assert.Equal(t, "passed", req["effectiveStatus"])
		assert.Equal(t, "waiver", req["disposition"])
		want := sha256.Sum256([]byte(`{"status":"passed","impact":0.5,"disposition":"waiver"}`))
		checksum, ok := req["effectiveChecksum"].(map[string]interface{})
		require.True(t, ok, "the merge must stamp an effectiveChecksum")
		assert.Equal(t, hex.EncodeToString(want[:]), checksum["value"],
			"the checksum must hash the same effective fields the cache carries")
	})
}

// The cached fields and the checksum are judged at the document's own timestamp,
// not the wall clock: these fixed dates put the waiver in force at the document's
// time and expired at any run date after 2026-07-01.
func TestMergeAmendments_DatedDocumentIsJudgedAtItsOwnTimestamp(t *testing.T) {
	const docTimestamp = "2026-06-01T00:00:00Z"
	var seeded map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalResults), &seeded))
	seeded["timestamp"] = docTimestamp
	results, err := json.Marshal(seeded)
	require.NoError(t, err)

	res, err := MergeAmendments(results, []byte(`{"name": "n", "overrides": [{
		"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted",
		"appliedBy": {"type": "email", "identifier": "admin@example.com"},
		"appliedAt": "2026-01-01T00:00:00Z", "expiresAt": "2026-07-01T00:00:00Z"}]}`))
	require.NoError(t, err)
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(res.Output, &doc))
	assert.Equal(t, docTimestamp, doc["timestamp"])
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})

	assert.Equal(t, "passed", req["effectiveStatus"])
	assert.Equal(t, "waiver", req["disposition"])

	raw, err := json.Marshal(req)
	require.NoError(t, err)
	var typed hdf.EvaluatedRequirement
	require.NoError(t, json.Unmarshal(raw, &typed))
	want := diff.ComputeEffectiveChecksum(typed, docTimestamp)
	require.NotNil(t, want)
	assert.Equal(t, want.Value, req["effectiveChecksum"].(map[string]interface{})["value"],
		"the checksum must hash the posture at the document's timestamp")
}

// mergedAC1 merges overrides into undated results and returns requirement AC-1.
func mergedAC1(t *testing.T, results []byte, overrides string) map[string]interface{} {
	t.Helper()
	res, err := MergeAmendments(results, []byte(`{"name": "n", "overrides": `+overrides+`}`))
	require.NoError(t, err)
	var in, doc map[string]interface{}
	require.NoError(t, json.Unmarshal(results, &in))
	require.NoError(t, json.Unmarshal(res.Output, &doc))
	_, hadKey := in["timestamp"]
	ts, hasKey := doc["timestamp"]
	assert.Equal(t, hadKey, hasKey, "the merge must not add or drop the timestamp key")
	assert.Nil(t, ts, "the merge must not invent a timestamp for an undated document")
	baseline := doc["baselines"].([]interface{})[0].(map[string]interface{})
	return baseline["requirements"].([]interface{})[0].(map[string]interface{})
}

// A document that records no timestamp, or a null one, is judged at the time of the
// merge, the same instant the refusal gate uses, and the cached fields and the
// checksum read that instant once so they agree.
func TestMergeAmendments_UndatedDocumentIsJudgedAtTheTimeOfTheMerge(t *testing.T) {
	const applier = `"appliedBy": {"type": "email", "identifier": "admin@example.com"}`

	var nullDoc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalResults), &nullDoc))
	nullDoc["timestamp"] = nil
	nullTimestamp, err := json.Marshal(nullDoc)
	require.NoError(t, err)

	for _, undated := range []struct {
		name    string
		results []byte
	}{
		{"with no timestamp key", []byte(minimalResults)},
		{"with a null timestamp", nullTimestamp},
	} {
		t.Run(undated.name, func(t *testing.T) {
			t.Run("an override not yet expired governs", func(t *testing.T) {
				req := mergedAC1(t, undated.results, `[
					{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted", `+applier+`,
					 "appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`)
				assert.Equal(t, "passed", req["effectiveStatus"])
				assert.Equal(t, "waiver", req["disposition"])
				want := sha256.Sum256([]byte(`{"status":"passed","impact":0.5,"disposition":"waiver"}`))
				assert.Equal(t, hex.EncodeToString(want[:]), req["effectiveChecksum"].(map[string]interface{})["value"])
			})

			t.Run("an override that has expired governs nothing", func(t *testing.T) {
				req := mergedAC1(t, undated.results, `[
					{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted", `+applier+`,
					 "appliedAt": "2019-01-01T00:00:00Z", "expiresAt": "2020-01-01T00:00:00Z"}]`)
				assert.Equal(t, "failed", req["effectiveStatus"])
				assert.NotContains(t, req, "disposition")
				want := sha256.Sum256([]byte(`{"status":"failed","impact":0.5,"disposition":null}`))
				assert.Equal(t, hex.EncodeToString(want[:]), req["effectiveChecksum"].(map[string]interface{})["value"])
			})
		})
	}
}

// The cached effective fields are written from the merge or not at all: a
// timestamp that cannot be read, or a requirement that cannot be typed, fails
// the merge rather than counting the override applied over a stale cache.
func TestMergeAmendments_FailsWhenTheEffectiveFieldsCannotBeResolved(t *testing.T) {
	const waiver = `{"name": "n", "overrides": [{
		"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted",
		"appliedBy": {"type": "email", "identifier": "admin@example.com"},
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]}`

	withTimestamp := func(t *testing.T, ts interface{}) []byte {
		t.Helper()
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(minimalResults), &doc))
		doc["timestamp"] = ts
		out, err := json.Marshal(doc)
		require.NoError(t, err)
		return out
	}

	for _, tc := range []struct {
		name string
		ts   interface{}
	}{
		{"an unparseable string", "last Tuesday"},
		{"an empty string", ""},
		{"a non-string", 20260601},
	} {
		t.Run("a timestamp that is "+tc.name, func(t *testing.T) {
			res, err := MergeAmendments(withTimestamp(t, tc.ts), []byte(waiver))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "timestamp")
			assert.Nil(t, res.Output, "a failed merge must emit no document")
		})
	}

	t.Run("an override whose appliedAt is a bare date", func(t *testing.T) {
		const dateOnly = `{"name": "n", "overrides": [{
			"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "Risk accepted",
			"appliedBy": {"type": "email", "identifier": "admin@example.com"},
			"appliedAt": "2026-05-01", "expiresAt": "2099-12-31T00:00:00Z"}]}`
		res, err := MergeAmendments(withTimestamp(t, "2026-06-01T00:00:00Z"), []byte(dateOnly))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "AC-1")
		assert.Nil(t, res.Output, "a failed merge must emit no document")
	})
}

// The inline Status_Override defines justification, cvss and externalReferences,
// so an override carrying them must arrive with them: dropping them loses the
// controlled-vocabulary reason a VEX not_affected statement was accepted, the
// scoring behind a riskAdjustment, and the advisory it came from.
func TestMergeAmendments_CarriesJustificationCvssAndExternalReferences(t *testing.T) {
	// REQ-001 is the requirement the shared minimal results document carries. That
	// document is used rather than the minimalResults const above because it is
	// schema-valid, which the validation assertion below depends on.
	const amendments = `{
		"name": "vex-derived",
		"overrides": [{
			"type": "falsePositive",
			"requirementId": "REQ-001",
			"status": "passed",
			"reason": "The vulnerable function is not reachable from any entry point",
			"appliedBy": {"type": "email", "identifier": "assessor@example.com"},
			"appliedAt": "2026-01-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z",
			"justification": "vulnerable_code_not_in_execute_path",
			"cvss": {"version": "3.1", "baseScore": 10, "baseVector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
			"externalReferences": [{"sourceName": "CISA", "href": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}]
		}]
	}`

	merged, err := mergeBytes(fixtures.Results.Minimal, []byte(amendments))
	require.NoError(t, err)

	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(merged, &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	overrides := req["statusOverrides"].([]interface{})
	require.Len(t, overrides, 1)
	so := overrides[0].(map[string]interface{})

	assert.Equal(t, "vulnerable_code_not_in_execute_path", so["justification"])
	assert.Equal(t, map[string]interface{}{
		"version":    "3.1",
		"baseScore":  float64(10),
		"baseVector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
	}, so["cvss"])
	assert.Equal(t, []interface{}{map[string]interface{}{
		"sourceName": "CISA",
		"href":       "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
	}}, so["externalReferences"])

	// The inline type closes unevaluatedProperties, so carrying a field it does
	// not define would make the merged document invalid.
	result := validators.ValidateResults(merged)
	assert.True(t, result.Valid, "merged document must validate: %v", result.Errors)
}

// The inline Status_Override closes unevaluatedProperties, so a field only the
// standalone override defines must not be copied: carrying one would emit a
// document that fails its own schema.
func TestMergeAmendments_LeavesStandaloneOnlyFieldsOutOfTheInlineOverride(t *testing.T) {
	const amendments = `{
		"name": "routing-fields",
		"overrides": [{
			"type": "waiver",
			"requirementId": "REQ-001",
			"baselineRef": "Minimal Baseline",
			"status": "passed",
			"reason": "Risk accepted pending remediation",
			"appliedBy": {"type": "email", "identifier": "assessor@example.com"},
			"appliedAt": "2026-01-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z",
			"componentRef": "11111111-2222-3333-4444-555555555555",
			"inheritedFrom": "99999999-8888-7777-6666-555555555555",
			"affectedPackages": [{"purl": "pkg:maven/org.example/thing@1.0.0"}],
			"milestones": [{"description": "Upgrade the dependency", "estimatedCompletion": "2099-06-30T00:00:00Z", "status": "pending"}]
		}]
	}`

	merged, err := mergeBytes(fixtures.Results.Minimal, []byte(amendments))
	require.NoError(t, err)

	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(merged, &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	overrides := req["statusOverrides"].([]interface{})
	require.Len(t, overrides, 1)
	so := overrides[0].(map[string]interface{})

	for _, standaloneOnly := range []string{
		"requirementId", "baselineRef", "componentRef", "inheritedFrom", "affectedPackages", "milestones",
	} {
		assert.NotContains(t, so, standaloneOnly,
			"the inline override does not define this field, so copying it would invalidate the document")
	}

	// Fields the override simply did not carry stay absent rather than arriving empty.
	for _, notSupplied := range []string{"justification", "cvss", "externalReferences", "evidence", "signature"} {
		assert.NotContains(t, so, notSupplied, "an unsupplied field must not be invented")
	}

	result := validators.ValidateResults(merged)
	assert.True(t, result.Valid, "merged document must validate: %v", result.Errors)
}

// twoRequirementDoc is minimalResults with a copy of AC-1 as AC-2, seeded with
// extra fields; minimalAmendments then amends AC-1 only.
func twoRequirementDoc(t *testing.T, secondSeed string) []byte {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(minimalResults), &doc))
	doc["timestamp"] = "2026-06-01T00:00:00Z"
	baseline := doc["baselines"].([]interface{})[0].(map[string]interface{})
	first := baseline["requirements"].([]interface{})[0].(map[string]interface{})

	raw, err := json.Marshal(first)
	require.NoError(t, err)
	var second map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &second))
	second["id"] = "AC-2"
	if secondSeed != "" {
		var seed map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte("{"+secondSeed+"}"), &seed))
		for k, v := range seed {
			second[k] = v
		}
	}
	baseline["requirements"] = []interface{}{first, second}

	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return out
}

func unamendedRequirement(t *testing.T, merged []byte) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	require.NoError(t, json.Unmarshal(merged, &out))
	reqs := out["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})
	require.Len(t, reqs, 2)
	second := reqs[1].(map[string]interface{})
	require.Equal(t, "AC-2", second["id"], "the second requirement is the unamended one")
	return second
}

// A merge that applies an override anywhere re-stamps the effective checksum on
// EVERY requirement, so one the amendment never mentions that has overrides or a
// cache must have its cached fields resolved from the same ladder call. The defect
// this guards against left a stale effectiveStatus beside a checksum that hashed
// the recomputed one, so the document disagreed with itself.
//
// Only effectiveStatus moves: ComputeEffectiveImpact and ComputeDisposition read
// a stored value as a documented fallback when a requirement carries no
// overrides, so resolving echoes those back unchanged.
func TestMergeAmendments_UnamendedRequirementCacheAgreesWithItsChecksum(t *testing.T) {
	const staleCache = `"effectiveStatus": "passed", "effectiveImpact": 0.1, "disposition": "waiver"`

	t.Run("a stale cached status on an unamended requirement is resolved, not left to contradict its checksum", func(t *testing.T) {
		merged, err := mergeBytes(twoRequirementDoc(t, staleCache), []byte(minimalAmendments))
		require.NoError(t, err)
		second := unamendedRequirement(t, merged)

		assert.Equal(t, "failed", second["effectiveStatus"],
			"the stored status is never read, so an unoverridden failed result rolls up to failed")
		assert.InDelta(t, 0.1, second["effectiveImpact"], 1e-9,
			"with no overrides the stored impact is the ladder's documented fallback, so it is echoed back")
		assert.Equal(t, "waiver", second["disposition"],
			"with no overrides the stored disposition is likewise a fallback, not recomputed")

		// The cache and the checksum are two producers of one answer; this fails
		// if either drifts from the ladder.
		want := sha256.Sum256([]byte(`{"status":"failed","impact":0.1,"disposition":"waiver"}`))
		checksum, ok := second["effectiveChecksum"].(map[string]interface{})
		require.True(t, ok, "the merge stamps a checksum on every requirement")
		assert.Equal(t, hex.EncodeToString(want[:]), checksum["value"],
			"the checksum must hash the same effective fields the cache now carries")
	})

	t.Run("a single stale cached field is enough to refresh all three", func(t *testing.T) {
		merged, err := mergeBytes(twoRequirementDoc(t, `"effectiveStatus": "passed"`), []byte(minimalAmendments))
		require.NoError(t, err)
		second := unamendedRequirement(t, merged)

		assert.Equal(t, "failed", second["effectiveStatus"])
		assert.InDelta(t, 0.5, second["effectiveImpact"], 1e-9)
		assert.NotContains(t, second, "disposition")
	})

	t.Run("an unamended requirement carrying its own overrides is resolved", func(t *testing.T) {
		const ownWaiver = `"statusOverrides": [{"type": "waiver", "status": "passed",
			"reason": "Risk accepted", "appliedAt": "2026-03-01T00:00:00Z",
			"appliedBy": {"type": "email", "identifier": "admin@example.com"},
			"expiresAt": "2099-12-31T00:00:00Z"}]`
		merged, err := mergeBytes(twoRequirementDoc(t, ownWaiver), []byte(minimalAmendments))
		require.NoError(t, err)
		second := unamendedRequirement(t, merged)

		assert.Equal(t, "passed", second["effectiveStatus"])
		assert.InDelta(t, 0.5, second["effectiveImpact"], 1e-9)
		assert.Equal(t, "waiver", second["disposition"])
	})
}

// A requirement with no overrides and no cached effective field has nothing a
// checksum could contradict, so the merge adds only the checksum, matching what
// the importers write.
func TestMerge_LeavesUnamendedRequirementsWithoutCachedFields(t *testing.T) {
	results := twoRequirementDoc(t, "")
	var before map[string]interface{}
	require.NoError(t, json.Unmarshal(results, &before))
	beforeReq := before["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[1].(map[string]interface{})

	merged, err := mergeBytes(results, []byte(minimalAmendments))
	require.NoError(t, err)
	afterReq := unamendedRequirement(t, merged)

	for _, absent := range []string{"effectiveStatus", "effectiveImpact", "disposition"} {
		assert.NotContains(t, afterReq, absent, "nothing amended this requirement, so it gains no %s", absent)
	}

	// Assert the checksum is present before dropping it: deleting an absent key
	// is a no-op, so the comparison below would pass if the stamp stopped running.
	require.Contains(t, afterReq, "effectiveChecksum", "the merge stamps every requirement")
	delete(afterReq, "effectiveChecksum")
	assert.Equal(t, beforeReq, afterReq,
		"nothing but the checksum may change on a requirement no override touched")
}
