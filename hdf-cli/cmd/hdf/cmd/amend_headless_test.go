package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixedNow is a deterministic clock for tests.
func fixedNow() time.Time {
	return time.Date(2026, 5, 28, 12, 0, 0, 0, time.UTC)
}

// --- parseSpecInput ---

func TestParseSpecInput_Array(t *testing.T) {
	data := []byte(`[
		{"type":"attestation","requirementId":"AC-1","reason":"ok","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}
	]`)
	specs, envelope, err := parseSpecInput(data)
	require.NoError(t, err)
	require.Len(t, specs, 1)
	assert.Equal(t, "attestation", specs[0]["type"])
	assert.Nil(t, envelope)
}

func TestParseSpecInput_Envelope(t *testing.T) {
	data := []byte(`{
		"name":"Custom Name",
		"approvedBy":{"type":"email","identifier":"ao@b.gov"},
		"overrides":[{"type":"waiver","requirementId":"AC-1","reason":"ok","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}]
	}`)
	specs, envelope, err := parseSpecInput(data)
	require.NoError(t, err)
	require.Len(t, specs, 1)
	require.NotNil(t, envelope)
	assert.Equal(t, "Custom Name", envelope["name"])
}

func TestParseSpecInput_EmptyArray(t *testing.T) {
	_, _, err := parseSpecInput([]byte(`[]`))
	require.Error(t, err)
}

func TestParseSpecInput_Garbage(t *testing.T) {
	_, _, err := parseSpecInput([]byte(`not json`))
	require.Error(t, err)
}

// --- fattenOverrideSpec ---

func TestFattenOverrideSpec_AppliedBySugar(t *testing.T) {
	spec := map[string]interface{}{
		"type": "attestation", "requirementId": "AC-1", "reason": "verified",
		"appliedBy": "assessor@agency.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	id, ok := out["appliedBy"].(map[string]interface{})
	require.True(t, ok, "appliedBy string should expand to an Identity object")
	assert.Equal(t, "email", id["type"])
	assert.Equal(t, "assessor@agency.gov", id["identifier"])
}

func TestFattenOverrideSpec_AppliedBySugarSimple(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": "jdoe", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	id := out["appliedBy"].(map[string]interface{})
	assert.Equal(t, "simple", id["type"])
}

func TestFattenOverrideSpec_AppliedByObjectKept(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": map[string]interface{}{"type": "username", "identifier": "svc"},
		"expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	id := out["appliedBy"].(map[string]interface{})
	assert.Equal(t, "username", id["type"])
}

func TestFattenOverrideSpec_AppliedAtDefaultsToNow(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "2026-05-28T12:00:00Z", out["appliedAt"])
}

func TestFattenOverrideSpec_AppliedAtKept(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": "a@b.gov", "appliedAt": "2026-01-02T03:04:05Z", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "2026-01-02T03:04:05Z", out["appliedAt"])
}

func TestFattenOverrideSpec_RelativeExpiry(t *testing.T) {
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1", "impact": 0.4,
		"reason": "internal only", "appliedBy": "a@b.gov", "expiresAt": "1y",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	exp, _ := out["expiresAt"].(string)
	assert.True(t, strings.HasPrefix(exp, "2027-05-28"), "1y from 2026-05-28 should resolve to 2027-05-28*, got %q", exp)
	assert.True(t, strings.HasSuffix(exp, "Z"), "expiry should be a full date-time")
}

func TestFattenOverrideSpec_AbsoluteDateTimeExpiryKept(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": "a@b.gov", "expiresAt": "2027-03-04T05:06:07Z", "status": "passed",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "2027-03-04T05:06:07Z", out["expiresAt"])
}

func TestFattenOverrideSpec_ImpactNumberSugar(t *testing.T) {
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1", "impact": 0.42,
		"reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	imp, ok := out["impact"].(map[string]interface{})
	require.True(t, ok, "numeric impact should expand to {value}")
	assert.InDelta(t, 0.42, imp["value"], 0.0001)
}

func TestFattenOverrideSpec_ImpactObjectKept(t *testing.T) {
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1",
		"impact": map[string]interface{}{"value": 0.3},
		"reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	imp := out["impact"].(map[string]interface{})
	assert.InDelta(t, 0.3, imp["value"], 0.0001)
}

func TestFattenOverrideSpec_DefaultStatusByType(t *testing.T) {
	// waiver with no explicit status gets the type default so the schema anyOf is satisfied.
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x",
		"appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "passed", out["status"])
}

func TestFattenOverrideSpec_ExplicitStatusKept(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "status": "notApplicable",
		"appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "notApplicable", out["status"])
}

func TestFattenOverrideSpec_RiskAdjustmentNoStatusWhenImpact(t *testing.T) {
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1", "impact": 0.3,
		"reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	_, hasStatus := out["status"]
	assert.False(t, hasStatus, "riskAdjustment with impact should not get a status")
}

func TestFattenOverrideSpec_MissingType(t *testing.T) {
	spec := map[string]interface{}{
		"requirementId": "AC-1", "reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_InvalidType(t *testing.T) {
	spec := map[string]interface{}{
		"type": "bogus", "requirementId": "AC-1", "reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_MissingRequirementID(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_MissingExpiresAt(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "appliedBy": "a@b.gov",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_CarriesThroughExtraFields(t *testing.T) {
	// cvss/evidence/milestones are passed through verbatim — fatten is type-agnostic.
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1", "impact": 0.4,
		"reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
		"cvss":     map[string]interface{}{"version": "4.0", "baseScore": 9.8},
		"evidence": []interface{}{map[string]interface{}{"type": "url", "data": "https://x"}},
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	assert.Contains(t, out, "cvss")
	assert.Contains(t, out, "evidence")
}

func TestFattenOverrideSpec_MissingAppliedBy(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_EmptyAppliedBy(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "appliedBy": "", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_InvalidAppliedByType(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "appliedBy": 42, "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_MissingReason(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_InvalidRelativeExpiry(t *testing.T) {
	spec := map[string]interface{}{
		"type": "waiver", "requirementId": "AC-1", "reason": "x", "appliedBy": "a@b.gov", "expiresAt": "soon",
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
}

func TestFattenOverrideSpec_ImpactJSONNumberSugar(t *testing.T) {
	// json.Number arrives when the spec is decoded with UseNumber (envelope path
	// preserves the raw type); ensure it still expands to {value}.
	spec := map[string]interface{}{
		"type": "riskAdjustment", "requirementId": "CVE-1", "impact": json.Number("0.55"),
		"reason": "x", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01",
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	imp := out["impact"].(map[string]interface{})
	assert.InDelta(t, 0.55, imp["value"], 0.0001)
}

// --- buildAmendmentsFromSpecs ---

func TestBuildAmendmentsFromSpecs_MultipleTypes(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "attestation", "requirementId": "SV-1", "status": "passed", "reason": "reviewed firewall", "appliedBy": "assessor@agency.gov", "expiresAt": "2027-01-01"},
		{"type": "waiver", "requirementId": "SV-2", "status": "notApplicable", "reason": "compensating control", "appliedBy": "ao@agency.gov", "expiresAt": "2027-02-01"},
		{"type": "riskAdjustment", "requirementId": "CVE-2021-44228", "impact": 0.42, "reason": "JNDI disabled", "appliedBy": "secops@agency.gov", "expiresAt": "6m"},
	}
	doc, err := buildAmendmentsFromSpecs(specs, nil, fixedNow())
	require.NoError(t, err)

	overrides := doc["overrides"].([]map[string]interface{})
	require.Len(t, overrides, 3)
	assert.Equal(t, "attestation", overrides[0]["type"])
	assert.Equal(t, "waiver", overrides[1]["type"])
	assert.Equal(t, "riskAdjustment", overrides[2]["type"])

	// Output must validate against the hdf-amendments schema.
	raw, marshalErr := json.Marshal(doc)
	require.NoError(t, marshalErr)
	res := validators.ValidateAmendments(raw)
	assert.True(t, res.Valid, "headless output must be schema-valid; errors: %v", res.Errors)
}

func TestBuildAmendmentsFromSpecs_PreviousChecksumChain(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "waiver", "requirementId": "SV-1", "status": "passed", "reason": "a", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01"},
		{"type": "waiver", "requirementId": "SV-2", "status": "passed", "reason": "b", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01"},
	}
	doc, err := buildAmendmentsFromSpecs(specs, nil, fixedNow())
	require.NoError(t, err)
	overrides := doc["overrides"].([]map[string]interface{})

	_, firstHasChecksum := overrides[0]["previousChecksum"]
	assert.False(t, firstHasChecksum, "first override has no previousChecksum")

	chk, ok := overrides[1]["previousChecksum"].(map[string]interface{})
	require.True(t, ok, "second override must chain to the first")
	assert.Equal(t, "sha256", chk["algorithm"])
	assert.NotEmpty(t, chk["value"])
}

func TestBuildAmendmentsFromSpecs_DerivesName(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "waiver", "requirementId": "SV-1", "status": "passed", "reason": "a", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01"},
	}
	doc, err := buildAmendmentsFromSpecs(specs, nil, fixedNow())
	require.NoError(t, err)
	name, _ := doc["name"].(string)
	assert.Contains(t, name, "waiver")
}

func TestBuildAmendmentsFromSpecs_EnvelopeNameKept(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "waiver", "requirementId": "SV-1", "status": "passed", "reason": "a", "appliedBy": "a@b.gov", "expiresAt": "2027-01-01"},
	}
	envelope := map[string]interface{}{
		"name":        "Portal Q1 Waivers",
		"description": "quarterly review",
		"approvedBy":  map[string]interface{}{"type": "email", "identifier": "ao@agency.gov"},
	}
	doc, err := buildAmendmentsFromSpecs(specs, envelope, fixedNow())
	require.NoError(t, err)
	assert.Equal(t, "Portal Q1 Waivers", doc["name"])
	assert.Equal(t, "quarterly review", doc["description"])
	assert.Contains(t, doc, "approvedBy")

	raw, _ := json.Marshal(doc)
	res := validators.ValidateAmendments(raw)
	assert.True(t, res.Valid, "envelope output must be schema-valid; errors: %v", res.Errors)
}

func TestBuildAmendmentsFromSpecs_InvalidSpecPropagates(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "waiver", "requirementId": "SV-1", "reason": "a", "appliedBy": "a@b.gov"}, // no expiresAt
	}
	_, err := buildAmendmentsFromSpecs(specs, nil, fixedNow())
	require.Error(t, err)
}

// --- buildDraftFromResults ---

func draftResultsDoc() map[string]interface{} {
	var doc map[string]interface{}
	_ = json.Unmarshal([]byte(testResults), &doc)
	return doc
}

func TestBuildDraftFromResults_EmitsStubsWithMarker(t *testing.T) {
	doc := draftResultsDoc()
	draft, err := buildDraftFromResults(doc, "attestation", "", "", "1y", fixedNow())
	require.NoError(t, err)

	marker, _ := draft["_draft"].(bool)
	assert.True(t, marker, "draft must carry the _draft marker")

	overrides := draft["overrides"].([]map[string]interface{})
	require.Len(t, overrides, 1)
	stub := overrides[0]
	assert.Equal(t, "attestation", stub["type"])
	assert.Equal(t, "AC-1", stub["requirementId"])
	assert.Equal(t, "", stub["reason"], "reason is left blank for the author")
	assert.Contains(t, stub, "_label", "stub carries a human-readable label")
	exp, _ := stub["expiresAt"].(string)
	assert.True(t, strings.HasPrefix(exp, "2027-05-28"), "expiresAt resolved from --expires")
}

func TestBuildDraftFromResults_RiskAdjustmentStub(t *testing.T) {
	doc := draftResultsDoc()
	draft, err := buildDraftFromResults(doc, "riskAdjustment", "", "", "", fixedNow())
	require.NoError(t, err)
	stub := draft["overrides"].([]map[string]interface{})[0]
	imp, ok := stub["impact"].(map[string]interface{})
	require.True(t, ok, "riskAdjustment stub gets an impact placeholder")
	assert.Contains(t, imp, "value")
	assert.NotContains(t, stub, "cvss", "non-CVE riskAdjustment must not scaffold cvss")
}

// An operationalRequirement adjudicates nothing, so its stub must not scaffold
// the status placeholder the other types get: the schema forbids the key, and
// a blank one would have to be deleted rather than filled in.
func TestBuildDraftFromResults_OperationalRequirementStub(t *testing.T) {
	doc := draftResultsDoc()
	draft, err := buildDraftFromResults(doc, "operationalRequirement", "", "", "", fixedNow())
	require.NoError(t, err)
	stub := draft["overrides"].([]map[string]interface{})[0]
	assert.NotContains(t, stub, "status")
	assert.NotContains(t, stub, "impact")
	assert.Contains(t, stub, "reason")
}

func TestBuildDraftFromResults_RiskAdjustmentStub_CveEcosystem(t *testing.T) {
	doc := map[string]interface{}{
		"baselines": []interface{}{
			map[string]interface{}{
				"name": "container-vuln-scan",
				"requirements": []interface{}{
					map[string]interface{}{
						"id":           "CVE-2021-44228",
						"title":        "Log4Shell",
						"impact":       0.98,
						"descriptions": []interface{}{map[string]interface{}{"label": "default", "data": "Log4j2 JNDI RCE"}},
						"results":      []interface{}{map[string]interface{}{"status": "failed", "codeDesc": "log4j-core 2.14.1"}},
						"cvss": []interface{}{
							map[string]interface{}{
								"version":      "3.1",
								"source":       "CVE-2021-44228",
								"baseVector":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
								"baseScore":    10.0,
								"baseSeverity": "critical",
							},
						},
					},
				},
			},
		},
	}
	draft, err := buildDraftFromResults(doc, "riskAdjustment", "", "", "", fixedNow())
	require.NoError(t, err)
	stub := draft["overrides"].([]map[string]interface{})[0]
	cvss, ok := stub["cvss"].(map[string]interface{})
	require.True(t, ok, "CVE-ecosystem riskAdjustment must scaffold a cvss block")
	assert.Equal(t, "3.1", cvss["version"], "version is prefilled from the source finding")
	assert.Equal(t, "CVE-2021-44228", cvss["source"], "source is prefilled from the source finding")
	for _, k := range []string{"threatVector", "environmentalVector", "supplementalVector", "computedScore", "computedSeverity"} {
		_, present := cvss[k]
		assert.True(t, present, "cvss scaffold should include %s", k)
	}
	_, hasBase := cvss["baseVector"]
	assert.False(t, hasBase, "draft must not pre-fill baseVector — base belongs to the finding")
}

func TestBuildDraftFromResults_StatusFilter(t *testing.T) {
	doc := draftResultsDoc()
	// The only requirement is failed; filtering for passed should yield nothing.
	draft, err := buildDraftFromResults(doc, "waiver", "passed", "", "", fixedNow())
	require.NoError(t, err)
	overrides, _ := draft["overrides"].([]map[string]interface{})
	assert.Empty(t, overrides)
}

func TestBuildDraftFromResults_SelectFilter(t *testing.T) {
	doc := draftResultsDoc()
	draft, err := buildDraftFromResults(doc, "waiver", "", "access control", "", fixedNow())
	require.NoError(t, err)
	overrides := draft["overrides"].([]map[string]interface{})
	require.Len(t, overrides, 1, "select substring should match the requirement title")

	draft2, err := buildDraftFromResults(doc, "waiver", "", "nonexistent", "", fixedNow())
	require.NoError(t, err)
	assert.Empty(t, draft2["overrides"].([]map[string]interface{}))
}

func TestBuildDraftFromResults_InvalidType(t *testing.T) {
	doc := draftResultsDoc()
	_, err := buildDraftFromResults(doc, "bogus", "", "", "", fixedNow())
	require.Error(t, err)
}

func TestParseSpecInput_EnvelopeNoOverrides(t *testing.T) {
	_, _, err := parseSpecInput([]byte(`{"name":"x"}`))
	require.Error(t, err)
}

func TestParseSpecInput_EnvelopeOverrideNotObject(t *testing.T) {
	_, _, err := parseSpecInput([]byte(`{"name":"x","overrides":["nope"]}`))
	require.Error(t, err)
}

func TestParseSpecInput_Empty(t *testing.T) {
	_, _, err := parseSpecInput([]byte("   "))
	require.Error(t, err)
}

func TestResolveDraftExpiry(t *testing.T) {
	now := fixedNow()
	got, err := resolveDraftExpiry("", now)
	require.NoError(t, err)
	assert.Equal(t, "", got)

	got, err = resolveDraftExpiry("2027-04-05T06:07:08Z", now)
	require.NoError(t, err)
	assert.Equal(t, "2027-04-05T06:07:08Z", got)

	got, err = resolveDraftExpiry("2028-01-01", now)
	require.NoError(t, err)
	assert.Equal(t, "2028-01-01T23:59:59Z", got)

	_, err = resolveDraftExpiry("whenever", now)
	require.Error(t, err)
}

func TestBuildDraftFromResults_InvalidExpires(t *testing.T) {
	doc := draftResultsDoc()
	_, err := buildDraftFromResults(doc, "waiver", "", "", "whenever", fixedNow())
	require.Error(t, err)
}

func TestBuildDraftFromResults_PoamStub(t *testing.T) {
	doc := draftResultsDoc()
	draft, err := buildDraftFromResults(doc, "poam", "", "", "", fixedNow())
	require.NoError(t, err)
	stub := draft["overrides"].([]map[string]interface{})[0]
	assert.Contains(t, stub, "milestones")
	assert.Contains(t, stub, "status")
}

func TestReadSpecInput_File(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "s.json")
	require.NoError(t, os.WriteFile(p, []byte(`[]`), 0o600))
	data, err := readSpecInput(p)
	require.NoError(t, err)
	assert.Equal(t, "[]", string(data))
}

func TestReadSpecInput_MissingFile(t *testing.T) {
	_, err := readSpecInput(filepath.Join(t.TempDir(), "nope.json"))
	require.Error(t, err)
}

// withStdin temporarily replaces os.Stdin with a pipe carrying content, so the
// "-"/non-TTY stdin path can be exercised in tests.
func withStdin(t *testing.T, content string, fn func()) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig }()
	go func() {
		_, _ = w.WriteString(content)
		_ = w.Close()
	}()
	fn()
}

func TestReadSpecInput_Stdin(t *testing.T) {
	withStdin(t, `[]`, func() {
		data, err := readSpecInput("-")
		require.NoError(t, err)
		assert.Equal(t, "[]", string(data))
	})
}

func TestRunAmendCreateHeadless_FromStdin(t *testing.T) {
	spec := `[{"type":"waiver","requirementId":"AC-1","status":"passed","reason":"x","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}]`
	out := filepath.Join(t.TempDir(), "out.json")
	withStdin(t, spec, func() {
		require.NoError(t, runAmendCreateHeadless("-", out))
	})
	data, _ := os.ReadFile(out) //nolint:gosec // test reads temp file it wrote
	res := validators.ValidateAmendments(data)
	assert.True(t, res.Valid, "stdin headless output must be schema-valid; errors: %v", res.Errors)
}

func TestRunAmendCreateHeadless_InvalidSpec(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "s.json")
	// Missing expiresAt → fatten fails before write.
	require.NoError(t, os.WriteFile(p, []byte(`[{"type":"waiver","requirementId":"AC-1","reason":"x","appliedBy":"a@b.gov"}]`), 0o600))
	err := runAmendCreateHeadless(p, filepath.Join(tmp, "out.json"))
	require.Error(t, err)
}

func TestRunAmendCreateHeadless_Envelope(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "s.json")
	out := filepath.Join(tmp, "out.json")
	spec := `{"name":"Named Doc","overrides":[{"type":"waiver","requirementId":"AC-1","status":"passed","reason":"x","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}]}`
	require.NoError(t, os.WriteFile(p, []byte(spec), 0o600))
	require.NoError(t, runAmendCreateHeadless(p, out))

	data, _ := os.ReadFile(out) //nolint:gosec // test reads temp file it wrote
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &doc))
	assert.Equal(t, "Named Doc", doc["name"])
}

func TestRunAmendCreateHeadless_Stdout(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "s.json")
	require.NoError(t, os.WriteFile(p, []byte(`[{"type":"waiver","requirementId":"AC-1","status":"passed","reason":"x","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}]`), 0o600))
	require.NoError(t, runAmendCreateHeadless(p, "")) // outputPath="" → stdout
}

func TestRunAmendCreateHeadless_SchemaValidationFails(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "s.json")
	// Fatten succeeds (we don't gate status enum), but an invalid status value
	// must be caught by schema validation before writing.
	require.NoError(t, os.WriteFile(p, []byte(`[{"type":"waiver","requirementId":"AC-1","status":"bogusStatus","reason":"x","appliedBy":"a@b.gov","expiresAt":"2027-01-01"}]`), 0o600))
	err := runAmendCreateHeadless(p, filepath.Join(tmp, "out.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "schema validation")
}

func TestRunAmendDraft_Stdout(t *testing.T) {
	tmp := t.TempDir()
	rp := filepath.Join(tmp, "r.json")
	require.NoError(t, os.WriteFile(rp, []byte(testResults), 0o600))
	require.NoError(t, runAmendDraft(rp, "waiver", "", "", "1y", "")) // stdout
}

func TestRunAmendDraft_MissingResults(t *testing.T) {
	err := runAmendDraft(filepath.Join(t.TempDir(), "nope.json"), "waiver", "", "", "", "")
	require.Error(t, err)
}

func TestRunAmendDraft_InvalidType(t *testing.T) {
	tmp := t.TempDir()
	rp := filepath.Join(tmp, "r.json")
	require.NoError(t, os.WriteFile(rp, []byte(testResults), 0o600))
	err := runAmendDraft(rp, "bogus", "", "", "", filepath.Join(tmp, "d.json"))
	require.Error(t, err)
}

// --- end-to-end through the cobra command ---

func TestAmendCreateHeadless_E2E(t *testing.T) {
	tmp := t.TempDir()
	specPath := filepath.Join(tmp, "spec.json")
	outPath := filepath.Join(tmp, "out.json")
	spec := `[
		{"type":"attestation","requirementId":"SV-1","status":"passed","reason":"reviewed","appliedBy":"assessor@agency.gov","expiresAt":"1y"},
		{"type":"waiver","requirementId":"SV-2","status":"notApplicable","reason":"compensating control","appliedBy":"ao@agency.gov","expiresAt":"2027-02-01"}
	]`
	require.NoError(t, os.WriteFile(specPath, []byte(spec), 0o600))

	err := runAmendCreateHeadless(specPath, outPath)
	require.NoError(t, err)

	out, readErr := os.ReadFile(outPath) //nolint:gosec // test reads temp file it wrote
	require.NoError(t, readErr)
	res := validators.ValidateAmendments(out)
	assert.True(t, res.Valid, "headless E2E output must be schema-valid; errors: %v", res.Errors)
}

func TestAmendDraft_E2E_RejectedByApplyUntilCompleted(t *testing.T) {
	tmp := t.TempDir()
	resultsPath := filepath.Join(tmp, "results.json")
	draftPath := filepath.Join(tmp, "draft.json")
	require.NoError(t, os.WriteFile(resultsPath, []byte(testResults), 0o600))

	err := runAmendDraft(resultsPath, "waiver", "", "", "1y", draftPath)
	require.NoError(t, err)

	draftData, readErr := os.ReadFile(draftPath) //nolint:gosec // test reads temp file it wrote
	require.NoError(t, readErr)

	// apply must refuse a document still marked _draft.
	mergeErr := runAmendApply(nil, resultsPath, draftPath, "", false, "")
	require.Error(t, mergeErr, "apply must refuse a draft document")
	assert.Contains(t, mergeErr.Error(), "draft")

	// Once the marker is removed and stubs completed, apply proceeds.
	var draft map[string]interface{}
	require.NoError(t, json.Unmarshal(draftData, &draft))
	delete(draft, "_draft")
	overrides := draft["overrides"].([]interface{})
	stub := overrides[0].(map[string]interface{})
	delete(stub, "_label")
	stub["status"] = "passed"
	stub["reason"] = "risk accepted"
	stub["appliedBy"] = map[string]interface{}{"type": "email", "identifier": "ao@agency.gov"}
	completed, _ := json.Marshal(draft)
	completedPath := filepath.Join(tmp, "completed.json")
	require.NoError(t, os.WriteFile(completedPath, completed, 0o600))

	require.NoError(t, runAmendApply(nil, resultsPath, completedPath, filepath.Join(tmp, "merged.json"), false, ""))
}

// --- CVSS enrichment on riskAdjustment ---

func TestFattenOverrideSpec_CvssBlockPassesThrough(t *testing.T) {
	spec := map[string]interface{}{
		"type":          "riskAdjustment",
		"requirementId": "CVE-2024-1234",
		"reason":        "compensating controls reduce environmental impact",
		"appliedBy":     "ao@agency.gov",
		"expiresAt":     "2027-01-01",
		"impact":        0.3,
		"cvss": map[string]interface{}{
			"version":             "3.1",
			"source":              "CVE-2024-1234",
			"environmentalVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H",
			"environmentalScore":  3.7,
			"computedScore":       3.7,
			"computedSeverity":    "low",
		},
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	cvss, ok := out["cvss"].(map[string]interface{})
	require.True(t, ok, "cvss block should survive fattening")
	assert.Equal(t, "3.1", cvss["version"])
	assert.Equal(t, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L/MAC:H", cvss["environmentalVector"])
	assert.InDelta(t, 3.7, cvss["computedScore"], 0.0001)
}

func TestFattenOverrideSpec_CvssInvalidVectorRejected(t *testing.T) {
	spec := map[string]interface{}{
		"type":          "riskAdjustment",
		"requirementId": "CVE-2024-1234",
		"reason":        "reason",
		"appliedBy":     "ao@agency.gov",
		"expiresAt":     "2027-01-01",
		"impact":        0.3,
		"cvss": map[string]interface{}{
			"version":             "3.1",
			"environmentalVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:GARBAGE",
		},
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "environmentalVector")
}

func TestFattenOverrideSpec_CvssVersionEmptySkipsVectorValidation(t *testing.T) {
	spec := map[string]interface{}{
		"type":          "riskAdjustment",
		"requirementId": "CVE-2024-1234",
		"reason":        "reason",
		"appliedBy":     "ao@agency.gov",
		"expiresAt":     "2027-01-01",
		"impact":        0.3,
		"cvss": map[string]interface{}{
			"environmentalVector": "literally anything",
		},
	}
	_, err := fattenOverrideSpec(spec, fixedNow())
	assert.NoError(t, err)
}

func TestFattenOverrideSpec_NoCvssBlockIsFine(t *testing.T) {
	spec := map[string]interface{}{
		"type":          "riskAdjustment",
		"requirementId": "AC-1",
		"reason":        "reason",
		"appliedBy":     "ao@agency.gov",
		"expiresAt":     "2027-01-01",
		"impact":        0.3,
	}
	out, err := fattenOverrideSpec(spec, fixedNow())
	require.NoError(t, err)
	_, hasCvss := out["cvss"]
	assert.False(t, hasCvss, "no cvss block should be added when the author omits it")
}

func TestWarnRiskAdjustmentInconsistencies_FiresOnMaterialMismatch(t *testing.T) {
	doc := map[string]interface{}{
		"overrides": []map[string]interface{}{
			{
				"type":          "riskAdjustment",
				"requirementId": "CVE-2024-1234",
				"impact":        map[string]interface{}{"value": 0.3},
				"cvss":          map[string]interface{}{"computedScore": 9.8},
			},
		},
	}
	var buf bytes.Buffer
	warnRiskAdjustmentInconsistencies(doc, &buf)
	out := buf.String()
	assert.Contains(t, out, "warning")
	assert.Contains(t, out, "CVE-2024-1234")
	assert.Contains(t, out, "impact.value")
	assert.Contains(t, out, "computedScore")
}

func TestWarnRiskAdjustmentInconsistencies_SilentWhenAligned(t *testing.T) {
	doc := map[string]interface{}{
		"overrides": []map[string]interface{}{
			{
				"type":          "riskAdjustment",
				"requirementId": "CVE-2024-1234",
				"impact":        map[string]interface{}{"value": 0.5},
				"cvss":          map[string]interface{}{"computedScore": 5.0},
			},
		},
	}
	var buf bytes.Buffer
	warnRiskAdjustmentInconsistencies(doc, &buf)
	assert.Empty(t, buf.String())
}

func TestWarnRiskAdjustmentInconsistencies_SilentForOtherTypes(t *testing.T) {
	doc := map[string]interface{}{
		"overrides": []map[string]interface{}{
			{
				"type":          "waiver",
				"requirementId": "AC-1",
				"impact":        map[string]interface{}{"value": 0.0},
				"cvss":          map[string]interface{}{"computedScore": 9.8},
			},
		},
	}
	var buf bytes.Buffer
	warnRiskAdjustmentInconsistencies(doc, &buf)
	assert.Empty(t, buf.String(), "warning is riskAdjustment-only")
}

func TestWarnRiskAdjustmentInconsistencies_SilentWhenEitherSideMissing(t *testing.T) {
	cases := []map[string]interface{}{
		// impact present, cvss absent
		{"type": "riskAdjustment", "requirementId": "X", "impact": map[string]interface{}{"value": 0.3}},
		// cvss present, impact absent
		{"type": "riskAdjustment", "requirementId": "X", "cvss": map[string]interface{}{"computedScore": 9.8}},
		// both present but computedScore unset
		{"type": "riskAdjustment", "requirementId": "X", "impact": map[string]interface{}{"value": 0.3}, "cvss": map[string]interface{}{"version": "3.1"}},
	}
	for i, ov := range cases {
		doc := map[string]interface{}{"overrides": []map[string]interface{}{ov}}
		var buf bytes.Buffer
		warnRiskAdjustmentInconsistencies(doc, &buf)
		assert.Empty(t, buf.String(), "case %d should not warn", i)
	}
}

// The chain is only meaningful if the writer and the verifier agree. Nothing
// asserted that end to end: the chain-writing test only checked the checksum was
// non-empty, and the verify tests built their own fixtures. This runs the real
// `amend create` output through the real verifier, across every override type
// and the optional fields that carry nested objects and arrays.
func TestAmendCreate_OutputVerifiesCleanly(t *testing.T) {
	specs := []map[string]interface{}{
		{"type": "waiver", "requirementId": "SV-1", "status": "passed", "reason": "vendor A & B agreed; risk < threshold — accepted", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31"},
		{"type": "attestation", "requirementId": "SV-2", "status": "passed", "reason": "manually verified", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31",
			"evidence": []interface{}{map[string]interface{}{"type": "url", "data": "https://example.com/proof"}}},
		{"type": "falsePositive", "requirementId": "SV-3", "status": "notApplicable", "reason": "scanner misfire", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31"},
		// riskAdjustment re-rates impact and may not carry a status.
		{"type": "riskAdjustment", "requirementId": "SV-4", "reason": "compensating control", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31",
			"impact": map[string]interface{}{"value": 0.3}},
		// operationalRequirement carries neither status nor impact — the schema
		// forbids both on that type.
		{"type": "operationalRequirement", "requirementId": "SV-5", "reason": "mission need", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31"},
		{"type": "inherited", "requirementId": "SV-6", "status": "passed", "reason": "provided by platform", "appliedBy": "a@b.gov", "expiresAt": "2099-12-31"},
	}
	doc, err := buildAmendmentsFromSpecs(specs, nil, fixedNow())
	require.NoError(t, err)
	raw, marshalErr := json.Marshal(doc)
	require.NoError(t, marshalErr)

	result, verifyErr := amend.VerifyAmendments(raw)
	require.NoError(t, verifyErr)
	assert.True(t, result.Chain.Established, "create must write a chain across multiple overrides")
	assert.True(t, result.Chain.Valid, "create's own output must verify: %v", result.Chain.Breaks)
	assert.Empty(t, result.SchemaErrors)
	assert.Equal(t, len(specs), result.ValidOverrides)
	assert.False(t, result.HasErrors)

	// The same output must survive a reserialization that changes key order and
	// whitespace, since a consumer may reformat the file before applying it.
	var parsed map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &parsed))
	reserialized, reErr := json.MarshalIndent(parsed, "", "\t")
	require.NoError(t, reErr)
	reResult, reVerifyErr := amend.VerifyAmendments(reserialized)
	require.NoError(t, reVerifyErr)
	assert.True(t, reResult.Chain.Valid, "reformatted output must still verify: %v", reResult.Chain.Breaks)

	// And apply must accept what verify accepts.
	assert.NoError(t, amend.RefuseUnverified(raw))
}

// Whether a document carries tamper-evidence must not depend on which command
// wrote it. These pin the chain across every authoring route, and pin the one
// route that deliberately does not chain.
func TestAuthoringRoutesChain(t *testing.T) {
	verifies := func(t *testing.T, raw []byte) *amend.VerifyResult {
		t.Helper()
		result, err := amend.VerifyAmendments(raw)
		require.NoError(t, err)
		return result
	}

	t.Run("interactive create chains its overrides", func(t *testing.T) {
		doc, chainErr := buildAmendmentsFromOverrides([]amendOverride{
			{AmendType: "waiver", RequirementID: "AC-1", Reason: "first", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
			{AmendType: "waiver", RequirementID: "AC-2", Reason: "second", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
			{AmendType: "waiver", RequirementID: "AC-3", Reason: "third", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
		})
		require.NoError(t, chainErr)
		raw, err := json.Marshal(doc)
		require.NoError(t, err)

		result := verifies(t, raw)
		assert.True(t, result.Chain.Established, "interactive create must write a chain")
		assert.True(t, result.Chain.Valid, "%v", result.Chain.Breaks)
		assert.False(t, result.HasErrors)
	})

	t.Run("an interactively created document detects tampering", func(t *testing.T) {
		doc, chainErr := buildAmendmentsFromOverrides([]amendOverride{
			{AmendType: "waiver", RequirementID: "AC-1", Reason: "first", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
			{AmendType: "waiver", RequirementID: "AC-2", Reason: "second", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
		})
		require.NoError(t, chainErr)
		raw, err := json.Marshal(doc)
		require.NoError(t, err)

		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &parsed))
		parsed["overrides"].([]interface{})[0].(map[string]interface{})["reason"] = "TAMPERED"
		tampered, err := json.Marshal(parsed)
		require.NoError(t, err)

		result := verifies(t, tampered)
		assert.False(t, result.Chain.Valid, "an edit after authoring must be detectable")
	})

	t.Run("the first override starts the chain unlinked", func(t *testing.T) {
		doc, chainErr := buildAmendmentsFromOverrides([]amendOverride{
			{AmendType: "waiver", RequirementID: "AC-1", Reason: "only", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
			{AmendType: "waiver", RequirementID: "AC-2", Reason: "next", Approver: "a@b.gov", ExpiresAt: "2099-12-31"},
		})
		require.NoError(t, chainErr)
		overrides := doc["overrides"].([]map[string]interface{})
		_, first := overrides[0]["previousChecksum"]
		assert.False(t, first, "the first override has nothing to chain to")
		_, second := overrides[1]["previousChecksum"]
		assert.True(t, second)
	})

	// A draft is deliberately incomplete: chaining its blank stubs would
	// guarantee a broken chain the moment someone fills them in, so this route
	// stays unchained on purpose.
	t.Run("draft deliberately does not chain", func(t *testing.T) {
		tmp := t.TempDir()
		resultsPath := filepath.Join(tmp, "results.json")
		draftPath := filepath.Join(tmp, "draft.json")
		require.NoError(t, os.WriteFile(resultsPath, []byte(testResults), 0o600))
		require.NoError(t, runAmendDraft(resultsPath, "waiver", "", "", "1y", draftPath))

		raw, err := os.ReadFile(draftPath) //nolint:gosec // test reads the temp file it wrote
		require.NoError(t, err)
		var parsed map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &parsed))
		for i, ovRaw := range parsed["overrides"].([]interface{}) {
			_, chained := ovRaw.(map[string]interface{})["previousChecksum"]
			assert.Falsef(t, chained, "draft stub %d must not be chained", i)
		}
	})
}

// twoStatusResultsDoc carries one failed and one notApplicable requirement, so a
// status filter has something to EXCLUDE. A fixture where every requirement
// shares one status cannot tell a working filter from an absent one.
func twoStatusResultsDoc() map[string]interface{} {
	const doc = `{
  "baselines": [{
    "name": "b", "checksum": {"algorithm": "sha256", "value": "x"},
    "depends": [], "groups": [], "inspecVersion": "5", "supports": [],
    "requirements": [
      {"id": "AC-1", "impact": 0.7, "tags": {}, "code": "", "refs": [],
       "descriptions": [{"label": "default", "data": "t"}],
       "sourceLocation": {"line": 1, "ref": "t.rb"},
       "statusOverrides": [], "evidence": [], "poams": [],
       "results": [{"status": "failed", "codeDesc": "x", "startTime": "2026-01-01T00:00:00Z"}]},
      {"id": "AC-3", "impact": 0.0, "tags": {}, "code": "", "refs": [],
       "descriptions": [{"label": "default", "data": "t"}],
       "sourceLocation": {"line": 2, "ref": "t.rb"},
       "statusOverrides": [], "evidence": [], "poams": [],
       "results": [{"status": "notApplicable", "codeDesc": "x", "startTime": "2026-01-01T00:00:00Z"}]}
    ]
  }],
  "statistics": {"duration": 0}
}`
	var out map[string]interface{}
	_ = json.Unmarshal([]byte(doc), &out)
	return out
}

func draftedIDs(t *testing.T, draft map[string]interface{}) []string {
	t.Helper()
	overrides, ok := draft["overrides"].([]map[string]interface{})
	require.True(t, ok, "draft must carry overrides")
	ids := make([]string, 0, len(overrides))
	for _, o := range overrides {
		id, _ := o["requirementId"].(string)
		ids = append(ids, id)
	}
	return ids
}

// The same defect `hdf list --status` carried, in the opposite direction: this
// path compares against the SCHEMA status, so the CLI's display spelling
// selected nothing, and a typo produced a draft with zero stubs and exit 0 — a
// file that looks like a legitimately empty draft.
func TestBuildDraftFromResults_StatusFilterAcceptsEveryFormAndRefusesATypo(t *testing.T) {
	for _, form := range []string{"notApplicable", "not_applicable", "NOTAPPLICABLE"} {
		t.Run("accepts "+form, func(t *testing.T) {
			draft, err := buildDraftFromResults(twoStatusResultsDoc(), "waiver", form, "", "", fixedNow())
			require.NoError(t, err, "%q must be accepted", form)
			assert.Equal(t, []string{"AC-3"}, draftedIDs(t, draft),
				"%q must stub the notApplicable requirement and only it", form)
		})
	}

	for _, bad := range []string{"bogus_value", "not_aplicable", "faild"} {
		t.Run("refuses "+bad, func(t *testing.T) {
			_, err := buildDraftFromResults(twoStatusResultsDoc(), "waiver", bad, "", "", fixedNow())
			require.Error(t, err, "%q must be refused, not emit an empty draft", bad)
			assert.Contains(t, err.Error(), "unknown --status value")
		})
	}
}

// The RunE guard is what refuses a typo before the results file is read. Without
// a command-level test the whole hdf-cli suite stayed green with that block
// deleted, so buildDraftFromResults' own check was the only thing asserted.
func TestAmendDraftCmd_RefusesAnUnknownStatusBeforeReadingInput(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "draft.json")

	// A path that does not exist: if the status were validated after the read,
	// the error would name the missing file instead.
	_, _, err := executeCommand("amend", "draft",
		"--from", filepath.Join(dir, "absent.json"), "--type", "waiver",
		"--status", "bogus_value", "-o", out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown --status value")
	assert.NotContains(t, err.Error(), "absent.json", "the status must be refused before the input is read")

	_, statErr := os.Stat(out)
	assert.True(t, os.IsNotExist(statErr), "no draft file may be written when the filter is refused")
}

// Authoring and filtering ask different questions — which override types may be
// WRITTEN versus which may be SELECTED — so they keep separate vocabularies
// rather than one standing in for the other. They happen to coincide, because
// every Override_Type is both authorable and filterable, and this asserts that:
// if the two ever genuinely diverge it must be a deliberate edit that fails here
// first, not a silent drift between two hand-typed lists.
func TestAuthoringAndFilterOverrideVocabulariesAgree(t *testing.T) {
	authoring := OverrideTypeValues()
	assert.ElementsMatch(t, hdfengine.DispositionValues, authoring,
		"the authorable and filterable override types must not silently diverge")

	// And the authoring gate accepts exactly what it advertises — no more.
	require.Len(t, validOverrideTypes, len(authoring))
	for _, typ := range authoring {
		assert.True(t, validOverrideTypes[typ], "%q must be accepted for authoring", typ)
	}
}

// The --type help must name the authoring vocabulary rather than a transcription
// of it, in both the flag and the create command's Long text: two hand-typed
// copies of one list is the arrangement that let the filter helps drift.
func TestOverrideTypeHelpIsDerived(t *testing.T) {
	var draftUsage string
	for _, sub := range NewAmendCmd().Commands() {
		if sub.Name() == "draft" {
			draftUsage = sub.Flags().Lookup("type").Usage
		}
	}
	require.NotEmpty(t, draftUsage, "amend draft must take --type")

	vocab := OverrideTypeHelpVocabulary()
	require.NotEmpty(t, vocab)
	assert.Contains(t, draftUsage, vocab, "--type help must carry the built vocabulary verbatim")
	var createLong string
	for _, sub := range NewAmendCmd().Commands() {
		if sub.Name() == "create" {
			createLong = sub.Long
		}
	}
	require.NotEmpty(t, createLong)
	assert.Contains(t, createLong, vocab,
		"the create command's prose must name the same vocabulary, not a transcription")

	for _, typ := range OverrideTypeValues() {
		assert.Contains(t, draftUsage, typ, "--type help must name %q", typ)
	}
}

// Contains(usage, vocab) cannot tell a built string from a byte-identical literal,
// so the guard above catches drift but not reversion. This reads the SOURCE and
// refuses the joined list appearing as a literal anywhere in it — the only way to
// make typing it back go red rather than merely go stale later.
func TestNoSourceFileTypesTheOverrideTypeListByHand(t *testing.T) {
	joined := OverrideTypeHelpVocabulary()
	require.Contains(t, joined, ", ", "precondition: the vocabulary is a joined list")

	// Walk the package rather than naming files, so a new command cannot
	// reintroduce the literal somewhere this test does not look.
	entries, err := os.ReadDir(".")
	require.NoError(t, err)

	checked := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		require.NoError(t, err)
		checked++
		assert.NotContains(t, string(body), joined,
			"%s types the override-type list by hand; call OverrideTypeHelpVocabulary() instead", name)
	}
	require.Greater(t, checked, 1, "the sweep must actually have read the package's sources")
}

// The interactive picker enumerates the override types with prose labels, so it
// cannot render from a bare value list — but its MEMBERSHIP must still track the
// vocabulary, or an eighth override type would be missing from the interactive
// flow with nothing failing. Order is the picker's own and deliberately unpinned.
func TestInteractivePickerOffersEveryOverrideType(t *testing.T) {
	offered := map[string]bool{}
	for _, o := range overrideTypeOptions() {
		offered[o.Value] = true
	}

	for _, typ := range OverrideTypeValues() {
		assert.True(t, offered[typ], "the interactive picker must offer %q", typ)
	}
	assert.Len(t, offered, len(OverrideTypeValues()),
		"the picker must not offer a type the authoring gate would refuse")
}
