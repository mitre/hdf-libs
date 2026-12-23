package amend

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	diff "github.com/mitre/hdf-libs/hdf-diff/go/v3"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const extractTimestamp = "2026-06-01T00:00:00Z"

const reviewer = `"appliedBy": {"type": "username", "identifier": "sec-reviewer", "description": "Security Reviewer"}`

// extractRequirement renders one schema-valid requirement carrying the given overrides.
func extractRequirement(id, overrides string) string {
	return fmt.Sprintf(`{"id": %q, "impact": 0.5, "tags": {}, "title": "t",
		"descriptions": [{"label": "default", "data": "d"}],
		"results": [{"status": "failed", "codeDesc": "c", "startTime": "2026-05-01T00:00:00Z"}],
		"statusOverrides": %s}`, id, overrides)
}

// extractResults is a two-baseline results document: REQ-1 exists in both, so
// baselineRef is what tells its two overrides apart on the way back in.
func extractResults(t *testing.T) []byte {
	t.Helper()
	inForceWaiver := `{"type": "waiver", "status": "passed", "reason": "Capped by the proxy.", ` + reviewer + `,
		"appliedAt": "2026-05-02T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
		"justification": "inline_mitigations_already_exist",
		"externalReferences": [{"href": "https://gitlab.example.com/v/94", "sourceName": "GitLab"}]}`
	sameInstantPair := `[
		{"type": "falsePositive", "status": "notApplicable", "reason": "Second review.", ` + reviewer + `,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"},
		{"type": "waiver", "status": "passed", "reason": "Initial triage.", ` + reviewer + `,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2027-05-03T00:00:00Z",
		 "revokedAt": "2026-05-03T00:00:00Z"}]`
	impactOnly := `[{"type": "riskAdjustment", "impact": {"value": 0.3}, "reason": "MEDIUM to LOW", ` + reviewer + `,
		"appliedAt": "2026-05-04T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`
	revoked := `[{"type": "attestation", "status": "passed", "reason": "Confirmed.", ` + reviewer + `,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z",
		"revokedAt": "2020-03-01T00:00:00Z"}]`
	attest := `[{"type": "attestation", "status": "passed", "reason": "Reviewed.", ` + reviewer + `,
		"appliedAt": "2026-05-05T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`

	baselineA := `{"name": "Baseline A", "requirements": [` +
		extractRequirement("REQ-1", "["+inForceWaiver+"]") + `,` +
		extractRequirement("REQ-2", sameInstantPair) + `,` +
		extractRequirement("REQ-3", impactOnly) + `,` +
		extractRequirement("REQ-4", revoked) + `,` +
		extractRequirement("REQ-5", "[]") + `]}`
	baselineB := `{"name": "Baseline B", "requirements": [` + extractRequirement("REQ-1", attest) + `]}`
	doc := []byte(`{"timestamp": "` + extractTimestamp + `",
		"tool": {"name": "GitLab Vulnerability Report"},
		"components": [{"type": "repository", "name": "security-demo/juice-shop"}],
		"baselines": [` + baselineA + `,` + baselineB + `]}`)
	return validResults(t, doc)
}

// validResults fails the test unless doc is schema-valid HDF results, and returns it.
func validResults(t *testing.T, doc []byte) []byte {
	t.Helper()
	result := validators.ValidateResults(doc)
	require.True(t, result.Valid, result.Error())
	return doc
}

// extract runs ExtractOverrides on schema-valid results and schema-checks what it writes:
// a draft once its marker, which the schema does not declare, is removed.
func extract(t *testing.T, results []byte, opts ExtractOptions) (ExtractResult, error) {
	t.Helper()
	res, err := ExtractOverrides(validResults(t, results), opts)
	if err != nil {
		return res, err
	}
	out := res.Output
	if opts.Draft {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(out, &doc))
		delete(doc, "_draft")
		out, err = json.Marshal(doc)
		require.NoError(t, err)
	}
	result := validators.ValidateAmendments(out)
	require.True(t, result.Valid, result.Error())
	return res, nil
}

// refusesInvalid runs ExtractOverrides on results the schema itself rejects.
func refusesInvalid(t *testing.T, results []byte, opts ExtractOptions) error {
	t.Helper()
	require.False(t, validators.ValidateResults(results).Valid, "the test input is schema-invalid")
	_, err := ExtractOverrides(results, opts)
	return err
}

type locatedOverride struct {
	baseline, requirement string
	override              map[string]interface{}
}

// inlineOverrides lists every inline override in document order.
func inlineOverrides(t *testing.T, results []byte) []locatedOverride {
	t.Helper()
	var doc struct {
		Baselines []struct {
			Name         string `json:"name"`
			Requirements []struct {
				ID              string                   `json:"id"`
				StatusOverrides []map[string]interface{} `json:"statusOverrides"`
			} `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(results, &doc))
	var out []locatedOverride
	for _, b := range doc.Baselines {
		for _, r := range b.Requirements {
			for _, ov := range r.StatusOverrides {
				out = append(out, locatedOverride{b.Name, r.ID, ov})
			}
		}
	}
	return out
}

func extractedOverrides(t *testing.T, amendments []byte) []map[string]interface{} {
	t.Helper()
	var doc struct {
		Overrides []map[string]interface{} `json:"overrides"`
	}
	require.NoError(t, json.Unmarshal(amendments, &doc))
	return doc.Overrides
}

func TestExtractOverrides_OneEntryPerInForceInlineOverride(t *testing.T) {
	results := extractResults(t)
	require.True(t, validators.ValidateResults(results).Valid, "the test input is schema-valid results")

	res, err := extract(t, results, ExtractOptions{})
	require.NoError(t, err)
	assert.True(t, validators.ValidateAmendments(res.Output).Valid, validators.ValidateAmendments(res.Output).Error())
	assert.Equal(t, 4, res.Extracted)
	assert.Equal(t, 2, res.Revoked, "REQ-2's waiver and REQ-4's attestation were revoked by the results timestamp")

	var want []locatedOverride
	for _, src := range inlineOverrides(t, results) {
		if _, revoked := src.override["revokedAt"]; revoked {
			continue
		}
		want = append(want, src)
	}
	got := extractedOverrides(t, res.Output)
	require.Len(t, got, len(want))
	for i, src := range want {
		assert.Equal(t, src.requirement, got[i]["requirementId"])
		assert.Equal(t, src.baseline, got[i]["baselineRef"])
		for key, value := range src.override {
			assert.Equal(t, value, got[i][key], "override %d field %s copies unchanged", i, key)
		}
		for key := range got[i] {
			_, shared := src.override[key]
			assert.True(t, shared || key == "requirementId" || key == "baselineRef" || key == "previousChecksum",
				"override %d gained %s", i, key)
		}
	}
}

func TestExtractOverrides_KeepsInlineOrderForOverridesAppliedAtOneInstant(t *testing.T) {
	results := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[
		{"type": "falsePositive", "status": "notApplicable", "reason": "first", `+reviewer+`,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"},
		{"type": "waiver", "status": "passed", "reason": "second", `+reviewer+`,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	res, err := extract(t, results, ExtractOptions{})
	require.NoError(t, err)
	got := extractedOverrides(t, res.Output)
	require.Len(t, got, 2)
	assert.Equal(t, "first", got[0]["reason"])
	assert.Equal(t, "second", got[1]["reason"])
}

func TestExtractOverrides_ImpactOnlyOverrideCarriesNoStatus(t *testing.T) {
	res, err := extract(t, extractResults(t), ExtractOptions{})
	require.NoError(t, err)
	var adjustment map[string]interface{}
	for _, ov := range extractedOverrides(t, res.Output) {
		if ov["type"] == "riskAdjustment" {
			adjustment = ov
		}
	}
	require.NotNil(t, adjustment)
	assert.Equal(t, "REQ-3", adjustment["requirementId"])
	assert.Equal(t, map[string]interface{}{"value": 0.3}, adjustment["impact"])
	assert.NotContains(t, adjustment, "status")
}

func TestExtractOverrides_NeverCopiesTheDerivedFields(t *testing.T) {
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(extractResults(t), &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	req["effectiveStatus"], req["effectiveImpact"], req["disposition"] = "passed", 0.5, "waiver"
	results, err := json.Marshal(doc)
	require.NoError(t, err)

	res, err := extract(t, results, ExtractOptions{})
	require.NoError(t, err)
	for _, ov := range extractedOverrides(t, res.Output) {
		for _, derived := range []string{"effectiveStatus", "effectiveImpact", "disposition"} {
			assert.NotContains(t, ov, derived)
		}
	}
}

func TestExtractOverrides_ChainsTheDocumentByDefault(t *testing.T) {
	res, err := extract(t, extractResults(t), ExtractOptions{})
	require.NoError(t, err)
	assert.NotContains(t, string(res.Output), `"_draft"`)

	setClock(t, extractTimestamp)
	verdict, err := VerifyAmendments(res.Output)
	require.NoError(t, err)
	assert.True(t, verdict.Chain.Established)
	assert.True(t, verdict.Chain.Valid, verdict.Chain.Breaks)
	assert.False(t, verdict.HasErrors, verdict.FailureSummary())
	require.NoError(t, RefuseUnverified(res.Output))
}

func TestExtractOverrides_DraftIsMarkedAndUnchained(t *testing.T) {
	res, err := extract(t, extractResults(t), ExtractOptions{Draft: true})
	require.NoError(t, err)

	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(res.Output, &doc))
	assert.Equal(t, true, doc["_draft"])
	for _, ov := range extractedOverrides(t, res.Output) {
		assert.NotContains(t, ov, "previousChecksum")
	}
	delete(doc, "_draft")
	unmarked, err := json.Marshal(doc)
	require.NoError(t, err)
	assert.True(t, validators.ValidateAmendments(unmarked).Valid, "a draft is valid but for its marker")

	_, err = MergeAmendments(extractResults(t), res.Output)
	require.ErrorContains(t, err, "incomplete draft")
}

func TestExtractOverrides_NamesTheDocumentFromTheResults(t *testing.T) {
	res, err := extract(t, extractResults(t), ExtractOptions{})
	require.NoError(t, err)
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(res.Output, &doc))
	assert.Equal(t, "Inline overrides from security-demo/juice-shop", doc["name"])
	assert.Contains(t, doc["description"], extractTimestamp)

	for _, tc := range []struct{ envelope, want string }{
		{`"tool": {"name": "Semgrep"},`, "Inline overrides from Semgrep"},
		{``, "Inline overrides from HDF results"},
	} {
		results := []byte(`{` + tc.envelope + `"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B",
			"requirements": [` + extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed",
			"reason": "r", `+reviewer+`, "appliedAt": "2026-05-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
		res, err := extract(t, results, ExtractOptions{})
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(res.Output, &doc))
		assert.Equal(t, tc.want, doc["name"])
	}
}

func TestExtractOverrides_NothingInForceIsAnError(t *testing.T) {
	revokedOnly := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
		"revokedAt": "2020-06-30T00:00:00Z"}]`) + `]}]}`)
	none := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[]`) + `]}]}`)

	_, err := extract(t, none, ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides)

	res, err := extract(t, revokedOnly, ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides)
	assert.Contains(t, err.Error(), "1 revoked")
	assert.Equal(t, 1, res.Revoked)
	assert.Empty(t, res.Output, "no document is written for nothing")
}

func TestExtractOverrides_ReportsAnOverrideThatCannotFormAStandaloneOverride(t *testing.T) {
	results := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", `+reviewer+`,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	err := refusesInvalid(t, results, ExtractOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `requirement "REQ-1" in baseline "B", statusOverrides[0]`)
	assert.Contains(t, err.Error(), "reason")

	err = refusesInvalid(t, results, ExtractOptions{Draft: true})
	require.Error(t, err, "a draft is not a licence to carry a malformed override")
}

func TestExtractOverrides_RefusesWhatItCannotRead(t *testing.T) {
	err := refusesInvalid(t, []byte("not json"), ExtractOptions{})
	require.ErrorContains(t, err, "failed to parse results JSON")

	err = refusesInvalid(t, []byte(`{"baselines": []} {}`), ExtractOptions{})
	require.ErrorContains(t, err, "unexpected data after the top-level value")

	err = refusesInvalid(t, []byte(`{"timestamp": "`+extractTimestamp+`", "baselines": [{"name": "B",
		"requirements": ["not an object"]}]}`), ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides, "a requirement that is not an object carries nothing")

	err = refusesInvalid(t, []byte(`{"timestamp": "yesterday", "baselines": []}`), ExtractOptions{})
	require.ErrorContains(t, err, "not an RFC 3339 date-time")

	nameless := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	err = refusesInvalid(t, nameless, ExtractOptions{})
	require.ErrorContains(t, err, "baseline 0 has no name")
}

func TestExtractOverrides_UndatedResultsAreJudgedByThePackageClock(t *testing.T) {
	results := []byte(`{"baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`) + `]}]}`)
	setClock(t, "2020-03-01T00:00:00Z")
	res, err := extract(t, results, ExtractOptions{})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Extracted)

	setClock(t, "2020-07-01T00:00:00Z")
	_, err = extract(t, results, ExtractOptions{})
	require.ErrorIs(t, err, ErrExpiredOverrides, "by the clock's day the attestation lapsed unrevoked")
}

func TestExtractOverrides_DatedResultsAreJudgedAtTheirTimestampNotTheClock(t *testing.T) {
	dated := func(timestamp string) []byte {
		return []byte(`{"timestamp": "` + timestamp + `", "baselines": [{"name": "B", "requirements": [` +
			extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
			"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`) + `,` +
			extractRequirement("REQ-2", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
			"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	}
	setClock(t, "2020-07-01T00:00:00Z")
	res, err := extract(t, dated("2020-03-01T00:00:00Z"), ExtractOptions{})
	require.NoError(t, err)
	assert.Equal(t, 2, res.Extracted, "REQ-1 was in force at the results timestamp, though lapsed by the clock")
	assert.Equal(t, 0, res.Revoked)
	assert.Equal(t, "2020-03-01T00:00:00Z", res.Reference)

	setClock(t, "2020-03-01T00:00:00Z")
	res, err = extract(t, dated("2020-07-01T00:00:00Z"), ExtractOptions{})
	require.ErrorIs(t, err, ErrExpiredOverrides, "REQ-1 had lapsed at the results timestamp, though in force by the clock")
	assert.Contains(t, err.Error(), `requirement "REQ-1"`)
	assert.Empty(t, res.Output)
}

// An override whose own deadline passed unrevoked is a failure, not history: extract
// writes nothing and names every one, while a revoked one past its deadline is history.
func TestExtractOverrides_RefusesAnExpiredUnrevokedOverride(t *testing.T) {
	expired := func(overrideType string) string {
		return `[{"type": "` + overrideType + `", "status": "passed", "reason": "r", ` + reviewer + `,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`
	}
	results := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", expired("waiver")) + `,` +
		extractRequirement("REQ-2", expired("attestation")) + `,` +
		extractRequirement("REQ-3", `[{"type": "waiver", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z",
		"revokedAt": "2020-03-01T00:00:00Z"}]`) + `,` +
		extractRequirement("REQ-4", `[{"type": "waiver", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)

	for _, opts := range []ExtractOptions{{}, {Draft: true}} {
		res, err := extract(t, results, opts)
		require.ErrorIs(t, err, ErrExpiredOverrides)
		assert.Contains(t, err.Error(), `requirement "REQ-1" in baseline "B", statusOverrides[0] (waiver) expired at 2020-06-30T00:00:00Z`)
		assert.Contains(t, err.Error(), `requirement "REQ-2" in baseline "B", statusOverrides[0] (attestation) expired at 2020-06-30T00:00:00Z`)
		assert.Contains(t, err.Error(), extractTimestamp)
		assert.NotContains(t, err.Error(), "REQ-3", "a revoked override is history, whatever its deadline")
		assert.NotContains(t, err.Error(), "REQ-4")
		assert.Empty(t, res.Output, "nothing is written")
	}
}

func TestStripOverrides_RemovesTheAmendmentFieldsAndStaysValid(t *testing.T) {
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(extractResults(t), &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	req["effectiveStatus"], req["effectiveImpact"], req["disposition"] = "passed", 0.5, "waiver"
	results, err := json.Marshal(doc)
	require.NoError(t, err)

	stripped, err := StripOverrides(validResults(t, results))
	require.NoError(t, err)
	assert.True(t, validators.ValidateResults(stripped).Valid, validators.ValidateResults(stripped).Error())
	for _, field := range []string{"statusOverrides", "disposition", "effectiveStatus", "effectiveImpact"} {
		assert.NotContains(t, string(stripped), `"`+field+`"`)
	}
	assert.Contains(t, string(stripped), `"impact": 0.5`, "numbers are carried as written")

	_, err = StripOverrides([]byte("not json"))
	require.ErrorContains(t, err, "failed to parse results JSON")
}

// posture is each requirement's effective status, impact and disposition per the ladder.
func posture(t *testing.T, results []byte) map[string]string {
	t.Helper()
	var doc hdf.HDFResults
	require.NoError(t, json.Unmarshal(results, &doc))
	ref := ""
	if doc.Timestamp != nil {
		ref = doc.Timestamp.Format("2006-01-02T15:04:05Z07:00")
	}
	out := map[string]string{}
	for _, b := range doc.Baselines {
		for _, r := range b.Requirements {
			disposition := "none"
			if d := diff.ComputeDisposition(r, ref); d != nil {
				disposition = string(*d)
			}
			out[b.Name+"/"+r.ID] = fmt.Sprintf("%s %v %s",
				diff.ComputeEffectiveStatus(r, ref), diff.ComputeEffectiveImpact(r, ref), disposition)
		}
	}
	return out
}

func TestExtractOverrides_RoundTripReproducesThePosture(t *testing.T) {
	original := extractResults(t)
	res, err := extract(t, original, ExtractOptions{})
	require.NoError(t, err)
	stripped, err := StripOverrides(original)
	require.NoError(t, err)

	merged, err := MergeAmendments(stripped, res.Output)
	require.NoError(t, err)
	assert.Equal(t, res.Extracted, merged.Applied)
	assert.Equal(t, posture(t, original), posture(t, merged.Output))
	assert.True(t, validators.ValidateResults(merged.Output).Valid)
}

func TestExtractOverrides_ErrorNamesEveryUnformableOverride(t *testing.T) {
	bad := `{"type": "attestation", "status": "passed", ` + reviewer + `,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}`
	results := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", "["+bad+"]") + `,` + extractRequirement("REQ-2", "["+bad+"]") + `]}]}`)
	err := refusesInvalid(t, results, ExtractOptions{})
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrNoInForceOverrides))
	assert.True(t, strings.Contains(err.Error(), `"REQ-1"`) && strings.Contains(err.Error(), `"REQ-2"`), err.Error())
}

// schemaSignature is the Signature example the hdf schema publishes.
const schemaSignature = `{"type": "JsonWebSignature2020", "created": "2025-12-14T10:00:00Z",
	"creator": {"identifier": "security-team@example.com", "type": "email"},
	"signatureValue": "eyJhbGciOiJSUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..MEYCIQDvKbtLRhWAa",
	"proofPurpose": "attestation", "verificationMethod": {"type": "JsonWebKey2020",
	"controller": "did:example:123456789abcdefghi", "publicKeyJwk": {"kty": "RSA",
	"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtV", "e": "AQAB"}}}`

func chainedOrSignedResults(t *testing.T) []byte {
	t.Helper()
	override := func(extra, expires string) string {
		return `[{"type": "waiver", "status": "passed", "reason": "r", ` + reviewer + `,
			"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "` + expires + `"` + extra + `}]`
	}
	link := `, "previousChecksum": {"algorithm": "sha256", "value": "` + strings.Repeat("a", 64) + `"}`
	doc := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", override(link, "2099-12-31T00:00:00Z")) + `,` +
		extractRequirement("REQ-2", override(`, "signature": `+schemaSignature, "2099-12-31T00:00:00Z")) + `,` +
		extractRequirement("REQ-3", override(link+`, "revokedAt": "2026-05-02T00:00:00Z"`, "2027-05-01T00:00:00Z")) + `,` +
		extractRequirement("REQ-4", override("", "2099-12-31T00:00:00Z")) + `]}]}`)
	return validResults(t, doc)
}

func TestExtractOverrides_RefusesToChainOverASignature(t *testing.T) {
	results := chainedOrSignedResults(t)
	require.True(t, validators.ValidateResults(results).Valid, validators.ValidateResults(results).Error())

	res, err := extract(t, results, ExtractOptions{})
	require.Error(t, err)
	assert.Empty(t, res.Output, "no document is written")
	assert.Contains(t, err.Error(), `requirement "REQ-2" in baseline "B", statusOverrides[0] (waiver) carries signature`)
	assert.NotContains(t, err.Error(), "REQ-4")
}

// appliedResults runs extract, strip and apply, so its overrides carry apply's links.
func appliedResults(t *testing.T) []byte {
	t.Helper()
	original := extractResults(t)
	res, err := extract(t, original, ExtractOptions{})
	require.NoError(t, err)
	stripped, err := StripOverrides(original)
	require.NoError(t, err)
	merged, err := MergeAmendments(stripped, res.Output)
	require.NoError(t, err)
	return validResults(t, merged.Output)
}

// editInline changes the inline override at document position index, in memory.
func editInline(t *testing.T, results []byte, index int, edit func(map[string]interface{})) []byte {
	t.Helper()
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(results, &doc))
	seen := 0
	for _, b := range doc["baselines"].([]interface{}) {
		for _, r := range b.(map[string]interface{})["requirements"].([]interface{}) {
			inline, _ := r.(map[string]interface{})["statusOverrides"].([]interface{})
			for _, ov := range inline {
				if seen == index {
					edit(ov.(map[string]interface{}))
				}
				seen++
			}
		}
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	return out
}

func TestExtractOverrides_KeepsAVerifiedExistingChain(t *testing.T) {
	first, err := extract(t, extractResults(t), ExtractOptions{})
	require.NoError(t, err)

	again, err := extract(t, appliedResults(t), ExtractOptions{})
	require.NoError(t, err)
	assert.True(t, again.KeptChain)
	assert.False(t, first.KeptChain)
	assert.Equal(t, extractedOverrides(t, first.Output), extractedOverrides(t, again.Output),
		"the overrides, links included, are written unchanged")

	setClock(t, extractTimestamp)
	verdict, err := VerifyAmendments(again.Output)
	require.NoError(t, err)
	assert.True(t, verdict.Chain.Established && verdict.Chain.Valid, verdict.Chain.Breaks)
}

func TestExtractOverrides_RefusesAnExistingChainThatDoesNotVerify(t *testing.T) {
	// No fixture carries a broken chain: each case edits an applied document in memory.
	for _, tc := range []struct {
		name, want string
		index      int
		edit       func(map[string]interface{})
	}{
		{"an edited override", "override 3 (REQ-3): previousChecksum does not match override 2 (REQ-2)", 1,
			func(ov map[string]interface{}) { ov["reason"] = "edited after the chain was written" }},
		{"a missing link", "override 3 (REQ-3): no previousChecksum", 2,
			func(ov map[string]interface{}) { delete(ov, "previousChecksum") }},
		{"a revoked override left out", "override 2 (REQ-3): previousChecksum does not match override 1 (REQ-1)", 1,
			func(ov map[string]interface{}) { ov["revokedAt"] = "2026-05-20T00:00:00Z" }},
		{"a revoked first override left out", `requirement "REQ-2" in baseline "Baseline A", statusOverrides[0]`, 0,
			func(ov map[string]interface{}) { ov["revokedAt"] = "2026-05-20T00:00:00Z" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := extract(t, editInline(t, appliedResults(t), tc.index, tc.edit), ExtractOptions{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "existing chain does not verify")
			assert.Contains(t, err.Error(), tc.want)
			assert.Empty(t, res.Output)
		})
	}
}

func TestExtractOverrides_DraftCarriesAnExistingChainOrSignatureUnchanged(t *testing.T) {
	results := chainedOrSignedResults(t)
	res, err := extract(t, results, ExtractOptions{Draft: true})
	require.NoError(t, err)
	got := extractedOverrides(t, res.Output)
	require.Len(t, got, 3)
	sources := inlineOverrides(t, results)
	assert.Equal(t, sources[0].override["previousChecksum"], got[0]["previousChecksum"])
	assert.Equal(t, sources[1].override["signature"], got[1]["signature"])
	assert.NotContains(t, got[2], "previousChecksum", "a draft adds no chain of its own")
}

func TestStripOverrides_RemovesTheChecksumsOfAnAppliedDocument(t *testing.T) {
	original := extractResults(t)
	res, err := extract(t, original, ExtractOptions{})
	require.NoError(t, err)
	stripped, err := StripOverrides(original)
	require.NoError(t, err)
	applied, err := MergeAmendments(stripped, res.Output)
	require.NoError(t, err)
	require.Contains(t, string(applied.Output), `"preAmendmentChecksum"`)
	require.Contains(t, string(applied.Output), `"effectiveChecksum"`)

	restripped, err := StripOverrides(applied.Output)
	require.NoError(t, err)
	assert.NotContains(t, string(restripped), `"preAmendmentChecksum"`)
	assert.NotContains(t, string(restripped), `"effectiveChecksum"`)
	assert.True(t, validators.ValidateResults(restripped).Valid, validators.ValidateResults(restripped).Error())
}
