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
func extractResults() []byte {
	inForceWaiver := `{"type": "waiver", "status": "passed", "reason": "Capped by the proxy.", ` + reviewer + `,
		"appliedAt": "2026-05-02T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
		"justification": "inline_mitigations_already_exist",
		"externalReferences": [{"href": "https://gitlab.example.com/v/94", "sourceName": "GitLab"}]}`
	sameInstantPair := `[
		{"type": "falsePositive", "status": "notApplicable", "reason": "Second review.", ` + reviewer + `,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"},
		{"type": "waiver", "status": "passed", "reason": "Initial triage.", ` + reviewer + `,
		 "appliedAt": "2026-05-03T00:00:00Z", "expiresAt": "2026-05-03T00:00:00Z"}]`
	impactOnly := `[{"type": "riskAdjustment", "impact": {"value": 0.3}, "reason": "MEDIUM to LOW", ` + reviewer + `,
		"appliedAt": "2026-05-04T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`
	lapsed := `[{"type": "attestation", "status": "passed", "reason": "Confirmed.", ` + reviewer + `,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`
	attest := `[{"type": "attestation", "status": "passed", "reason": "Reviewed.", ` + reviewer + `,
		"appliedAt": "2026-05-05T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`

	baselineA := `{"name": "Baseline A", "requirements": [` +
		extractRequirement("REQ-1", "["+inForceWaiver+"]") + `,` +
		extractRequirement("REQ-2", sameInstantPair) + `,` +
		extractRequirement("REQ-3", impactOnly) + `,` +
		extractRequirement("REQ-4", lapsed) + `,` +
		extractRequirement("REQ-5", "[]") + `]}`
	baselineB := `{"name": "Baseline B", "requirements": [` + extractRequirement("REQ-1", attest) + `]}`
	return []byte(`{"timestamp": "` + extractTimestamp + `",
		"tool": {"name": "GitLab Vulnerability Report"},
		"components": [{"type": "repository", "name": "security-demo/juice-shop"}],
		"baselines": [` + baselineA + `,` + baselineB + `]}`)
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
	results := extractResults()
	require.True(t, validators.ValidateResults(results).Valid, "the test input is schema-valid results")

	res, err := ExtractOverrides(results, ExtractOptions{})
	require.NoError(t, err)
	assert.True(t, validators.ValidateAmendments(res.Output).Valid, validators.ValidateAmendments(res.Output).Error())
	assert.Equal(t, 4, res.Extracted)
	assert.Equal(t, 2, res.Lapsed, "REQ-2's waiver and REQ-4's attestation lapsed at the results timestamp")

	var want []locatedOverride
	for _, src := range inlineOverrides(t, results) {
		if src.override["expiresAt"] != "2099-12-31T00:00:00Z" {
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
	res, err := ExtractOverrides(results, ExtractOptions{})
	require.NoError(t, err)
	got := extractedOverrides(t, res.Output)
	require.Len(t, got, 2)
	assert.Equal(t, "first", got[0]["reason"])
	assert.Equal(t, "second", got[1]["reason"])
}

func TestExtractOverrides_ImpactOnlyOverrideCarriesNoStatus(t *testing.T) {
	res, err := ExtractOverrides(extractResults(), ExtractOptions{})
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
	require.NoError(t, json.Unmarshal(extractResults(), &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	req["effectiveStatus"], req["effectiveImpact"], req["disposition"] = "passed", 0.5, "waiver"
	results, err := json.Marshal(doc)
	require.NoError(t, err)

	res, err := ExtractOverrides(results, ExtractOptions{})
	require.NoError(t, err)
	for _, ov := range extractedOverrides(t, res.Output) {
		for _, derived := range []string{"effectiveStatus", "effectiveImpact", "disposition"} {
			assert.NotContains(t, ov, derived)
		}
	}
}

func TestExtractOverrides_ChainsTheDocumentByDefault(t *testing.T) {
	res, err := ExtractOverrides(extractResults(), ExtractOptions{})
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
	res, err := ExtractOverrides(extractResults(), ExtractOptions{Draft: true})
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

	_, err = MergeAmendments(extractResults(), res.Output)
	require.ErrorContains(t, err, "incomplete draft")
}

func TestExtractOverrides_NamesTheDocumentFromTheResults(t *testing.T) {
	res, err := ExtractOverrides(extractResults(), ExtractOptions{})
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
		res, err := ExtractOverrides(results, ExtractOptions{})
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(res.Output, &doc))
		assert.Equal(t, tc.want, doc["name"])
	}
}

func TestExtractOverrides_NothingInForceIsAnError(t *testing.T) {
	lapsedOnly := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`) + `]}]}`)
	none := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[]`) + `]}]}`)

	_, err := ExtractOverrides(none, ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides)

	res, err := ExtractOverrides(lapsedOnly, ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides)
	assert.Contains(t, err.Error(), "1 lapsed")
	assert.Empty(t, res.Output, "no document is written for nothing")
}

func TestExtractOverrides_ReportsAnOverrideThatCannotFormAStandaloneOverride(t *testing.T) {
	results := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", `+reviewer+`,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	_, err := ExtractOverrides(results, ExtractOptions{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `requirement "REQ-1" in baseline "B", statusOverrides[0]`)
	assert.Contains(t, err.Error(), "reason")

	_, err = ExtractOverrides(results, ExtractOptions{Draft: true})
	require.Error(t, err, "a draft is not a licence to carry a malformed override")
}

func TestExtractOverrides_RefusesWhatItCannotRead(t *testing.T) {
	_, err := ExtractOverrides([]byte("not json"), ExtractOptions{})
	require.ErrorContains(t, err, "failed to parse results JSON")

	_, err = ExtractOverrides([]byte(`{"baselines": []} {}`), ExtractOptions{})
	require.ErrorContains(t, err, "unexpected data after the top-level value")

	_, err = ExtractOverrides([]byte(`{"timestamp": "`+extractTimestamp+`", "baselines": [{"name": "B",
		"requirements": ["not an object"]}]}`), ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides, "a requirement that is not an object carries nothing")

	_, err = ExtractOverrides([]byte(`{"timestamp": "yesterday", "baselines": []}`), ExtractOptions{})
	require.ErrorContains(t, err, "not an RFC 3339 date-time")

	nameless := []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]`) + `]}]}`)
	_, err = ExtractOverrides(nameless, ExtractOptions{})
	require.ErrorContains(t, err, "baseline 0 has no name")
}

func TestExtractOverrides_UndatedResultsAreJudgedByThePackageClock(t *testing.T) {
	results := []byte(`{"baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", `[{"type": "attestation", "status": "passed", "reason": "r", `+reviewer+`,
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`) + `]}]}`)
	setClock(t, "2020-03-01T00:00:00Z")
	res, err := ExtractOverrides(results, ExtractOptions{})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Extracted)

	setClock(t, "2020-07-01T00:00:00Z")
	_, err = ExtractOverrides(results, ExtractOptions{})
	require.ErrorIs(t, err, ErrNoInForceOverrides)
}

func TestStripOverrides_RemovesTheAmendmentFieldsAndStaysValid(t *testing.T) {
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(extractResults(), &doc))
	req := doc["baselines"].([]interface{})[0].(map[string]interface{})["requirements"].([]interface{})[0].(map[string]interface{})
	req["effectiveStatus"], req["effectiveImpact"], req["disposition"] = "passed", 0.5, "waiver"
	results, err := json.Marshal(doc)
	require.NoError(t, err)

	stripped, err := StripOverrides(results)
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
	original := extractResults()
	res, err := ExtractOverrides(original, ExtractOptions{})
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
	_, err := ExtractOverrides(results, ExtractOptions{})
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

func chainedOrSignedResults() []byte {
	override := func(extra, expires string) string {
		return `[{"type": "waiver", "status": "passed", "reason": "r", ` + reviewer + `,
			"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "` + expires + `"` + extra + `}]`
	}
	link := `, "previousChecksum": {"algorithm": "sha256", "value": "` + strings.Repeat("a", 64) + `"}`
	return []byte(`{"timestamp": "` + extractTimestamp + `", "baselines": [{"name": "B", "requirements": [` +
		extractRequirement("REQ-1", override(link, "2099-12-31T00:00:00Z")) + `,` +
		extractRequirement("REQ-2", override(`, "signature": `+schemaSignature, "2099-12-31T00:00:00Z")) + `,` +
		extractRequirement("REQ-3", override(link, "2026-05-02T00:00:00Z")) + `,` +
		extractRequirement("REQ-4", override("", "2099-12-31T00:00:00Z")) + `]}]}`)
}

func TestExtractOverrides_RefusesToChainOverASignature(t *testing.T) {
	results := chainedOrSignedResults()
	require.True(t, validators.ValidateResults(results).Valid, validators.ValidateResults(results).Error())

	res, err := ExtractOverrides(results, ExtractOptions{})
	require.Error(t, err)
	assert.Empty(t, res.Output, "no document is written")
	assert.Contains(t, err.Error(), `requirement "REQ-2" in baseline "B", statusOverrides[0] (waiver) carries signature`)
	assert.NotContains(t, err.Error(), "REQ-4")
}

// appliedResults runs extract, strip and apply, so its overrides carry apply's links.
func appliedResults(t *testing.T) []byte {
	t.Helper()
	original := extractResults()
	res, err := ExtractOverrides(original, ExtractOptions{})
	require.NoError(t, err)
	stripped, err := StripOverrides(original)
	require.NoError(t, err)
	merged, err := MergeAmendments(stripped, res.Output)
	require.NoError(t, err)
	return merged.Output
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
	first, err := ExtractOverrides(extractResults(), ExtractOptions{})
	require.NoError(t, err)

	again, err := ExtractOverrides(appliedResults(t), ExtractOptions{})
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
		{"a lapsed override left out", "override 2 (REQ-3): previousChecksum does not match override 1 (REQ-1)", 1,
			func(ov map[string]interface{}) { ov["expiresAt"] = "2020-01-01T00:00:00Z" }},
		{"a lapsed first override left out", `requirement "REQ-2" in baseline "Baseline A", statusOverrides[0]`, 0,
			func(ov map[string]interface{}) { ov["expiresAt"] = "2020-01-01T00:00:00Z" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ExtractOverrides(editInline(t, appliedResults(t), tc.index, tc.edit), ExtractOptions{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "existing chain does not verify")
			assert.Contains(t, err.Error(), tc.want)
			assert.Empty(t, res.Output)
		})
	}
}

func TestExtractOverrides_DraftCarriesAnExistingChainOrSignatureUnchanged(t *testing.T) {
	results := chainedOrSignedResults()
	res, err := ExtractOverrides(results, ExtractOptions{Draft: true})
	require.NoError(t, err)
	got := extractedOverrides(t, res.Output)
	require.Len(t, got, 3)
	sources := inlineOverrides(t, results)
	assert.Equal(t, sources[0].override["previousChecksum"], got[0]["previousChecksum"])
	assert.Equal(t, sources[1].override["signature"], got[1]["signature"])
	assert.NotContains(t, got[2], "previousChecksum", "a draft adds no chain of its own")
}

func TestStripOverrides_RemovesTheChecksumsOfAnAppliedDocument(t *testing.T) {
	original := extractResults()
	res, err := ExtractOverrides(original, ExtractOptions{})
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
