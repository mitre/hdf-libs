package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	diff "github.com/mitre/hdf-libs/hdf-diff/go/v3"
	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// triagedTimestamp is triaged.hdf.json's own timestamp, where its expiry is judged.
const triagedTimestamp = "2026-09-21T02:31:44Z"

func gitlabVulnFixturePath(name string) string {
	return filepath.Join("..", "..", "..", "..", "hdf-converters", "converters",
		"gitlab-vulnerabilities-to-hdf", "fixtures", "expected", name)
}

// pinAmendClock makes verify and apply judge expiry at instant, not the wall clock.
func pinAmendClock(t *testing.T, instant string) {
	t.Helper()
	at, err := time.Parse(time.RFC3339, instant)
	require.NoError(t, err)
	amend.Now = func() time.Time { return at }
	t.Cleanup(func() { amend.Now = time.Now })
}

type inlineSource struct {
	baseline, requirement string
	fields                map[string]json.RawMessage
}

// triagedInForce lists triaged.hdf.json's inline overrides in force at its timestamp.
func triagedInForce(t *testing.T) []inlineSource {
	t.Helper()
	data, err := os.ReadFile(gitlabVulnFixturePath("triaged.hdf.json"))
	require.NoError(t, err)
	var doc struct {
		Baselines []struct {
			Name         string `json:"name"`
			Requirements []struct {
				ID              string                       `json:"id"`
				StatusOverrides []map[string]json.RawMessage `json:"statusOverrides"`
			} `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	ref, err := time.Parse(time.RFC3339, triagedTimestamp)
	require.NoError(t, err)
	var out []inlineSource
	for _, b := range doc.Baselines {
		for _, r := range b.Requirements {
			for _, ov := range r.StatusOverrides {
				var window struct {
					ExpiresAt time.Time  `json:"expiresAt"`
					RevokedAt *time.Time `json:"revokedAt"`
				}
				raw, err := json.Marshal(ov)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(raw, &window))
				in := hdfutil.StatusOverrideInput{ExpiresAt: window.ExpiresAt, RevokedAt: hdfutil.Deref(window.RevokedAt)}
				if hdfutil.OverrideInForce(in, ref) {
					out = append(out, inlineSource{b.Name, r.ID, ov})
				}
			}
		}
	}
	return out
}

func compactJSON(t *testing.T, raw []byte) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, json.Compact(&buf, raw))
	return buf.String()
}

// ladderPosture is every requirement's effective status, impact and disposition as the
// effective-status ladder computes them at the document's own timestamp.
func ladderPosture(t *testing.T, data []byte) map[string]string {
	t.Helper()
	var doc hdf.HDFResults
	require.NoError(t, json.Unmarshal(data, &doc))
	require.NotNil(t, doc.Timestamp)
	ref := doc.Timestamp.Format(time.RFC3339)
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

func TestAmendExtract_TriagedFixtureYieldsOneEntryPerInlineOverride(t *testing.T) {
	pinAmendClock(t, triagedTimestamp)
	dir := t.TempDir()
	amendmentsPath := filepath.Join(dir, "amendments.json")
	strippedPath := filepath.Join(dir, "stripped.json")
	mergedPath := filepath.Join(dir, "merged.json")
	source := gitlabVulnFixturePath("triaged.hdf.json")

	_, stderr, err := executeCommand("amend", "extract", "--from", source, "-o", amendmentsPath,
		"--stripped-results", strippedPath)
	require.NoError(t, err)
	assert.Contains(t, stderr, "Extracted 8 in-force override(s)")
	assert.Contains(t, stderr, "3 revoked by "+triagedTimestamp+" left out")

	amendments, err := os.ReadFile(amendmentsPath)
	require.NoError(t, err)
	verdict := validators.ValidateAmendments(amendments)
	require.True(t, verdict.Valid, verdict.Error())

	var doc struct {
		Overrides []map[string]json.RawMessage `json:"overrides"`
	}
	require.NoError(t, json.Unmarshal(amendments, &doc))
	want := triagedInForce(t)
	require.Len(t, want, 8)
	require.Len(t, doc.Overrides, len(want))
	for i, src := range want {
		got := doc.Overrides[i]
		assert.JSONEq(t, fmt.Sprintf("%q", src.requirement), string(got["requirementId"]))
		assert.JSONEq(t, fmt.Sprintf("%q", src.baseline), string(got["baselineRef"]))
		for key, value := range src.fields {
			assert.Equal(t, compactJSON(t, value), compactJSON(t, got[key]), "override %d field %s", i, key)
		}
		for _, derived := range []string{"disposition", "effectiveStatus", "effectiveImpact"} {
			assert.NotContains(t, got, derived)
		}
	}

	original, err := os.ReadFile(source)
	require.NoError(t, err)
	_, stderr, err = executeCommand("amend", "apply", "--results", strippedPath, "--amendments", amendmentsPath,
		"-o", mergedPath)
	require.NoError(t, err)
	assert.Contains(t, stderr, "Applied 8 of 8 override(s)")
	merged, err := os.ReadFile(mergedPath)
	require.NoError(t, err)
	assert.Equal(t, ladderPosture(t, original), ladderPosture(t, merged))
}

func TestAmendExtract_ImpactOnlyOverrideCarriesNoStatus(t *testing.T) {
	out := filepath.Join(t.TempDir(), "amendments.json")
	_, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("triaged.hdf.json"), "-o", out)
	require.NoError(t, err)
	data, err := os.ReadFile(out)
	require.NoError(t, err)

	var doc struct {
		Overrides []map[string]interface{} `json:"overrides"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	var adjustment map[string]interface{}
	for _, ov := range doc.Overrides {
		if ov["requirementId"] == "4ce90930-d40c-5a64-939a-c69d534e6f7f" {
			adjustment = ov
		}
	}
	require.NotNil(t, adjustment)
	assert.Equal(t, "riskAdjustment", adjustment["type"])
	assert.Equal(t, map[string]interface{}{"value": 0.3}, adjustment["impact"])
	assert.NotContains(t, adjustment, "status")
}

func TestAmendExtract_StrippedResultsCarryNoAmendmentFields(t *testing.T) {
	dir := t.TempDir()
	stripped := filepath.Join(dir, "stripped.json")
	_, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("triaged.hdf.json"),
		"-o", filepath.Join(dir, "a.json"), "--stripped-results", stripped)
	require.NoError(t, err)
	data, err := os.ReadFile(stripped)
	require.NoError(t, err)
	assertHDFOutput(t, data)
	for _, field := range []string{"statusOverrides", "disposition", "effectiveStatus", "effectiveImpact"} {
		assert.NotContains(t, string(data), `"`+field+`"`)
	}
}

func TestAmendExtract_VerifyReportsAVerifiedChain(t *testing.T) {
	pinAmendClock(t, triagedTimestamp)
	source := gitlabVulnFixturePath("triaged.hdf.json")
	out := filepath.Join(t.TempDir(), "amendments.json")
	_, _, err := executeCommand("amend", "extract", "--from", source, "-o", out)
	require.NoError(t, err)

	stdout, _, err := executeCommand("amend", "verify", out)
	require.NoError(t, err)
	assert.Contains(t, stdout, "Total amendments: 8")
	assert.Contains(t, stdout, "Chain:            ✓ verified")

	stdout, _, err = executeCommand("amend", "verify", out, source)
	require.NoError(t, err)
	assert.Contains(t, stdout, "All checks passed.")
}

func TestAmendExtract_DraftIsRefusedByApply(t *testing.T) {
	pinAmendClock(t, triagedTimestamp)
	source := gitlabVulnFixturePath("triaged.hdf.json")
	out := filepath.Join(t.TempDir(), "draft.json")
	_, stderr, err := executeCommand("amend", "extract", "--from", source, "--draft", "-o", out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "draft")

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"_draft": true`)
	assert.NotContains(t, string(data), "previousChecksum")

	_, _, err = executeCommand("amend", "apply", "--results", source, "--amendments", out)
	require.ErrorContains(t, err, "incomplete draft")
}

func TestAmendExtract_NoInlineOverrideIsAClearError(t *testing.T) {
	out := filepath.Join(t.TempDir(), "amendments.json")
	_, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("clean.hdf.json"), "-o", out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no inline override in force")
	assert.NoFileExists(t, out, "no empty or invalid document is written")
}

func TestAmendExtract_WritesToStdoutByDefault(t *testing.T) {
	stdout, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("triaged.hdf.json"))
	require.NoError(t, err)
	assert.True(t, validators.ValidateAmendments([]byte(stdout)).Valid)
}

func TestAmendExtract_GatesItsInput(t *testing.T) {
	dir := t.TempDir()
	amendments := filepath.Join(dir, "amendments.json")
	require.NoError(t, os.WriteFile(amendments, []byte(`{"name": "n", "overrides": [{"type": "waiver",
		"requirementId": "AC-1", "status": "passed", "reason": "r",
		"appliedBy": {"type": "email", "identifier": "admin@example.com"},
		"appliedAt": "2026-03-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]}`), 0o600))
	invalid := filepath.Join(dir, "invalid.json")
	require.NoError(t, os.WriteFile(invalid, []byte(`{"baselines": [{"name": "B"}]}`), 0o600))

	for _, tc := range []struct{ name, path, want string }{
		{"not results", amendments, "hdf amend extract"},
		{"schema-invalid results", invalid, "not schema-valid"},
		{"missing file", filepath.Join(dir, "absent.json"), "failed to read results file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := executeCommand("amend", "extract", "--from", tc.path)
			require.ErrorContains(t, err, tc.want)
		})
	}

	_, _, err := executeCommand("amend", "extract")
	require.ErrorContains(t, err, `"from" not set`)
}

func TestAmendExtract_ReportsAnUnwritableTarget(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	source := gitlabVulnFixturePath("triaged.hdf.json")

	_, _, err := executeCommand("amend", "extract", "--from", source, "-o", filepath.Join(missing, "a.json"))
	require.ErrorContains(t, err, "failed to write amendments")

	_, _, err = executeCommand("amend", "extract", "--from", source, "-o", filepath.Join(t.TempDir(), "a.json"),
		"--stripped-results", filepath.Join(missing, "s.json"))
	require.ErrorContains(t, err, "failed to write stripped results")
}

// triagedWithPriorProof is triaged.hdf.json with, in memory only (no real fixture
// carries either), a dangling chain link on 10ec526c and/or a signature on 4ce90930.
func triagedWithPriorProof(t *testing.T, fields ...string) string {
	t.Helper()
	data, err := os.ReadFile(gitlabVulnFixturePath("triaged.hdf.json"))
	require.NoError(t, err)
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &doc))
	var sig map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(`{"type": "JsonWebSignature2020",
		"created": "2025-12-14T10:00:00Z",
		"creator": {"identifier": "security-team@example.com", "type": "email"},
		"signatureValue": "eyJhbGciOiJSUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19..MEYCIQDvKbtLRhWAa",
		"proofPurpose": "attestation", "verificationMethod": {"type": "JsonWebKey2020",
		"controller": "did:example:123456789abcdefghi", "publicKeyJwk": {"kty": "RSA",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtV", "e": "AQAB"}}}`), &sig))
	added := map[string]map[string]interface{}{
		"10ec526c-423f-5718-ad4a-4f59e8de00bf": {"previousChecksum": map[string]interface{}{
			"algorithm": "sha256", "value": strings.Repeat("a", 64)}},
		"4ce90930-d40c-5a64-939a-c69d534e6f7f": {"signature": sig},
	}
	wanted := strings.Join(fields, ",")
	for _, b := range doc["baselines"].([]interface{}) {
		for _, r := range b.(map[string]interface{})["requirements"].([]interface{}) {
			req := r.(map[string]interface{})
			for key, value := range added[req["id"].(string)] {
				if strings.Contains(wanted, key) {
					req["statusOverrides"].([]interface{})[0].(map[string]interface{})[key] = value
				}
			}
		}
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "triaged-proof.hdf.json")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	require.True(t, validators.ValidateResults(out).Valid)
	return path
}

// triagedWithLapsedDeadlines is triaged.hdf.json with two in-force overrides given a
// deadline before its timestamp and no revocation, in a temp file: a genuine lapse.
func triagedWithLapsedDeadlines(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(gitlabVulnFixturePath("triaged.hdf.json"))
	require.NoError(t, err)
	var doc map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &doc))
	lapse := map[string]bool{
		"10ec526c-423f-5718-ad4a-4f59e8de00bf": true, "4ce90930-d40c-5a64-939a-c69d534e6f7f": true,
	}
	for _, b := range doc["baselines"].([]interface{}) {
		for _, r := range b.(map[string]interface{})["requirements"].([]interface{}) {
			req := r.(map[string]interface{})
			if lapse[req["id"].(string)] {
				req["statusOverrides"].([]interface{})[0].(map[string]interface{})["expiresAt"] = "2026-01-01T00:00:00Z"
			}
		}
	}
	out, err := json.Marshal(doc)
	require.NoError(t, err)
	require.True(t, validators.ValidateResults(out).Valid, "the lapsed copy stays schema-valid")
	path := filepath.Join(t.TempDir(), "lapsed.hdf.json")
	require.NoError(t, os.WriteFile(path, out, 0o600))
	return path
}

func TestAmendExtract_RefusesAnExpiredOverrideAndWritesNothing(t *testing.T) {
	source := triagedWithLapsedDeadlines(t)
	dir := t.TempDir()
	out, stripped := filepath.Join(dir, "amendments.json"), filepath.Join(dir, "stripped.json")

	_, _, err := executeCommand("amend", "extract", "--from", source, "-o", out, "--stripped-results", stripped)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired without being revoked at "+triagedTimestamp)
	assert.Contains(t, err.Error(), `requirement "10ec526c-423f-5718-ad4a-4f59e8de00bf"`)
	assert.Contains(t, err.Error(), `(attestation) expired at 2026-01-01T00:00:00Z`)
	assert.Contains(t, err.Error(), `requirement "4ce90930-d40c-5a64-939a-c69d534e6f7f"`)
	assert.Contains(t, err.Error(), `(riskAdjustment) expired at 2026-01-01T00:00:00Z`)
	assert.NoFileExists(t, out)
	assert.NoFileExists(t, stripped)
}

func TestAmendExtract_RefusesToChainOverASignature(t *testing.T) {
	source := triagedWithPriorProof(t, "signature")
	out := filepath.Join(t.TempDir(), "amendments.json")

	_, _, err := executeCommand("amend", "extract", "--from", source, "-o", out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `requirement "4ce90930-d40c-5a64-939a-c69d534e6f7f"`)
	assert.Contains(t, err.Error(), `statusOverrides[0] (riskAdjustment) carries signature`)
	assert.NoFileExists(t, out)
}

func TestAmendExtract_RefusesAnExistingChainThatDoesNotVerify(t *testing.T) {
	source := triagedWithPriorProof(t, "previousChecksum")
	out := filepath.Join(t.TempDir(), "amendments.json")

	_, _, err := executeCommand("amend", "extract", "--from", source, "-o", out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "existing chain does not verify")
	assert.Contains(t, err.Error(), `requirement "10ec526c-423f-5718-ad4a-4f59e8de00bf"`)
	assert.Contains(t, err.Error(), "links to an override this document does not carry")
	assert.NoFileExists(t, out)
}

func TestAmendExtract_DraftCarriesAChainLinkAndSignatureUnchanged(t *testing.T) {
	source := triagedWithPriorProof(t, "previousChecksum", "signature")
	out := filepath.Join(t.TempDir(), "amendments.json")
	_, _, err := executeCommand("amend", "extract", "--from", source, "--draft", "-o", out)
	require.NoError(t, err, "a draft is not chained, so it carries both unchanged")
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Contains(t, string(data), strings.Repeat("a", 64))
	assert.Contains(t, string(data), `"signatureValue"`)
}

func TestAmendExtract_ReExtractsAnAppliedFileKeepingItsChain(t *testing.T) {
	pinAmendClock(t, triagedTimestamp)
	dir := t.TempDir()
	first, scan := filepath.Join(dir, "first.json"), filepath.Join(dir, "scan.json")
	merged, second := filepath.Join(dir, "merged.json"), filepath.Join(dir, "second.json")
	_, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("triaged.hdf.json"),
		"-o", first, "--stripped-results", scan)
	require.NoError(t, err)
	_, _, err = executeCommand("amend", "apply", "--results", scan, "--amendments", first, "-o", merged)
	require.NoError(t, err)

	_, stderr, err := executeCommand("amend", "extract", "--from", merged, "-o", second)
	require.NoError(t, err)
	assert.Contains(t, stderr, "kept the existing verified chain")

	stdout, _, err := executeCommand("amend", "verify", second)
	require.NoError(t, err)
	assert.Contains(t, stdout, "Chain:            \u2713 verified")

	var a, b struct {
		Overrides []map[string]interface{} `json:"overrides"`
	}
	firstData, err := os.ReadFile(first)
	require.NoError(t, err)
	secondData, err := os.ReadFile(second)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(firstData, &a))
	require.NoError(t, json.Unmarshal(secondData, &b))
	assert.Equal(t, a.Overrides, b.Overrides, "the chain is kept, not rewritten")
}

func TestAmendExtract_StripsTheChecksumsOfAnAppliedDocument(t *testing.T) {
	pinAmendClock(t, triagedTimestamp)
	dir := t.TempDir()
	amendments, scan := filepath.Join(dir, "a.json"), filepath.Join(dir, "scan.json")
	merged, restripped := filepath.Join(dir, "merged.json"), filepath.Join(dir, "restripped.json")
	_, _, err := executeCommand("amend", "extract", "--from", gitlabVulnFixturePath("triaged.hdf.json"),
		"-o", amendments, "--stripped-results", scan)
	require.NoError(t, err)
	_, _, err = executeCommand("amend", "apply", "--results", scan, "--amendments", amendments, "-o", merged)
	require.NoError(t, err)
	applied, err := os.ReadFile(merged)
	require.NoError(t, err)
	require.Contains(t, string(applied), `"preAmendmentChecksum"`)
	require.Contains(t, string(applied), `"effectiveChecksum"`)

	_, _, err = executeCommand("amend", "extract", "--from", merged, "-o", filepath.Join(dir, "a2.json"),
		"--stripped-results", restripped)
	require.NoError(t, err)
	data, err := os.ReadFile(restripped)
	require.NoError(t, err)
	assertHDFOutput(t, data)
	assert.NotContains(t, string(data), `"preAmendmentChecksum"`)
	assert.NotContains(t, string(data), `"effectiveChecksum"`)
}
