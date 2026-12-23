package exportmap

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFloatToken(t *testing.T) {
	assert.Equal(t, json.Number("0.0"), FloatToken(0))
	assert.Equal(t, json.Number("7.5"), FloatToken(7.5))
	assert.Equal(t, json.Number("8.0"), FloatToken(8))
	assert.Equal(t, json.Number("10.0"), FloatToken(10))
	assert.Equal(t, json.Number("9.8"), FloatToken(9.8))
	// renders as a bare decimal token (not a quoted string, not an integer)
	line, err := EncodeLine(map[string]interface{}{"base_score": FloatToken(10)})
	require.NoError(t, err)
	assert.Equal(t, "{\"base_score\":10.0}\n", string(line))
}

func mkResults(statuses ...string) map[string]interface{} {
	var results []interface{}
	for _, s := range statuses {
		results = append(results, map[string]interface{}{"status": s})
	}
	return map[string]interface{}{"results": results}
}

func TestWorstOfResults(t *testing.T) {
	assert.Equal(t, "failed", WorstOfResults(mkResults("passed", "failed")))
	assert.Equal(t, "passed", WorstOfResults(mkResults("passed", "passed")))
	assert.Equal(t, "error", WorstOfResults(mkResults("error", "passed")))
	assert.Equal(t, "notApplicable", WorstOfResults(mkResults("notApplicable")))
	assert.Equal(t, "notReviewed", WorstOfResults(mkResults()))
}

func TestStatusOf(t *testing.T) {
	// no override: rollup == raw, not overridden, not suppressed
	st := StatusOf(mkResults("failed"))
	assert.Equal(t, "failed", st.Raw)
	assert.Equal(t, "failed", st.Rollup)
	assert.False(t, st.Overridden)
	assert.False(t, st.Suppressed)

	// Stored effectiveStatus is an output cache and is never read: with no
	// override records the rollup stays the results roll-up, nothing is
	// overridden or suppressed.
	req := mkResults("failed")
	req["effectiveStatus"] = "passed"
	st = StatusOf(req)
	assert.Equal(t, "failed", st.Raw, "raw stays the lossless results roll-up")
	assert.Equal(t, "failed", st.Rollup, "stale stored value ignored")
	assert.False(t, st.Overridden)
	assert.False(t, st.Suppressed)

	// A governing (non-expired) override drives the rollup: overridden true and,
	// since raw is failing while the effective status is not, suppressed true.
	req2 := mkResults("failed")
	req2["statusOverrides"] = []interface{}{map[string]interface{}{
		"type": "waiver", "status": "passed",
		"appliedAt": "2026-01-02T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
	}}
	st = StatusOf(req2)
	assert.True(t, st.Overridden)
	assert.Equal(t, "passed", st.Rollup)
	assert.True(t, st.Suppressed, "raw-failing driven non-failing → suppressed")

	// statusOverrides present but none governing (statusless): overridden true,
	// rollup == raw, NOT suppressed.
	req3 := mkResults("failed")
	req3["statusOverrides"] = []interface{}{map[string]interface{}{"type": "waiver"}}
	st = StatusOf(req3)
	assert.True(t, st.Overridden)
	assert.Equal(t, "failed", st.Rollup)
	assert.False(t, st.Suppressed)
}

// TestStatusOf_SuppressedMatrix pins the acceptance axis across dispositions:
// suppressing overrides (waiver/falsePositive/attestation drive effectiveStatus
// non-failing) → Suppressed; risk-response overrides that keep the finding
// failing (riskAdjustment/operationalRequirement/poam) → NOT suppressed.
func TestStatusOf_SuppressedMatrix(t *testing.T) {
	// A governing override driving a failing raw verdict to a non-failing
	// effective status suppresses (the verdicts a waiver/falsePositive yields).
	governing := func(status string) []interface{} {
		return []interface{}{map[string]interface{}{
			"type": "waiver", "status": status,
			"appliedAt": "2026-01-02T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
		}}
	}
	for _, eff := range []string{"passed", "notApplicable"} {
		req := mkResults("failed")
		req["statusOverrides"] = governing(eff)
		assert.True(t, StatusOf(req).Suppressed, "raw failed + governing override %s → suppressed", eff)
	}

	// riskAdjustment / operationalRequirement / poam: no status override — the
	// effective status stays failed and the finding stays actionable.
	req := mkResults("failed")
	req["statusOverrides"] = []interface{}{map[string]interface{}{"type": "riskAdjustment", "impact": map[string]interface{}{"value": 0.2}}}
	st := StatusOf(req)
	assert.True(t, st.Overridden)
	assert.False(t, st.Suppressed, "risk-adjusted failure stays actionable")

	// A notApplicable RESULT is a scope claim, not an acceptance decision, so it
	// is not suppression either — and an impact of 0 alone changes nothing.
	na := mkResults("notApplicable")
	na["impact"] = float64(0)
	assert.False(t, StatusOf(na).Suppressed)
	assert.Equal(t, "notApplicable", StatusOf(na).Rollup)

	zeroImpact := mkResults("failed")
	zeroImpact["impact"] = float64(0)
	assert.False(t, StatusOf(zeroImpact).Suppressed)
	assert.Equal(t, "failed", StatusOf(zeroImpact).Rollup, "impact does not reach the status")

	// a passing finding is never suppressed regardless of overrides
	pass := mkResults("passed")
	pass["statusOverrides"] = governing("passed")
	assert.False(t, StatusOf(pass).Suppressed)

	// an errored finding driven to passed is not suppressed (error isn't failing)
	erf := mkResults("error")
	erf["statusOverrides"] = governing("passed")
	assert.False(t, StatusOf(erf).Suppressed)

	assert.True(t, IsFailing("failed"))
	assert.False(t, IsFailing("error"))
	assert.False(t, IsFailing("passed"))
}

func TestGenericAccess(t *testing.T) {
	m, ok := AsMap(map[string]interface{}{"a": 1})
	assert.True(t, ok)
	assert.Equal(t, "", GetStr(m, "a")) // non-string -> ""
	assert.Equal(t, "", GetStr(nil, "x"))

	_, ok = AsMap([]interface{}{})
	assert.False(t, ok)
	s, ok := AsSlice([]interface{}{1, 2})
	assert.True(t, ok)
	assert.Len(t, s, 2)

	dst := map[string]interface{}{}
	SetIf(dst, "keep", "v")
	SetIf(dst, "drop", "")
	assert.Equal(t, map[string]interface{}{"keep": "v"}, dst)

	assert.Equal(t, []string{"x"}, StringSlice("x"))
	assert.Equal(t, []string{"a", "b"}, StringSlice([]interface{}{"a", 1, "b"}))
	assert.Nil(t, StringSlice(42))
}

func TestExtraction(t *testing.T) {
	doc := map[string]interface{}{"components": []interface{}{map[string]interface{}{"name": "web"}}}
	assert.Equal(t, "web", GetStr(FirstComponent(doc), "name"))
	assert.Nil(t, FirstComponent(map[string]interface{}{}))

	req := map[string]interface{}{
		"results":      []interface{}{map[string]interface{}{"startTime": "2024-01-01T00:00:00Z"}},
		"descriptions": []interface{}{map[string]interface{}{"label": "default", "data": "desc"}},
		"refs":         []interface{}{map[string]interface{}{"url": "https://x"}},
	}
	assert.Equal(t, "2024-01-01T00:00:00Z", FirstResultStartTime(req, "fb"))
	assert.Equal(t, "fb", FirstResultStartTime(map[string]interface{}{}, "fb"))
	assert.Equal(t, "desc", DefaultDescription(req))
	assert.Equal(t, "https://x", FirstRefURL(req))

	comp := map[string]interface{}{"componentId": "c1"}
	assert.Equal(t, "c1|base|V-1", EventID(comp, "base", "V-1"))
	assert.Equal(t, "|base|V-1", EventID(nil, "base", "V-1"))
}

func TestEncodeLine(t *testing.T) {
	// key-sorted, HTML not escaped, trailing newline
	line, err := EncodeLine(map[string]interface{}{"b": 1, "a": "x&y"})
	require.NoError(t, err)
	assert.Equal(t, "{\"a\":\"x&y\",\"b\":1}\n", string(line))
}

func TestExport_Driver(t *testing.T) {
	// two baselines × requirements fan out to one line per requirement, in order,
	// each a canonical (key-sorted, newline-terminated) EncodeLine.
	input := []byte(`{"timestamp":"2024-01-01T00:00:00Z","baselines":[` +
		`{"name":"b1","requirements":[{"id":"A"},{"id":"B"}]},` +
		`{"name":"b2","requirements":[{"id":"C"}]}]}`)
	out, err := Export(input, "test-exporter",
		func(req, baseline map[string]interface{}, docTimestamp string, tool, generator, component map[string]interface{}) map[string]interface{} {
			return map[string]interface{}{"id": GetStr(req, "id"), "baseline": GetStr(baseline, "name"), "ts": docTimestamp}
		})
	require.NoError(t, err)
	assert.Equal(t,
		"{\"baseline\":\"b1\",\"id\":\"A\",\"ts\":\"2024-01-01T00:00:00Z\"}\n"+
			"{\"baseline\":\"b1\",\"id\":\"B\",\"ts\":\"2024-01-01T00:00:00Z\"}\n"+
			"{\"baseline\":\"b2\",\"id\":\"C\",\"ts\":\"2024-01-01T00:00:00Z\"}\n",
		string(out))

	// doc-level context is threaded to the builder
	ctxSeen := false
	_, err = Export([]byte(`{"tool":{"name":"t"},"components":[{"name":"h"}],"baselines":[{"requirements":[{"id":"X"}]}]}`), "x",
		func(_, _ map[string]interface{}, _ string, tool, _, component map[string]interface{}) map[string]interface{} {
			assert.Equal(t, "t", GetStr(tool, "name"))
			assert.Equal(t, "h", GetStr(component, "name"))
			ctxSeen = true
			return map[string]interface{}{}
		})
	require.NoError(t, err)
	assert.True(t, ctxSeen)

	noop := func(_, _ map[string]interface{}, _ string, _, _, _ map[string]interface{}) map[string]interface{} {
		return nil
	}
	_, err = Export([]byte(""), "x", noop)
	assert.Error(t, err, "empty input")
	_, err = Export([]byte("not json"), "x", noop)
	assert.Error(t, err, "invalid JSON")
	_, err = Export([]byte(`{"foo":1}`), "x", noop)
	assert.Error(t, err, "missing baselines")
	// empty baselines -> empty output, no error
	out, err = Export([]byte(`{"baselines":[]}`), "x", noop)
	require.NoError(t, err)
	assert.Empty(t, out)
}

func TestFirstCVE(t *testing.T) {
	list := []interface{}{
		map[string]interface{}{"source": "GHSA-xxxx"},
		map[string]interface{}{"source": "cve-2024-1234"}, // case-insensitive prefix
	}
	assert.Equal(t, "cve-2024-1234", FirstCVE(list))
	assert.Equal(t, "", FirstCVE([]interface{}{map[string]interface{}{"source": "NOTCVE"}}))
	assert.Equal(t, "", FirstCVE([]interface{}{map[string]interface{}{"source": "CVE"}})) // too short
	assert.Equal(t, "", FirstCVE(nil))
}

func TestEpochHelpers(t *testing.T) {
	sec, ok := EpochSeconds("2024-01-01T00:00:00Z")
	require.True(t, ok)
	assert.Equal(t, int64(1704067200), sec)
	_, ok = EpochSeconds("")
	assert.False(t, ok)

	ms, ok := EpochMillis("2024-01-01T00:00:00Z")
	require.True(t, ok)
	assert.Equal(t, int64(1704067200000), ms)
	_, ok = EpochMillis("")
	assert.False(t, ok)
}

func TestEncodeDocument(t *testing.T) {
	// Two-space indentation, and otherwise everything EncodeLine guarantees:
	// key-sorted, HTML not escaped, negative zero normalized, trailing newline.
	// The TS stringifyDocument asserts these same bytes. String escaping is
	// indentation-independent and stays covered by the EncodeLine cases.
	doc, err := EncodeDocument(map[string]interface{}{
		"b": []interface{}{1, "x&y"},
		"a": map[string]interface{}{"z": math.Copysign(0, -1), "sep": "plain"},
	})
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"a\": {\n    \"sep\": \"plain\",\n    \"z\": 0\n  },\n"+
		"  \"b\": [\n    1,\n    \"x&y\"\n  ]\n}\n", string(doc))
}

func TestEncodeDocument_RawNumberTokensSurvive(t *testing.T) {
	// json.Number marshals verbatim at any indentation, which is what keeps
	// FloatToken's decimal-point contract intact for a document exporter too.
	doc, err := EncodeDocument(map[string]interface{}{"score": FloatToken(8)})
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"score\": 8.0\n}\n", string(doc))
}

func TestEncodeLine_NonBMPKeyOrder(t *testing.T) {
	// Keys sort bytewise (UTF-8 == code-point): a < U+E000 < U+1F600. The TS
	// canonicalize must reproduce this exact order (see exportmap.test.ts) — a
	// supplementary-plane key is where JS's default UTF-16 sort diverges.
	line, err := EncodeLine(map[string]interface{}{"a": 1, "": 2, "\U0001F600": 3})
	require.NoError(t, err)
	assert.Equal(t, "{\"a\":1,\"\":2,\"\U0001F600\":3}\n", string(line))
}

func TestEncodeLine_JSONPEscaping(t *testing.T) {
	// Go escapes U+2028/U+2029 in string values (JSONP safety); TS stringifyLine
	// mirrors this so the two stay byte-identical.
	line, err := EncodeLine(map[string]interface{}{"k": "line sep end"})
	require.NoError(t, err)
	assert.Equal(t, "{\"k\":\"line\\u2028sep\\u2029end\"}\n", string(line))
}

func TestBuildHDFBlock(t *testing.T) {
	req := map[string]interface{}{
		"id":               "V-1",
		"effectiveStatus":  "passed",
		"effectiveImpact":  0.3,
		"impact":           0.7,
		"severity":         "high",
		"disposition":      "waiver",
		"tags":             map[string]interface{}{"nist": []interface{}{"AC-6"}, "cci": []interface{}{"CCI-1"}},
		"cvss":             []interface{}{map[string]interface{}{"baseScore": 7.5}},
		"cwe":              []interface{}{"CWE-79"},
		"epss":             0.1,
		"kev":              true,
		"affectedPackages": []interface{}{"pkg"},
		"descriptions":     []interface{}{map[string]interface{}{"label": "default", "data": "d"}},
		"results":          []interface{}{map[string]interface{}{"status": "failed"}},
		"statusOverrides":  []interface{}{map[string]interface{}{"type": "waiver"}},
		"poams":            []interface{}{map[string]interface{}{"id": "P-1"}},
		"code":             "control code",
		"refs":             []interface{}{map[string]interface{}{"url": "https://x"}},
	}
	baseline := map[string]interface{}{"name": "b1"}
	gen := map[string]interface{}{"name": "g"}
	tool := map[string]interface{}{"name": "t"}
	hdf := BuildHDFBlockFromStatus(req, baseline, Status{Raw: "failed", Overridden: true, Suppressed: true}, gen, tool, "0.1.0")

	assert.Equal(t, "failed", hdf["status"])
	assert.Equal(t, true, hdf["overridden"])
	assert.Equal(t, true, hdf["suppressed"])
	assert.Equal(t, "0.1.0", hdf["exporter_version"])
	assert.Equal(t, "V-1", hdf["control_id"])
	assert.Equal(t, "b1", hdf["baseline"])
	assert.Equal(t, "passed", hdf["effective_status"])
	assert.Equal(t, 0.3, hdf["effective_impact"])
	assert.Equal(t, 0.7, hdf["impact"])
	assert.Equal(t, "high", hdf["severity"])
	assert.Equal(t, "waiver", hdf["disposition"])
	assert.Equal(t, []interface{}{"AC-6"}, hdf["nist"])
	assert.Equal(t, []interface{}{"CCI-1"}, hdf["cci"])
	for _, k := range []string{"tags", "cvss", "cwe", "epss", "kev", "affected_packages", "descriptions", "results", "status_overrides", "poams", "refs"} {
		assert.Contains(t, hdf, k, "passthrough key %q present", k)
	}
	assert.Equal(t, "control code", hdf["code"])
	assert.Equal(t, gen, hdf["generator"])
	assert.Equal(t, tool, hdf["tool"])

	// minimal req: optionals + generator/tool absent, empty id skipped by SetIf
	minimal := BuildHDFBlockFromStatus(map[string]interface{}{}, map[string]interface{}{}, Status{Raw: "passed"}, nil, nil, "0.1.0")
	assert.Equal(t, "passed", minimal["status"])
	assert.Equal(t, false, minimal["suppressed"])
	assert.NotContains(t, minimal, "effective_status")
	assert.NotContains(t, minimal, "generator")
	assert.NotContains(t, minimal, "tool")
	assert.NotContains(t, minimal, "control_id")
	assert.NotContains(t, minimal, "nist")
}

// The map-shaped twin of shared.GoverningOverrideIndex, for the exporters that
// work on generically-parsed JSON. Same rule: most recently applied non-expired
// override, never array position — our own writers append, so position is the
// opposite of recency on a document amended twice.
// A revoked override is history: an older one still in force governs instead.
func TestGoverningOverrideIndex_MapShapedSkipsRevoked(t *testing.T) {
	older := map[string]interface{}{
		"type": "waiver", "status": "passed", "appliedAt": "2024-06-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
	}
	revoked := map[string]interface{}{
		"type": "attestation", "status": "passed", "appliedAt": "2025-01-01T00:00:00Z",
		"expiresAt": "2099-12-31T00:00:00Z", "revokedAt": "2025-02-01T00:00:00Z",
	}
	ref := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	if got := GoverningOverrideIndex([]interface{}{older, revoked}, ref); got != 0 {
		t.Errorf("got %d, want 0 (the revoked override governs nothing)", got)
	}
}

func TestGoverningOverrideIndex_MapShaped(t *testing.T) {
	older := map[string]interface{}{
		"type": "waiver", "status": "passed", "reason": "older",
		"appliedAt": "2024-06-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
	}
	newer := map[string]interface{}{
		"type": "riskAdjustment", "reason": "newer",
		"appliedAt": "2025-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
	}
	expired := map[string]interface{}{
		"type": "riskAdjustment", "reason": "expired",
		"appliedAt": "2026-01-01T00:00:00Z", "expiresAt": "2020-01-01T00:00:00Z",
	}
	ref, err := time.Parse(time.RFC3339, "2026-06-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}

	if got := GoverningOverrideIndex([]interface{}{older, newer}, ref); got != 1 {
		t.Errorf("appended order: got %d, want 1 (the newest governs even when last)", got)
	}
	if got := GoverningOverrideIndex([]interface{}{newer, older}, ref); got != 0 {
		t.Errorf("prepended order: got %d, want 0 (same answer either way)", got)
	}
	if got := GoverningOverrideIndex([]interface{}{older, newer, expired}, ref); got != 1 {
		t.Errorf("expired newest: got %d, want 1", got)
	}
	if got := GoverningOverrideIndex(nil, ref); got != -1 {
		t.Errorf("empty: got %d, want -1", got)
	}
	// A malformed entry must not govern, and must not take the whole export down.
	if got := GoverningOverrideIndex([]interface{}{"not an object", newer}, ref); got != 1 {
		t.Errorf("malformed entry: got %d, want 1", got)
	}
}

// Disposition is the map-shaped twin of shared.RequirementDisposition, including
// its no-overrides fallback to the stored field. The boundary that matters: an
// EXPIRED override still means the document carries overrides, so it suppresses
// the fallback rather than triggering it.
func TestDisposition_FallbackBoundary(t *testing.T) {
	governing := map[string]interface{}{
		"type": "riskAdjustment", "reason": "r",
		"appliedAt": "2025-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
	}
	expired := map[string]interface{}{
		"type": "waiver", "reason": "r",
		"appliedAt": "2024-01-01T00:00:00Z", "expiresAt": "2020-01-01T00:00:00Z",
	}
	ref, err := time.Parse(time.RFC3339, "2026-06-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		req  map[string]interface{}
		want string
	}{
		{"the governing override wins over a disagreeing stored field",
			map[string]interface{}{"disposition": "waiver", "statusOverrides": []interface{}{governing}}, "riskAdjustment"},
		{"no overrides at all falls back to the stored field",
			map[string]interface{}{"disposition": "waiver"}, "waiver"},
		{"an expired override suppresses the fallback — the document does carry overrides",
			map[string]interface{}{"disposition": "waiver", "statusOverrides": []interface{}{expired}}, ""},
		{"nothing at all yields nothing", map[string]interface{}{}, ""},
		{"a type-less governing override yields empty, never a placeholder",
			map[string]interface{}{"statusOverrides": []interface{}{map[string]interface{}{"reason": "r"}}}, ""},
	}
	for _, c := range cases {
		if got := Disposition(c.req, ref); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

type exportmapStatusCase struct {
	Name string `json:"name"`
	Note string `json:"note"`
	Want struct {
		Raw        string `json:"raw"`
		Rollup     string `json:"rollup"`
		Overridden bool   `json:"overridden"`
		Suppressed bool   `json:"suppressed"`
	} `json:"want"`
	Requirement map[string]interface{} `json:"requirement"`
}

func loadExportmapStatusCases(t *testing.T) []exportmapStatusCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "exportmap-status-cases.json"))
	require.NoError(t, err)
	var doc struct {
		Cases []exportmapStatusCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.NotEmpty(t, doc.Cases)
	return doc.Cases
}

// The shared case table pins both resolvers to the same verdicts. StatusOf
// builds the canonical override input from raw JSON itself rather than through
// the requirement bridge, so the Go zero time has to be normalized here too or
// the suppression axis flips between languages on the same document.
func TestStatusOf_SharedCaseTable(t *testing.T) {
	for _, c := range loadExportmapStatusCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			got := StatusOf(c.Requirement)
			assert.Equal(t, c.Want.Raw, got.Raw, c.Note)
			assert.Equal(t, c.Want.Rollup, got.Rollup, c.Note)
			assert.Equal(t, c.Want.Overridden, got.Overridden, c.Note)
			assert.Equal(t, c.Want.Suppressed, got.Suppressed, c.Note)
		})
	}
}

// The five requirement fields below are schema-valid on Evaluated_Requirement but
// were absent from the passthrough map, so every exporter using this block dropped
// them. Asserted by value, not presence: a presence-only check passes when the
// wrong value is carried.
func TestBuildHDFBlock_CarriesTheRequirementFieldsTheBagDropped(t *testing.T) {
	req := map[string]interface{}{
		"id":                 "V-2",
		"evidence":           []interface{}{map[string]interface{}{"type": "log", "data": "bG9n"}},
		"effectiveChecksum":  map[string]interface{}{"algorithm": "sha256", "value": "abc"},
		"controlType":        "technical",
		"verificationMethod": "automated",
		"applicability":      "required",
	}
	hdf := BuildHDFBlockFromStatus(req, map[string]interface{}{"name": "b"}, Status{Raw: "passed"}, nil, nil, "0.1.0")

	assert.Equal(t, []interface{}{map[string]interface{}{"type": "log", "data": "bG9n"}}, hdf["evidence"])
	assert.Equal(t, map[string]interface{}{"algorithm": "sha256", "value": "abc"}, hdf["effective_checksum"])
	assert.Equal(t, "technical", hdf["control_type"])
	assert.Equal(t, "automated", hdf["verification_method"])
	assert.Equal(t, "required", hdf["applicability"])
}

// A requirement that omits them must not gain empty keys — the block is read by
// consumers that distinguish absent from empty.
func TestBuildHDFBlock_OmitsTheNewFieldsWhenAbsent(t *testing.T) {
	hdf := BuildHDFBlockFromStatus(map[string]interface{}{"id": "V-3"},
		map[string]interface{}{"name": "b"}, Status{Raw: "passed"}, nil, nil, "0.1.0")

	for _, k := range []string{"evidence", "effective_checksum", "control_type", "verification_method", "applicability"} {
		assert.NotContains(t, hdf, k, "absent field %q must not appear", k)
	}
}

// externalReferences is declared on Requirement_Core, which Evaluated_Requirement
// composes, so it is a requirement field as well as a document-root one. The dist
// bundle embeds the common-primitives subschema under a $defs key equal to that
// subschema's $id, with Requirement_Core under its $defs in turn — so a walk that
// follows only #/$defs/<Name> stops at Evaluated_Requirement's own 16 properties and
// never reaches this field. The same hiding place holds controlType,
// verificationMethod and applicability; evidence and effectiveChecksum are among the
// 16 and were dropped for a different reason.
func TestBuildHDFBlock_CarriesRequirementExternalReferences(t *testing.T) {
	req := map[string]interface{}{
		"id": "V-4",
		"externalReferences": []interface{}{
			map[string]interface{}{"sourceName": "NVD", "href": "https://nvd.nist.gov/vuln/detail/CVE-2021-1", "kind": "advisory"},
		},
	}
	hdf := BuildHDFBlockFromStatus(req, map[string]interface{}{"name": "b"}, Status{Raw: "passed"}, nil, nil, "0.1.0")

	assert.Equal(t, []interface{}{
		map[string]interface{}{"sourceName": "NVD", "href": "https://nvd.nist.gov/vuln/detail/CVE-2021-1", "kind": "advisory"},
	}, hdf["external_references"])
}

// The baseline's declared metadata reaches hdf.* by value, integrity whole: a
// consumer verifying a profile hash needs the algorithm and any signature with it.
func TestAddBaselineMetadata_CarriesTheDeclaredBaselineFields(t *testing.T) {
	integrity := map[string]interface{}{
		"algorithm": "sha256",
		"checksum":  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"signature": "MEUCIQ",
		"signedBy":  "release@example.com",
	}
	hdf := map[string]interface{}{}
	AddBaselineMetadata(hdf, map[string]interface{}{
		"name": "b", "title": "B Baseline", "version": "2.1.0", "integrity": integrity,
	})

	assert.Equal(t, map[string]interface{}{
		"baseline_title":     "B Baseline",
		"baseline_version":   "2.1.0",
		"baseline_integrity": integrity,
	}, hdf)
}

func TestAddBaselineMetadata_OmitsWhatTheBaselineLacks(t *testing.T) {
	hdf := map[string]interface{}{}
	AddBaselineMetadata(hdf, map[string]interface{}{"name": "b"})

	assert.Empty(t, hdf, "absent baseline fields must not appear as empty keys")
}

// The deprecated three-argument form must produce exactly what the Status form does.
func TestBuildHDFBlock_DeprecatedFormMatchesStatusForm(t *testing.T) {
	req := map[string]interface{}{"id": "V-9", "effectiveStatus": "passed", "impact": 0.7, "tags": map[string]interface{}{"nist": []interface{}{"AC-1"}}}
	baseline := map[string]interface{}{"name": "b"}
	for _, st := range []Status{{Raw: "failed", Overridden: true, Suppressed: true}, {Raw: "passed"}, {Raw: "error", Overridden: true}} {
		want := BuildHDFBlockFromStatus(req, baseline, st, map[string]interface{}{"name": "g"}, map[string]interface{}{"name": "t"}, "0.1.0")
		got := BuildHDFBlock(req, baseline, st.Raw, st.Overridden, st.Suppressed, map[string]interface{}{"name": "g"}, map[string]interface{}{"name": "t"}, "0.1.0")
		assert.Equal(t, want, got)
	}
}
