package hdfversion

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

func convertersDir() string {
	_, thisFile, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "converters")
}

func legacyhdfFixture(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join(convertersDir(), "legacyhdf-to-hdf", "fixtures", "input", name)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return data
}

// Version identifiers: v2 = legacy Heimdall schema (profiles/platform),
// v3 = modern hdf-libs schema (baselines/components). There is no HDF v1
// transform (v1 = raw InSpec; see NormalizeVersion).

func TestTransformHDF_LegacyToModern(t *testing.T) {
	legacyInput := legacyhdfFixture(t, "minimal.json")

	output, _, err := TransformHDF(legacyInput, LegacyVersion, ModernVersion)
	require.NoError(t, err)
	require.NotEmpty(t, output)

	// Output should be valid JSON with modern (v3) structure.
	var modern map[string]any
	require.NoError(t, json.Unmarshal(output, &modern))
	assert.Contains(t, modern, "baselines", "modern output should have baselines")
	assert.Contains(t, modern, "components", "modern output should have components")
	// Should NOT have legacy fields.
	assert.NotContains(t, modern, "profiles", "modern output should not have profiles")
	assert.NotContains(t, modern, "platform", "modern output should not have platform")
}

func TestTransformHDF_ModernToLegacy(t *testing.T) {
	// First get a modern document by upgrading a legacy one.
	legacyInput := legacyhdfFixture(t, "minimal.json")
	modernOutput, _, err := TransformHDF(legacyInput, LegacyVersion, ModernVersion)
	require.NoError(t, err)

	// Now downgrade back to the legacy shape.
	legacyOutput, _, err := TransformHDF(modernOutput, ModernVersion, LegacyVersion)
	require.NoError(t, err)
	require.NotEmpty(t, legacyOutput)

	// Output should have legacy (v2) structure.
	var legacy map[string]any
	require.NoError(t, json.Unmarshal(legacyOutput, &legacy))
	assert.Contains(t, legacy, "profiles", "legacy output should have profiles")
	assert.Contains(t, legacy, "platform", "legacy output should have platform")
	assert.Contains(t, legacy, "statistics", "legacy output should have statistics")
	// Should NOT have modern fields.
	assert.NotContains(t, legacy, "baselines", "legacy output should not have baselines")
	assert.NotContains(t, legacy, "components", "legacy output should not have components")
}

// TestV3ToV2ToV3PreservesComponents: on down-pin the full
// components[] must be carried through a passthrough carrier (not just the
// first-component->platform mapping) and named in a warning, and on up-pin
// restored intact — so a v3->v2->v3 round trip preserves every component field.
func TestV3ToV2ToV3PreservesComponents(t *testing.T) {
	osName := "ubuntu"
	osVersion := "22.04"
	imageID := "sha256:abc123"
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "C-1",
				Impact: 0.5,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
				}},
			}},
		}},
		Components: []hdf.Component{
			{Type: hdf.Host, Name: "web01", OSName: &osName, OSVersion: &osVersion},
			{
				Type:      hdf.ContainerImage,
				Name:      "nginx",
				ImageID:   &imageID,
				Labels:    map[string]string{"team": "sec"},
				Integrity: []hdf.Checksum{{Algorithm: hdf.Sha256, Value: "deadbeef"}},
			},
		},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	// Down-pin: v3 -> v2.
	v2out, warnings, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	named := false
	for _, w := range warnings {
		if strings.Contains(strings.ToLower(w), "component") {
			named = true
		}
	}
	assert.True(t, named, "down-pin should emit a specific warning naming components[]")

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	require.Contains(t, legacy, "passthrough", "full components[] carried via passthrough")

	// Up-pin: v2 -> v3.
	v3out, _, err := TransformHDF(v2out, LegacyVersion, ModernVersion)
	require.NoError(t, err)

	var restored hdf.HDFResults
	require.NoError(t, json.Unmarshal(v3out, &restored))
	assert.Equal(t, original.Components, restored.Components,
		"v3->v2->v3 preserves components[] (imageId, integrity, labels, name, osName, osVersion, type)")
}

// TestV3ToV2ToV3PreservesPassthroughProvenance: a v3 doc's extensions.passthrough
// (where the SAF normalizer homes a legacy passthrough, and where native provenance
// lives) must survive a v3->v2->v3 round trip. On the down-pin it rides in the single
// top-level v2 passthrough alongside the hdf_components carrier — neither clobbers the
// other. Regression for issue #234 (provenance destroyed by conversion).
func TestV3ToV2ToV3PreservesPassthroughProvenance(t *testing.T) {
	accountID := "prod-account"
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "C-1",
				Impact: 0.5,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
				}},
			}},
		}},
		Components: []hdf.Component{
			{Type: hdf.CloudAccount, Name: "prod-account", AccountID: &accountID, Labels: map[string]string{"boundary": "sparc"}},
		},
		Extensions: &hdf.Extensions{
			Passthrough: map[string]interface{}{
				"audit": map[string]interface{}{"runId": "r-123"},
			},
		},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	// Down-pin: v3 -> v2. Both the components carrier and the provenance land under
	// the single top-level passthrough key.
	v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	pt, ok := legacy["passthrough"].(map[string]any)
	require.True(t, ok, "v2 output has a passthrough object")
	require.Contains(t, pt, "hdf_components", "components carried alongside provenance")
	audit, ok := pt["audit"].(map[string]any)
	require.True(t, ok, "audit provenance survives the downgrade (not clobbered by the components carrier)")
	assert.Equal(t, "r-123", audit["runId"])

	// Up-pin: v2 -> v3. Provenance restored to extensions.passthrough; components restored.
	v3out, _, err := TransformHDF(v2out, LegacyVersion, ModernVersion)
	require.NoError(t, err)
	var restored hdf.HDFResults
	require.NoError(t, json.Unmarshal(v3out, &restored))
	assert.Equal(t, original.Components, restored.Components, "components restored")
	require.NotNil(t, restored.Extensions, "extensions restored")
	rpt := restored.Extensions.Passthrough
	require.NotEmpty(t, rpt, "extensions.passthrough restored")
	raudit, ok := rpt["audit"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "r-123", raudit["runId"], "provenance round-trips losslessly")
}

// TestDowngradeV3ToV2_PreservesProvenanceWithoutComponents: provenance survives the
// downgrade even with no components (previously the passthrough was set only when
// components existed, so a provenance-only doc downgraded to passthrough: null).
func TestDowngradeV3ToV2_PreservesProvenanceWithoutComponents(t *testing.T) {
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "C-1",
				Impact: 0.5,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
				}},
			}},
		}},
		Extensions: &hdf.Extensions{
			Passthrough: map[string]interface{}{
				"audit": map[string]interface{}{"runId": "r-123"},
			},
		},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	pt, ok := legacy["passthrough"].(map[string]any)
	require.True(t, ok, "provenance-only downgrade still emits a passthrough (was nil before the fix)")
	audit, ok := pt["audit"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "r-123", audit["runId"])
}

// TestDowngradeV3ToV2_ReservedComponentsKeyCollision: hdf_components is reserved
// for the round-trip carrier. A provenance entry of that name is overridden by the
// real carrier (never silently — a warning is emitted), while non-colliding
// provenance keys still round-trip. This locks the card's decision-point precedence.
func TestDowngradeV3ToV2_ReservedComponentsKeyCollision(t *testing.T) {
	accountID := "prod-account"
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "C-1",
				Impact: 0.5,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
				}},
			}},
		}},
		Components: []hdf.Component{{Type: hdf.CloudAccount, Name: "prod-account", AccountID: &accountID}},
		Extensions: &hdf.Extensions{
			Passthrough: map[string]interface{}{
				"hdf_components": "USER_DATA_COLLIDES",
				"audit":          map[string]interface{}{"runId": "r-123"},
			},
		},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, warnings, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	collisionWarned := false
	for _, w := range warnings {
		if strings.Contains(w, "reserved for the components round-trip carrier") {
			collisionWarned = true
		}
	}
	assert.True(t, collisionWarned, "a colliding hdf_components provenance key is warned, not silently dropped")

	// The real carrier wins: round-trip restores the actual components, and the
	// user's colliding string value does not survive as components.
	v3out, _, err := TransformHDF(v2out, LegacyVersion, ModernVersion)
	require.NoError(t, err)
	var restored hdf.HDFResults
	require.NoError(t, json.Unmarshal(v3out, &restored))
	assert.Equal(t, original.Components, restored.Components, "the real components carrier wins over the colliding key")
	rpt := restored.Extensions.Passthrough
	require.NotEmpty(t, rpt, "non-colliding provenance still round-trips")
	assert.Equal(t, "r-123", rpt["audit"].(map[string]any)["runId"])
}

// TestDowngradeV3ToV2_StripsReservedKeyWithoutComponents: the reserved carrier key
// inside provenance is stripped and warned even when there are no real components,
// so a later v2→v3 upgrade cannot misread it as the components carrier.
func TestDowngradeV3ToV2_StripsReservedKeyWithoutComponents(t *testing.T) {
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "C-1",
				Impact: 0.5,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
				}},
			}},
		}},
		// No components.
		Extensions: &hdf.Extensions{
			Passthrough: map[string]interface{}{
				"hdf_components": "USER_DATA_COLLIDES",
				"audit":          map[string]interface{}{"runId": "r-123"},
			},
		},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, warnings, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	warned := false
	for _, w := range warnings {
		if strings.Contains(w, "reserved for the components round-trip carrier") {
			warned = true
		}
	}
	assert.True(t, warned, "reserved-key collision is warned even without components")

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	pt, ok := legacy["passthrough"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, []any{}, pt["hdf_components"],
		"the input's reserved key is stripped; the empty carrier takes its place")
	assert.Equal(t, "r-123", pt["audit"].(map[string]any)["runId"], "non-reserved provenance survives")

	// A later upgrade must not choke on the stripped key: had the string value
	// survived under hdf_components it would fail to unmarshal into []Component.
	_, _, err = TransformHDF(v2out, LegacyVersion, ModernVersion)
	require.NoError(t, err, "re-upgrade succeeds because the reserved string was stripped, not read as the carrier")
}

func TestTransformHDF_SameVersion(t *testing.T) {
	legacyInput := legacyhdfFixture(t, "minimal.json")

	// Same version should return input unchanged.
	output, _, err := TransformHDF(legacyInput, LegacyVersion, LegacyVersion)
	require.NoError(t, err)
	assert.JSONEq(t, string(legacyInput), string(output))
}

func TestTransformHDF_UnknownTransform(t *testing.T) {
	// "1" is not a transform key — raw InSpec is not a distinct schema version.
	_, _, err := TransformHDF([]byte(`{}`), "1", ModernVersion)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no HDF transform")
}

func TestTransformHDF_InvalidJSON(t *testing.T) {
	_, _, err := TransformHDF([]byte(`not json`), LegacyVersion, ModernVersion)
	require.Error(t, err)
}

func TestTransformHDF_RoundTrip(t *testing.T) {
	legacyInput := legacyhdfFixture(t, "minimal.json")

	// legacy → modern → legacy should preserve core fields.
	modern, _, err := TransformHDF(legacyInput, LegacyVersion, ModernVersion)
	require.NoError(t, err)

	legacyAgain, _, err := TransformHDF(modern, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var original map[string]any
	var roundTripped map[string]any
	require.NoError(t, json.Unmarshal(legacyInput, &original))
	require.NoError(t, json.Unmarshal(legacyAgain, &roundTripped))

	origProfiles, _ := original["profiles"].([]any)
	rtProfiles, _ := roundTripped["profiles"].([]any)
	assert.Equal(t, len(origProfiles), len(rtProfiles), "profile count should survive round-trip")
}

func TestDowngradeV3ToV2_FlattensAmendments(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	input, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "testdata", "modern_with_amendments.json"))
	require.NoError(t, err)

	out, warnings, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(out, &legacy))

	// Incidental gap C: top-level version reconstructed from the source tool.
	assert.Equal(t, "5.22.65", legacy["version"])

	// The downgraded document must satisfy the InSpec exec-json schema Heimdall loads,
	// or the whole file is rejected. Assert every required key on every element and that
	// result statuses stay within InSpec's ControlResultStatus enum.
	assert.Contains(t, legacy["platform"], "release", "platform.release is InSpec-required")
	profile := legacy["profiles"].([]any)[0].(map[string]any)
	for _, k := range []string{"attributes", "controls", "groups", "name", "sha256", "supports"} {
		assert.Contains(t, profile, k, "InSpec-required profile field %q must be present", k)
	}
	controls := profile["controls"].([]any)
	validStatus := map[string]bool{"passed": true, "failed": true, "error": true, "skipped": true}
	byID := map[string]map[string]any{}
	for _, cv := range controls {
		c := cv.(map[string]any)
		byID[c["id"].(string)] = c
		for _, k := range []string{"id", "impact", "refs", "results", "source_location", "tags"} {
			assert.Contains(t, c, k, "control %v missing InSpec-required %q", c["id"], k)
		}
		for _, rv := range c["results"].([]any) {
			r := rv.(map[string]any)
			assert.Contains(t, r, "code_desc")
			assert.Contains(t, r, "start_time")
			assert.Truef(t, validStatus[r["status"].(string)], "result status %q is not a valid InSpec ControlResultStatus", r["status"])
		}
	}

	// Waiver: control status flattened to the effective outcome (passed), the raw
	// result verdict preserved (failed), and an audit breadcrumb in waiver_data.
	waiver := byID["V-001-waiver"]
	assert.Equal(t, "passed", waiver["status"], "control status is the effective (attested) outcome")
	wd := waiver["waiver_data"].(map[string]any)
	assert.Equal(t, "waiver", wd["override_type"])
	assert.Equal(t, true, wd["skipped_due_to_waiver"])
	assert.Contains(t, wd["message"], "Compensating control")
	rawStatus := waiver["results"].([]any)[0].(map[string]any)["status"]
	assert.Equal(t, "failed", rawStatus, "raw per-result verdict is preserved")

	// False positive: also flattened, breadcrumb records the disposition type.
	fp := byID["V-002-fp"]
	assert.Equal(t, "passed", fp["status"])
	assert.Equal(t, "falsePositive", fp["waiver_data"].(map[string]any)["override_type"])

	// POA&M: not representable — control stays failed, breadcrumb records it, warning names it.
	poam := byID["V-003-poam"]
	assert.Equal(t, "failed", poam["status"])
	assert.Contains(t, poam["waiver_data"].(map[string]any), "not_representable_in_v2")

	// riskAdjustment: the effective (re-scored) impact is what the v2 control shows.
	risk := byID["V-004-risk"]
	assert.InDelta(t, 0.3, risk["impact"].(float64), 1e-9)
	// Incidental gap C: InSpec resource fields carried onto the result.
	riskResult := risk["results"].([]any)[0].(map[string]any)
	assert.Equal(t, "file", riskResult["resource_class"])
	assert.Equal(t, "/etc/audit/auditd.conf", riskResult["resource_id"])
	// refs carried into the v2 refs slot; cwe/severity mirrored into tags for Heimdall.
	assert.NotEmpty(t, risk["refs"], "advisory refs are carried")
	riskTags := risk["tags"].(map[string]any)
	assert.Equal(t, []any{"CWE-79"}, riskTags["cweid"])
	assert.Equal(t, "medium", riskTags["severity"])

	// Part B: the non-representable POA&M is surfaced as a warning, not dropped silently.
	joined := strings.Join(warnings, "\n")
	assert.Contains(t, joined, "V-003-poam")
	assert.Contains(t, joined, "POA&M")
}

// TestDowngradeV3ToV2_ValidatesAgainstInspecSchema is the authoritative regression
// guard: the downgrade output must validate against the InSpec exec-json schema
// Heimdall's parser enforces (vendored in testdata). Field-presence assertions can
// drift from the real contract; validating the whole document against the schema
// cannot.
func TestDowngradeV3ToV2_ValidatesAgainstInspecSchema(t *testing.T) {
	_, thisFile, _, _ := runtime.Caller(0)
	testdata := filepath.Join(filepath.Dir(thisFile), "testdata")
	input, err := os.ReadFile(filepath.Join(testdata, "modern_with_amendments.json"))
	require.NoError(t, err)

	out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	// Load the schema from bytes rather than a file:// reference loader — a Windows
	// absolute path (D:\...) does not form a valid file URI and fails to parse.
	schemaBytes, err := os.ReadFile(filepath.Join(testdata, "exec-json.schema.json"))
	require.NoError(t, err)

	result, err := gojsonschema.Validate(
		gojsonschema.NewBytesLoader(schemaBytes),
		gojsonschema.NewBytesLoader(out),
	)
	require.NoError(t, err)
	for _, e := range result.Errors() {
		t.Errorf("downgraded document violates InSpec exec-json schema: %s", e)
	}
}

func TestDowngradeV3ToV2_SkipsExpiredOverrideBreadcrumb(t *testing.T) {
	// A requirement whose only override has already expired must not name that
	// override in the waiver_data breadcrumb.
	input := []byte(`{
		"baselines": [{"name": "B", "requirements": [{
			"id": "V-EXP", "title": "Expired waiver", "impact": 0.5,
			"effectiveStatus": "failed",
			"statusOverrides": [{
				"type": "waiver", "status": "passed", "reason": "old waiver",
				"appliedBy": {"type": "username", "identifier": "jdoe"},
				"appliedAt": "2019-01-01T00:00:00Z", "expiresAt": "2020-01-01T00:00:00Z"
			}],
			"results": [{"status": "failed", "codeDesc": "x", "startTime": "2020-01-01T00:00:00Z"}]
		}]}],
		"components": [{"name": "h", "type": "host"}],
		"generator": {"name": "g", "version": "1.0.0"},
		"tool": {"name": "t", "version": "1.0.0"}
	}`)
	out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(out, &legacy))
	c := legacy["profiles"].([]any)[0].(map[string]any)["controls"].([]any)[0].(map[string]any)
	wd, _ := c["waiver_data"].(map[string]any)
	assert.NotContains(t, wd, "override_type", "an expired override must not become the waiver_data breadcrumb")
}

func TestDowngradeV3ToV2_ProfileSha256FromIntegrity(t *testing.T) {
	// Heimdall's "No fingerprint match" hinges on the v2 profile sha256. It must be
	// sourced from the baseline integrity hash first (where an inspec profile's sha256
	// round-trips), ahead of the results/original checksums.
	input := []byte(`{
		"baselines": [{
			"name": "B",
			"integrity": {"algorithm": "sha256", "checksum": "integrity-hash"},
			"resultsChecksum": {"algorithm": "sha256", "value": "results-hash"},
			"requirements": [{"id":"V-1","title":"t","impact":0.5,
				"results":[{"status":"failed","codeDesc":"x","startTime":"2020-01-01T00:00:00Z"}]}]
		}],
		"components": [{"name":"h","type":"host"}],
		"generator": {"name":"g","version":"1.0.0"},
		"tool": {"name":"t","version":"1.0.0"}
	}`)
	out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(out, &legacy))
	p := legacy["profiles"].([]any)[0].(map[string]any)
	assert.Equal(t, "integrity-hash", p["sha256"], "integrity hash wins for the profile fingerprint")
}

func TestDetectHDFVersion(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"legacy (v2) with profiles+platform", `{"version":"3.4.5","profiles":[],"platform":{"name":"test"}}`, LegacyVersion, false},
		{"modern (v3) with baselines+components", `{"baselines":[],"components":[]}`, ModernVersion, false},
		// components is OPTIONAL in the v3 results schema, so a valid v3 doc need
		// not carry it — baselines alone identifies modern.
		{"modern (v3) with baselines, no components", `{"baselines":[]}`, ModernVersion, false},
		{"ambiguous", `{"version":"1.0"}`, "", true},
		{"invalid json", `not json`, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DetectHDFVersion([]byte(tt.input))
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestNormalizeVersion(t *testing.T) {
	// "1" has no distinct schema → maps to legacy (v2) with a warning.
	got, warn := NormalizeVersion("1")
	assert.Equal(t, LegacyVersion, got)
	assert.NotEmpty(t, warn, "hdf@1 should warn")

	// "2", "3", and "" pass through with no warning.
	for _, v := range []string{LegacyVersion, ModernVersion, ""} {
		got, warn := NormalizeVersion(v)
		assert.Equal(t, v, got)
		assert.Empty(t, warn, "hdf@%s should not warn", v)
	}

	// A leading "v" is accepted and stripped (users write "v3"/"v2").
	for _, v := range []string{"v2", "v3"} {
		got, warn := NormalizeVersion(v)
		assert.Equal(t, strings.TrimPrefix(v, "v"), got)
		assert.Empty(t, warn, "%s should normalize without warning", v)
	}
	// "v1" strips to "1" → legacy (v2) with the no-v1 warning.
	got, warn = NormalizeVersion("v1")
	assert.Equal(t, LegacyVersion, got)
	assert.NotEmpty(t, warn, "v1 should warn like 1")
}

// v2 has no per-result source record, so a requirement that carries its raw
// payload on results (every converter with no executable check, after the
// ADR-0017 §5 relocation) would otherwise downgrade with an empty CODE tab.
func TestDowngradeV3ToV2_ReconstructsCodeFromResultSourceRecord(t *testing.T) {
	const record = `{"vulnerability":{"id":"CVE-2021-43529"}}`
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "CVE-2021-43529",
				Impact: 0.9,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Failed,
					CodeDesc:  "nss is affected",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
					RawSourceRecord: &hdf.RawSourceRecord{
						Content:   record,
						Encoding:  hdf.UTF8,
						MediaType: "application/json",
					},
				}},
			}},
		}},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	profiles, ok := legacy["profiles"].([]any)
	require.True(t, ok)
	controls, ok := profiles[0].(map[string]any)["controls"].([]any)
	require.True(t, ok)
	assert.Equal(t, record, controls[0].(map[string]any)["code"],
		"v2 code is reconstructed from the result's source record")
}

// A requirement that still populates code keeps it — the fallback must not
// overwrite a real executable check with a source record.
func TestDowngradeV3ToV2_ExistingCodeWinsOverSourceRecord(t *testing.T) {
	code := "describe package('nss') do\n  it { should be_installed }\nend"
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:     "V-1",
				Impact: 0.5,
				Code:   &code,
				Results: []hdf.RequirementResult{{
					Status:    hdf.Passed,
					CodeDesc:  "ok",
					StartTime: time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
					RawSourceRecord: &hdf.RawSourceRecord{
						Content:   `{"should":"not win"}`,
						Encoding:  hdf.UTF8,
						MediaType: "application/json",
					},
				}},
			}},
		}},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	controls := legacy["profiles"].([]any)[0].(map[string]any)["controls"].([]any)
	assert.Equal(t, code, controls[0].(map[string]any)["code"])
}

// The fallback is an N-to-1 projection: v2 has one code field per control, so a
// rolled-up requirement with several records keeps only the first. Pin that
// explicitly — the behavior is a deliberate loss, and a future change that
// started concatenating or picking differently should have to update this test.
func TestDowngradeV3ToV2_RolledUpRequirementKeepsOnlyTheFirstRecord(t *testing.T) {
	record := func(pkg string) *hdf.RawSourceRecord {
		return &hdf.RawSourceRecord{
			Content:   `{"package":"` + pkg + `"}`,
			Encoding:  hdf.UTF8,
			MediaType: "application/json",
		}
	}
	results := make([]hdf.RequirementResult, 0, 3)
	for _, pkg := range []string{"nss", "nss-util", "nss-softokn"} {
		results = append(results, hdf.RequirementResult{
			Status:          hdf.Failed,
			CodeDesc:        pkg + " is affected",
			StartTime:       time.Date(2026, 9, 11, 0, 0, 0, 0, time.UTC),
			RawSourceRecord: record(pkg),
		})
	}
	original := hdf.HDFResults{
		Baselines: []hdf.EvaluatedBaseline{{
			Name: "b1",
			Requirements: []hdf.EvaluatedRequirement{{
				ID:      "CVE-2021-43529",
				Impact:  0.9,
				Results: results,
			}},
		}},
	}
	input, err := json.Marshal(original)
	require.NoError(t, err)

	v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy map[string]any
	require.NoError(t, json.Unmarshal(v2out, &legacy))
	controls := legacy["profiles"].([]any)[0].(map[string]any)["controls"].([]any)
	require.Len(t, controls, 1, "roll-up produced one requirement, so one v2 control")
	control := controls[0].(map[string]any)

	assert.Equal(t, `{"package":"nss"}`, control["code"],
		"v2 code is the FIRST record of the three; the other two have no v2 destination")

	// All three survive where they are carried: v2 keeps one result per finding.
	v2results, ok := control["results"].([]any)
	require.True(t, ok)
	assert.Len(t, v2results, 3, "the findings themselves are not collapsed")
}

// TestDowngradeV3ToV2_MapsParentBaseline asserts the v3->v2 direction only. A
// v2->v3->v2 round trip cannot carry the parent of a well-formed document: overlay
// flattening merges the chain into one baseline with no parentBaseline, so the
// upgrade destroys it. The parent matters for v3 documents that carry one, which
// is what Heimdall's inspecjs reads to build its profile hierarchy.
func TestDowngradeV3ToV2_MapsParentBaseline(t *testing.T) {
	modern := []byte(`{
		"baselines": [
			{"name": "wrapper", "requirements": []},
			{"name": "child", "parentBaseline": "wrapper", "requirements": []}
		],
		"statistics": {}
	}`)

	legacyOutput, _, err := TransformHDF(modern, ModernVersion, LegacyVersion)
	require.NoError(t, err)

	var legacy struct {
		Profiles []map[string]any `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal(legacyOutput, &legacy))
	require.Len(t, legacy.Profiles, 2)

	assert.Equal(t, "wrapper", legacy.Profiles[1]["parent_profile"],
		"the child profile must carry its parent through the downgrade")
	// Absent and explicitly-empty are different claims in the legacy schema, so a
	// baseline with no parent leaves the key off rather than emitting null or "".
	assert.NotContains(t, legacy.Profiles[0], "parent_profile",
		"a baseline with no parentBaseline must not emit the key at all")
}

type hdfRootRoundTripCase struct {
	Name              string           `json:"name"`
	Root              map[string]any   `json:"root"`
	Components        []map[string]any `json:"components"`
	WithoutComponents bool             `json:"withoutComponents"`
	Passthrough       map[string]any   `json:"passthrough"`
	WantHDFRoot       map[string]any   `json:"wantHdfRoot"`
}

type hdfRootUpPinErrorCase struct {
	Name      string `json:"name"`
	HDFRoot   any    `json:"hdfRoot"`
	WantError string `json:"wantError"`
}

type hdfRootDownPinErrorCase struct {
	hdfRootRoundTripCase
	WantError string `json:"wantError"`
}

type hdfRootCases struct {
	Base          string                    `json:"base"`
	RoundTrip     []hdfRootRoundTripCase    `json:"roundTrip"`
	DownPinErrors []hdfRootDownPinErrorCase `json:"downPinErrors"`
	UpPinNulls    []hdfRootUpPinErrorCase   `json:"upPinNulls"`
	UpPinErrors   []hdfRootUpPinErrorCase   `json:"upPinErrors"`
}

var rootCarriedFields = []string{"labels", "externalIds", "systemRef"}

func loadHDFRootCases(t *testing.T) (hdfRootCases, map[string]any) {
	t.Helper()
	root := filepath.Join(convertersDir(), "..")
	raw, err := os.ReadFile(filepath.Join(root, "shared", "hdf-root-roundtrip-cases.json"))
	require.NoError(t, err)
	var cases hdfRootCases
	require.NoError(t, json.Unmarshal(raw, &cases))
	baseRaw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(cases.Base)))
	require.NoError(t, err)
	var base map[string]any
	require.NoError(t, json.Unmarshal(baseRaw, &base))
	return cases, base
}

// buildRootCaseDoc applies a case to a fresh copy of the base document.
func buildRootCaseDoc(t *testing.T, base map[string]any, c hdfRootRoundTripCase) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(base)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(encoded, &doc))
	for k, v := range c.Root {
		doc[k] = v
	}
	comps, _ := doc["components"].([]any)
	for i, overlay := range c.Components {
		comp, ok := comps[i].(map[string]any)
		require.True(t, ok)
		for k, v := range overlay {
			comp[k] = v
		}
	}
	if c.WithoutComponents {
		delete(doc, "components")
	}
	if c.Passthrough != nil {
		doc["extensions"] = map[string]any{"passthrough": c.Passthrough}
	}
	return doc
}

func TestDowngrade_RootLabelsExternalIDsAndSystemRefRoundTrip(t *testing.T) {
	cases, base := loadHDFRootCases(t)
	require.NotEmpty(t, cases.RoundTrip)
	for _, c := range cases.RoundTrip {
		t.Run(c.Name, func(t *testing.T) {
			doc := buildRootCaseDoc(t, base, c)
			input, err := json.Marshal(doc)
			require.NoError(t, err)

			v2out, _, err := TransformHDF(input, ModernVersion, LegacyVersion)
			require.NoError(t, err)
			v2check := validators.ValidateLegacyV2(v2out)
			require.Truef(t, v2check.Valid, "down-pin output must be valid v2: %s", v2check.Error())
			var legacy map[string]any
			require.NoError(t, json.Unmarshal(v2out, &legacy))
			pt, ok := legacy["passthrough"].(map[string]any)
			require.True(t, ok, "the components carrier is always written, so a passthrough is too")
			wantComponents, _ := doc["components"].([]any)
			wantCarrier := wantComponents
			if wantCarrier == nil {
				wantCarrier = []any{}
			}
			assert.Equal(t, wantCarrier, pt["hdf_components"])

			wantKeys := []string{"hdf_components"}
			for k, v := range c.Passthrough {
				assert.Equal(t, v, pt[k], "passthrough key %q is left exactly as it is", k)
				wantKeys = append(wantKeys, k)
			}
			if c.WantHDFRoot == nil {
				assert.NotContains(t, pt, "hdf_root")
			} else {
				assert.Equal(t, c.WantHDFRoot, pt["hdf_root"])
				wantKeys = append(wantKeys, "hdf_root")
			}
			gotKeys := make([]string, 0, len(pt))
			for k := range pt {
				gotKeys = append(gotKeys, k)
			}
			assert.ElementsMatch(t, wantKeys, gotKeys)

			v3out, _, err := TransformHDF(v2out, LegacyVersion, ModernVersion)
			require.NoError(t, err)
			var restored map[string]any
			require.NoError(t, json.Unmarshal(v3out, &restored))
			for _, field := range rootCarriedFields {
				want, wanted := c.WantHDFRoot[field]
				got, present := restored[field]
				assert.Equal(t, wanted, present, "root %s presence after the round trip", field)
				assert.Equal(t, want, got, "root %s after the round trip", field)
			}
			if len(wantComponents) == 0 {
				assert.NotContains(t, restored, "components", "no components comes back as none")
			} else {
				assert.Equal(t, wantComponents, restored["components"])
			}
			if c.Passthrough == nil {
				assert.NotContains(t, restored, "extensions")
			} else {
				assert.Equal(t, map[string]any{"passthrough": c.Passthrough}, restored["extensions"])
			}
		})
	}
}

func legacyWithHDFRoot(t *testing.T, hdfRoot any) []byte {
	t.Helper()
	var legacy map[string]any
	require.NoError(t, json.Unmarshal(legacyhdfFixture(t, "minimal.json"), &legacy))
	legacy["passthrough"] = map[string]any{"hdf_root": hdfRoot}
	input, err := json.Marshal(legacy)
	require.NoError(t, err)
	return input
}

func TestUpgrade_NullHDFRootRestoresNothing(t *testing.T) {
	cases, _ := loadHDFRootCases(t)
	require.NotEmpty(t, cases.UpPinNulls)
	for _, c := range cases.UpPinNulls {
		t.Run(c.Name, func(t *testing.T) {
			out, _, err := TransformHDF(legacyWithHDFRoot(t, c.HDFRoot), LegacyVersion, ModernVersion)
			require.NoError(t, err)
			var restored map[string]any
			require.NoError(t, json.Unmarshal(out, &restored))
			for _, field := range rootCarriedFields {
				assert.NotContains(t, restored, field)
			}
			assert.NotContains(t, restored, "extensions", "the carrier is consumed, never left as provenance")
		})
	}
}

func TestUpgrade_MalformedHDFRootIsAnError(t *testing.T) {
	cases, _ := loadHDFRootCases(t)
	require.NotEmpty(t, cases.UpPinErrors)
	for _, c := range cases.UpPinErrors {
		t.Run(c.Name, func(t *testing.T) {
			out, _, err := TransformHDF(legacyWithHDFRoot(t, c.HDFRoot), LegacyVersion, ModernVersion)
			require.Error(t, err)
			assert.Nil(t, out)
			assert.EqualError(t, err, "failed to parse legacy HDF (v2): "+c.WantError)
		})
	}
}

// Unlike hdf_components, an input's own hdf_root is an error: stripping it would
// lose data the user put there.
func TestDowngrade_InputHDFRootIsAnError(t *testing.T) {
	cases, base := loadHDFRootCases(t)
	require.NotEmpty(t, cases.DownPinErrors)
	for _, c := range cases.DownPinErrors {
		t.Run(c.Name, func(t *testing.T) {
			input, err := json.Marshal(buildRootCaseDoc(t, base, c.hdfRootRoundTripCase))
			require.NoError(t, err)
			out, warnings, err := TransformHDF(input, ModernVersion, LegacyVersion)
			require.EqualError(t, err, c.WantError)
			assert.Nil(t, out)
			assert.Nil(t, warnings)
		})
	}
}
