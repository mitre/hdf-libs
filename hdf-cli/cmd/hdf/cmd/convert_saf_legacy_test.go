package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	legacyhdf "github.com/mitre/hdf-libs/hdf-converters/v3/converters/legacyhdf-to-hdf/go"
	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
)

// grafts the SAF-supplement top-level keys onto a real v2 InSpec exec-json
// fixture — exactly what `saf supplement target/passthrough write` produces —
// and writes it to a temp file for the convert command to read.
func writeSupplementedLegacyFixture(t *testing.T) string {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal(fixtures.Inspec.Ubi9Scan, &doc); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	doc["target"] = map[string]interface{}{"id": "prod-account", "type": "cloudAccount", "boundary": "sparc"}
	doc["passthrough"] = map[string]interface{}{"audit": map[string]interface{}{"runId": "r-123"}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "supplemented.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertSAFAbsorbed(t *testing.T, stdout, stderr string) {
	t.Helper()
	var out struct {
		Components []map[string]interface{} `json:"components"`
		Extensions map[string]interface{}   `json:"extensions"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	found := false
	for _, c := range out.Components {
		if c["type"] == "cloudAccount" && c["name"] == "prod-account" {
			found = true
		}
	}
	if !found {
		t.Errorf("SAF target not absorbed into a cloudAccount component; components=%v", out.Components)
	}
	pt, _ := out.Extensions["passthrough"].(map[string]interface{})
	audit, _ := pt["audit"].(map[string]interface{})
	if audit["runId"] != "r-123" {
		t.Errorf("SAF passthrough not absorbed into extensions.passthrough; extensions=%v", out.Extensions)
	}
	// The deprecation warnings must fire, consistent with the v3-base parse path.
	if !strings.Contains(stderr, "normalized into components[]") {
		t.Errorf("expected the target deprecation warning on stderr; stderr=%s", stderr)
	}
	if !strings.Contains(stderr, "normalized into extensions.passthrough") {
		t.Errorf("expected the passthrough deprecation warning on stderr; stderr=%s", stderr)
	}
	// The upgrade already copied passthrough into extensions, so nothing was lost.
	if strings.Contains(stderr, "'passthrough' was dropped") {
		t.Errorf("an equal passthrough must not be reported as dropped; stderr=%s", stderr)
	}
}

// Auto-detected InSpec exec-json input carrying SAF target/passthrough must have
// them absorbed into the v3 output — the fromFormat=="hdf" gate previously skipped
// the legacyhdf-detected path, dropping attribution (issue #234).
func TestConvertCommand_AbsorbsSAFSupplement_AutoDetectedLegacy(t *testing.T) {
	path := writeSupplementedLegacyFixture(t)
	stdout, stderr, err := executeCommand("convert", path, "--to", "hdf@3")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	assertSAFAbsorbed(t, stdout, stderr)
}

// The forced --from hdf path on the same legacy input must also absorb the
// supplement (the v2→v3 upgrade previously discarded the injected carriers).
func TestConvertCommand_AbsorbsSAFSupplement_ForcedFromHDF(t *testing.T) {
	path := writeSupplementedLegacyFixture(t)
	stdout, stderr, err := executeCommand("convert", "--from", "hdf", path, "--to", "hdf@3")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	assertSAFAbsorbed(t, stdout, stderr)
}

// A NON-HDF export target must also absorb the supplement. The absorption runs
// before normalizeLegacyHDFInput; otherwise that helper upgrades legacy→v3 for a
// non-hdf target first and drops the top-level target before it can be captured.
func TestConvertCommand_AbsorbsSAFSupplement_NonHDFTarget(t *testing.T) {
	path := writeSupplementedLegacyFixture(t)
	stdout, stderr, err := executeCommand("convert", path, "--to", "oscal-sar")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	// Both deprecation warnings prove the SAF rewrite ran before the drop.
	if !strings.Contains(stderr, "normalized into components[]") ||
		!strings.Contains(stderr, "normalized into extensions.passthrough") {
		t.Errorf("expected both SAF deprecation warnings on a non-hdf conversion; stderr=%s", stderr)
	}
	// The cloudAccount absorbed from target reaches the OSCAL output (was dropped
	// before the capture/absorb was moved ahead of the legacy upgrade).
	if !strings.Contains(stdout, "prod-account") {
		t.Error("SAF target's cloudAccount did not survive into the oscal-sar output")
	}
}

// The classic Heimdall/InSpec target shape ({type, name, labels}, no id) on a
// real exec-json scan whose platform describes the same host. The fixture's
// platform is {name: redhat, release: 9.7}.
func writeLegacyTargetFixture(t *testing.T) string {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal(fixtures.Inspec.Ubi9Scan, &doc); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	doc["target"] = map[string]interface{}{"type": "host", "name": "my-host-01", "labels": map[string]interface{}{"environment": "prod"}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "legacy-target.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// platform and target describe one assessed host, so the output carries exactly
// one component: the target's name and labels with the platform's OS facts.
func TestConvertCommand_LegacyTargetMergesWithPlatform(t *testing.T) {
	for name, args := range map[string][]string{
		"auto-detected": {"--to", "hdf@3"},
		"--from hdf":    {"--from", "hdf", "--to", "hdf@3"},
		"--from inspec": {"--from", "inspec", "--to", "hdf"},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, err := executeCommand(append([]string{"convert", writeLegacyTargetFixture(t)}, args...)...)
			if err != nil {
				t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
			}
			var out struct {
				Components []map[string]interface{} `json:"components"`
			}
			if err := json.Unmarshal([]byte(stdout), &out); err != nil {
				t.Fatalf("output not JSON: %v", err)
			}
			if len(out.Components) != 1 {
				t.Fatalf("want 1 component, got %d: %v", len(out.Components), out.Components)
			}
			c := out.Components[0]
			labels, _ := c["labels"].(map[string]interface{})
			if c["type"] != "host" || c["name"] != "my-host-01" || c["osName"] != "redhat" ||
				c["osVersion"] != "9.7" || labels["environment"] != "prod" {
				t.Errorf("platform and target not merged into one named host: %v", c)
			}
			if !strings.Contains(stderr, "normalized into components[]") {
				t.Errorf("expected the target deprecation warning on stderr; stderr=%s", stderr)
			}
		})
	}
}

// The legacy upgrade must not depend on a SAF supplement being present: a plain
// exec-json scan routed with --from inspec to a non-hdf export has no `target`
// for the absorb step to rewrite, so the upgrade gate alone has to carry it.
func TestConvertCommand_FromInspecToExport_WithoutSupplement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.json")
	if err := os.WriteFile(path, fixtures.Inspec.Ubi9Scan, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := executeCommand("convert", path, "--from", "inspec", "--to", "oscal-sar")
	if err != nil {
		t.Fatalf("convert --from inspec --to oscal-sar failed on a plain scan: %v (stderr: %s)", err, stderr)
	}
	if !strings.Contains(stdout, "assessment-results") {
		t.Errorf("expected an OSCAL assessment-results document; stdout=%.200s", stdout)
	}
	if strings.Contains(stderr, "normalized into") {
		t.Errorf("no SAF deprecation warning should fire without a supplement; stderr=%s", stderr)
	}
}

// A v3 document whose only component is named after its OS is not a legacy
// upgrade: nothing says the component came from a platform, so convert appends
// the target instead of renaming the component.
func TestConvertCommand_V3OSNamedComponentIsNotRenamed(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(safSupplementedResults), &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "passthrough")
	doc["components"] = []interface{}{map[string]interface{}{"type": "host", "name": "ubuntu", "osName": "ubuntu"}}
	doc["target"] = map[string]interface{}{"type": "host", "name": "web-01"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "os-named.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"auto-detected": {"--to", "hdf@3"},
		"--from hdf":    {"--from", "hdf", "--to", "hdf@3"},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, err := executeCommand(append([]string{"convert", path}, args...)...)
			if err != nil {
				t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
			}
			var out struct {
				Components []map[string]interface{} `json:"components"`
			}
			if err := json.Unmarshal([]byte(stdout), &out); err != nil {
				t.Fatalf("output not JSON: %v", err)
			}
			if len(out.Components) != 2 {
				t.Fatalf("want 2 components, got %d: %v", len(out.Components), out.Components)
			}
			if out.Components[0]["name"] != "ubuntu" || out.Components[1]["name"] != "web-01" {
				t.Errorf("the OS-named component was renamed or the target was not appended: %v", out.Components)
			}
		})
	}
}

// A v2 document that carries restored components is not describing a platform:
// the upgrade puts those components back, so a component it restored keeps its
// own name even though the document also carries a legacy target.
func TestConvertCommand_RestoredComponentIsNotRenamed(t *testing.T) {
	var doc map[string]interface{}
	if err := json.Unmarshal(fixtures.Inspec.Ubi9Scan, &doc); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	doc["passthrough"] = map[string]interface{}{
		legacyhdf.HDFComponentsKey: []interface{}{
			map[string]interface{}{"type": "host", "name": "ubuntu", "osName": "ubuntu"},
		},
	}
	doc["target"] = map[string]interface{}{"type": "host", "name": "web-01"}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "restored.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, err := executeCommand("convert", path, "--to", "hdf@3")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	var out struct {
		Components []map[string]interface{} `json:"components"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	if len(out.Components) != 2 {
		t.Fatalf("want 2 components, got %d: %v", len(out.Components), out.Components)
	}
	if out.Components[0]["name"] != "ubuntu" || out.Components[1]["name"] != "web-01" {
		t.Errorf("a restored component was renamed or the target was not appended: %v", out.Components)
	}
}

// writeCarrierLegacyFixture writes the real v2 scan with a passthrough holding the
// down-pin's carriers plus whatever extra keys the case adds.
func writeCarrierLegacyFixture(t *testing.T, extra map[string]interface{}) string {
	t.Helper()
	var doc map[string]interface{}
	if err := json.Unmarshal(fixtures.Inspec.Ubi9Scan, &doc); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	pt := map[string]interface{}{
		legacyhdf.HDFRootKey: map[string]interface{}{
			"labels": map[string]interface{}{"environment": "production"},
		},
		legacyhdf.HDFComponentsKey: []interface{}{
			map[string]interface{}{"type": "host", "name": "ubuntu", "osName": "ubuntu"},
		},
	}
	for k, v := range extra {
		pt[k] = v
	}
	doc["passthrough"] = pt
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "carriers.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type upPinOutput struct {
	Labels     map[string]string `json:"labels"`
	Components []struct {
		Name string `json:"name"`
	} `json:"components"`
	Extensions *struct {
		Passthrough json.RawMessage `json:"passthrough"`
	} `json:"extensions"`
}

func decodeUpPinOutput(t *testing.T, stdout string) upPinOutput {
	t.Helper()
	var out upPinOutput
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("output not JSON: %v", err)
	}
	if out.Labels["environment"] != "production" || len(out.Labels) != 1 {
		t.Errorf("hdf_root not restored to the root labels: %v", out.Labels)
	}
	if len(out.Components) != 1 || out.Components[0].Name != "ubuntu" {
		t.Errorf("hdf_components not restored: %+v", out.Components)
	}
	return out
}

// The up-pin consumes hdf_root and hdf_components; re-attaching the raw v2
// passthrough must not copy them into extensions.passthrough.
func TestConvert_UpPinDoesNotReattachCarriers(t *testing.T) {
	path := writeCarrierLegacyFixture(t, map[string]interface{}{
		"audit": map[string]interface{}{"runId": "r-123", "attempt": 2},
	})
	stdout, stderr, err := executeCommand("convert", path, "--to", "hdf@3")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	out := decodeUpPinOutput(t, stdout)
	if out.Extensions == nil {
		t.Fatal("extensions missing: the unrelated passthrough key was lost")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, out.Extensions.Passthrough); err != nil {
		t.Fatal(err)
	}
	if got, want := compact.String(), `{"audit":{"attempt":2,"runId":"r-123"}}`; got != want {
		t.Errorf("extensions.passthrough = %s, want %s", got, want)
	}
	if strings.Contains(stderr, "'passthrough' was dropped") {
		t.Errorf("the carriers made an equal passthrough look dropped; stderr=%s", stderr)
	}
}

// A passthrough holding only the carriers leaves nothing to re-attach: no
// extensions.passthrough, and no passthrough warning of either kind.
func TestConvert_UpPinCarriersOnlyLeaveNoPassthrough(t *testing.T) {
	stdout, stderr, err := executeCommand("convert", writeCarrierLegacyFixture(t, nil), "--to", "hdf@3")
	if err != nil {
		t.Fatalf("convert failed: %v (stderr: %s)", err, stderr)
	}
	out := decodeUpPinOutput(t, stdout)
	if out.Extensions != nil {
		t.Errorf("extensions = %s, want none", out.Extensions.Passthrough)
	}
	if strings.Contains(stderr, "passthrough") {
		t.Errorf("no passthrough warning expected; stderr=%s", stderr)
	}
}

// v3 → v2 → v3 → v2 on a real converter golden with root labels and its own
// provenance: the second down-pin must not trip the reserved-key error, the
// up-pin must not report the provenance as dropped, and both v2 documents match.
func TestConvert_RootCarrierRoundTripIsStable(t *testing.T) {
	raw, err := os.ReadFile("../../../../hdf-converters/converters/ckl-to-hdf/fixtures/expected/firefox-stig.ckl.hdf.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["labels"] = map[string]interface{}{"environment": "production"}
	doc["externalIds"] = map[string]interface{}{"emass": "1234"}
	dir := t.TempDir()
	step := func(name string, data []byte, to string) []byte {
		in := filepath.Join(dir, name)
		if err := os.WriteFile(in, data, 0o600); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := executeCommand("convert", in, "--to", to)
		if err != nil {
			t.Fatalf("%s --to %s failed: %v (stderr: %s)", name, to, err, stderr)
		}
		if strings.Contains(stderr, "'passthrough' was dropped") {
			t.Errorf("%s --to %s reported its provenance dropped; stderr=%s", name, to, stderr)
		}
		return []byte(stdout)
	}
	v3, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	firstV2 := step("v3.json", v3, "hdf@2")
	backV3 := step("v2.json", firstV2, "hdf@3")
	secondV2 := step("v3-back.json", backV3, "hdf@2")
	if string(firstV2) != string(secondV2) {
		t.Errorf("v2 changed across the round trip:\nfirst:  %.300s\nsecond: %.300s", firstV2, secondV2)
	}
}

func TestWithoutCarriers(t *testing.T) {
	cases := []struct {
		name, in, want string
		keep           bool
	}{
		{"no carrier is returned as is", `{"audit": {"runId": "r-123"}}`, `{"audit": {"runId": "r-123"}}`, true},
		{"carriers are stripped", `{"hdf_root":{"labels":{}},"audit":1}`, `{"audit":1}`, true},
		{"carriers only leave nothing", `{"hdf_components":[],"hdf_root":{}}`, "", false},
		{"null is returned as is", `null`, `null`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, keep, err := withoutCarriers(json.RawMessage(tc.in))
			if err != nil {
				t.Fatal(err)
			}
			if keep != tc.keep || string(got) != tc.want {
				t.Errorf("withoutCarriers(%s) = %q, %v; want %q, %v", tc.in, got, keep, tc.want, tc.keep)
			}
		})
	}
}

// The up-pin refuses a non-object passthrough before this runs; the re-attach
// refuses it too rather than guessing what to strip.
func TestReattachSAFSupplement_RejectsNonObjectPassthrough(t *testing.T) {
	_, err := reattachSAFSupplement([]byte(`{}`), map[string]json.RawMessage{"passthrough": json.RawMessage(`"x"`)})
	if err == nil || !strings.Contains(err.Error(), "failed to re-attach SAF supplement") {
		t.Errorf("err = %v, want a re-attach failure", err)
	}
}
