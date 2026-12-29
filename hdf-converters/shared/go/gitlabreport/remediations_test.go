package gitlabreport

import (
	"encoding/json"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
)

// ADR-0027 §5: a carried remediation is restored, never derived.

// originFor is a GitLab vulnerability of kind's report, as gitlab-to-hdf keeps it
// in rawSourceRecord, with the legacy cve key when cve is set.
func originFor(kind Kind, id, cve string) string {
	v := map[string]any{
		"id": id, "severity": "High",
		"identifiers": []any{map[string]any{"type": "cve", "name": "CVE-2017-11429", "value": "CVE-2017-11429"}},
	}
	dependency := map[string]any{"package": map[string]any{"name": "saml2-js"}, "version": "1.1.0"}
	switch kind {
	case SAST:
		v["location"] = map[string]any{"file": "app.py", "start_line": 3}
	case DependencyScanning:
		v["location"] = map[string]any{"file": "yarn.lock", "dependency": dependency}
	case ContainerScanning:
		v["location"] = map[string]any{"image": "registry.example/app:1", "operating_system": "debian:9", "dependency": dependency}
	}
	if cve != "" {
		v["cve"] = cve
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func remediation(summary string, fixes ...map[string]any) map[string]any {
	list := make([]any, 0, len(fixes))
	for _, f := range fixes {
		list = append(list, f)
	}
	return map[string]any{"fixes": list, "summary": summary, "diff": "ZGlmZiAtLWdpdCBh"}
}

// carrying is doc with remediations in extensions.passthrough.gitlab.
func carrying(doc hdf.HDFResults, remediations ...any) hdf.HDFResults {
	doc.Extensions.Passthrough["gitlab"].(map[string]any)["remediations"] = remediations
	return doc
}

const legacyCVE = "yarn.lock:saml2-js:gemnasium:9952e574-7b5b-46fa-a270-aeb694198a98"

func TestRemediations_RestoredForTheFindingsWritten(t *testing.T) {
	byID := remediation("Upgrade by id", map[string]any{"id": "written-1"})
	byCVE := remediation("Upgrade by cve", map[string]any{"id": "elsewhere", "cve": legacyCVE})
	unnamed := remediation("Upgrade nothing here", map[string]any{"id": "absent", "cve": "absent"})
	unwritten := remediation("Upgrade the waived", map[string]any{"id": "waived-1"})
	for _, kind := range []Kind{SAST, DependencyScanning, ContainerScanning} {
		for _, version := range Versions {
			t.Run(string(kind)+" "+version, func(t *testing.T) {
				waived := overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")
				record(originFor(kind, "waived-1", ""))(&waived)
				doc := carrying(fromGitLab(kind,
					failed("A", record(originFor(kind, "written-1", ""))),
					failed("B", record(originFor(kind, "written-2", legacyCVE))),
					waived,
				), unwritten, byID, unnamed, byCVE)
				report := export(t, kind, doc, Options{Version: version})
				assert.Equal(t, []any{byID, byCVE}, report["remediations"], "carried order, verbatim")
			})
		}
	}
}

// The legacy cve key is matched exactly, never parsed for the CVE id inside it.
func TestRemediations_CVEMatchIsExact(t *testing.T) {
	for _, cve := range []string{"CVE-2017-11429", "9952e574-7b5b-46fa-a270-aeb694198a98", "YARN.LOCK:saml2-js:gemnasium:9952e574-7b5b-46fa-a270-aeb694198a98"} {
		doc := carrying(fromGitLab(DependencyScanning, failed("A", record(originFor(DependencyScanning, "a", legacyCVE)))),
			remediation("s", map[string]any{"id": "x", "cve": cve}))
		assert.Equal(t, []any{}, export(t, DependencyScanning, doc, Options{})["remediations"], cve)
	}
}

// An empty fix id or cve names nothing, even a record that has no cve key.
func TestRemediations_EmptyKeysNameNothing(t *testing.T) {
	doc := carrying(fromGitLab(DependencyScanning, failed("A", record(originFor(DependencyScanning, "a", "")))),
		remediation("s", map[string]any{"id": "", "cve": ""}), "not an object", remediation("t", nil))
	assert.Equal(t, []any{}, export(t, DependencyScanning, doc, Options{})["remediations"])
}

// A remediation is restored only into a report of its own type, never from a
// document gitlab-to-hdf did not write.
func TestRemediations_OnlyIntoTheirOwnReportType(t *testing.T) {
	doc := carrying(fromGitLab(DependencyScanning, failed("A", record(originFor(SAST, "a", "")))),
		remediation("s", map[string]any{"id": "a"}))
	assert.NotContains(t, export(t, SAST, doc, Options{}), "remediations")
	other := testhdf.Results(failed("A", record(originFor(DependencyScanning, "a", ""))))
	other.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{
		"remediations": []any{remediation("s", map[string]any{"id": "a"})},
	}}}
	assert.NotContains(t, exportEmpty(t, DependencyScanning, other, Options{}), "remediations")
}

// HDF's fix text never becomes a remediation: with none carried the key is not
// written; with none naming a written finding it is written empty, as GitLab's
// own Container Scanning report has it.
func TestRemediations_NoneWhenNoneCarriedOrNamed(t *testing.T) {
	fixed := failed("A", record(originFor(DependencyScanning, "a", "")), testhdf.AddDesc("fix", "Upgrade saml2-js"))
	assert.NotContains(t, export(t, DependencyScanning, fromGitLab(DependencyScanning, fixed), Options{}), "remediations")
	doc := carrying(fromGitLab(DependencyScanning, fixed), remediation("s", map[string]any{"id": "b"}))
	assert.Equal(t, []any{}, export(t, DependencyScanning, doc, Options{})["remediations"])
	assert.Equal(t, []any{}, export(t, DependencyScanning, carrying(fromGitLab(DependencyScanning, fixed), []any{}...), Options{})["remediations"])
}
