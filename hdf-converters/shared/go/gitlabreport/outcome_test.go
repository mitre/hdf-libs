package gitlabreport

import (
	"encoding/json"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// exportEmpty is export for a document none of whose open findings can be
// written: the report comes with an EmptyReportError.
func exportEmpty(t *testing.T, kind Kind, doc any, opts Options) map[string]any {
	t.Helper()
	out, err := Export(marshal(t, doc), kind, testConverter, "9.9.9", opts, schemaFor(kind))
	var empty *EmptyReportError
	require.ErrorAs(t, err, &empty)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	return report
}

// issuesEmpty is issues for such a document.
func issuesEmpty(t *testing.T, doc any, opts Options) []map[string]any {
	t.Helper()
	out, err := ExportCodeQuality(marshal(t, doc), testConverter, opts)
	var empty *EmptyReportError
	require.ErrorAs(t, err, &empty)
	var list []map[string]any
	require.NoError(t, json.Unmarshal(out, &list))
	return list
}

// A failed requirement with no package cannot be a Dependency Scanning finding:
// the report is still written, valid and empty, but the export says so.
func TestExport_EmptyReportWhenEveryFailedFindingWasUnwritable(t *testing.T) {
	out, err := Export(marshal(t, testhdf.Results(failed("A"), failed("B"))), DependencyScanning, testConverter, "9.9.9",
		Options{}, schemaFor(DependencyScanning))
	var empty *EmptyReportError
	require.ErrorAs(t, err, &empty)
	assert.True(t, empty.IncompleteOutput())
	assert.Equal(t, 2, empty.Unwritable)
	assert.EqualError(t, err, "hdf-to-gitlab-test: no finding was written, but 2 failed finding(s) that no override "+
		"leaves out could not be written: "+
		"the report is empty, which does not mean they are fixed")
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	assert.Equal(t, []any{}, report["vulnerabilities"])
}

func TestExport_NotEmptyReportWhenNothingFailedOrAnOverrideClearedIt(t *testing.T) {
	cases := map[string]hdf.HDFResults{
		"nothing failed":   testhdf.Results(testhdf.Req("P", testhdf.Status(hdf.Passed))),
		"waived":           testhdf.Results(overridden("W", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")),
		"waived, no file":  testhdf.Results(waivedWithoutFile()),
		"one written":      testhdf.Results(failed("A"), failed("B", at("", 0))),
		"no baseline left": testhdf.Doc(testhdf.Baseline("b")),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Export(marshal(t, doc), SAST, testConverter, "9.9.9", Options{}, schemaFor(SAST))
			assert.NoError(t, err)
		})
	}
}

// waivedWithoutFile is waived and could not be written anyway: an override
// cleared it, so its empty report is no false all-clear.
func waivedWithoutFile() hdf.EvaluatedRequirement {
	r := overridden("W", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")
	r.SourceLocation = nil
	return r
}

func TestExportCodeQuality_EmptyReportWhenEveryFailedFindingWasUnwritable(t *testing.T) {
	noLine := failed("A", func(r *hdf.EvaluatedRequirement) { r.SourceLocation = &hdf.SourceLocation{Ref: ptr("a.py")} })
	out, err := ExportCodeQuality(marshal(t, testhdf.Results(noLine)), testConverter, Options{})
	var empty *EmptyReportError
	require.ErrorAs(t, err, &empty)
	assert.Equal(t, 1, empty.Unwritable)
	assert.JSONEq(t, `[]`, string(out))

	for _, typ := range []hdf.OverrideType{hdf.OverrideTypeWaiver, hdf.FalsePositive} {
		cleared := overridden("C", typ, ptr(hdf.Passed), "accepted")
		cleared.SourceLocation = &hdf.SourceLocation{Ref: ptr("a.py")}
		_, err = ExportCodeQuality(marshal(t, testhdf.Results(cleared)), testConverter, Options{})
		assert.NoError(t, err, typ)
	}
}

// reportTypeBaseline is a baseline gitlab-vulnerabilities-to-hdf wrote for one
// GitLab report type.
func reportTypeBaseline(name, reportType string, reqs ...hdf.EvaluatedRequirement) hdf.EvaluatedBaseline {
	b := testhdf.Baseline(name, reqs...)
	b.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{"reportType": reportType}}}
	return b
}

func vulnerabilityReport() hdf.HDFResults {
	return testhdf.Doc(
		reportTypeBaseline("GitLab Vulnerability Report: Dependency Scanning", "DEPENDENCY_SCANNING",
			failed("DEP", withPackages(npmPackage("idna", "3.13", inTree("package-lock.json"))))),
		reportTypeBaseline("GitLab Vulnerability Report: SAST", "SAST", failed("CODE")),
		reportTypeBaseline("GitLab Vulnerability Report: Secret Detection", "SECRET_DETECTION", failed("SECRET")),
		testhdf.Baseline("unmarked", failed("OTHER")),
	)
}

func ids(t *testing.T, report map[string]any) []string {
	t.Helper()
	var out []string
	for _, v := range vulns(t, report) {
		for _, raw := range v["identifiers"].([]any) {
			if id := raw.(map[string]any); id["type"] == "hdf_requirement" {
				out = append(out, id["value"].(string))
			}
		}
	}
	return out
}

// A Vulnerability Report document carries one baseline per GitLab report type;
// each exporter writes only its own, and a baseline with no report type is kept.
func TestExport_TakesOnlyTheBaselineOfItsOwnReportType(t *testing.T) {
	logged := captureLog(t)
	assert.Equal(t, []string{"CODE", "OTHER"}, ids(t, export(t, SAST, vulnerabilityReport(), Options{})))
	assert.Contains(t, logged.String(), "WARNING: hdf-to-gitlab-test: 2 baseline(s) of other GitLab report types left out: "+
		"GitLab Vulnerability Report: Dependency Scanning, GitLab Vulnerability Report: Secret Detection")

	assert.Equal(t, []string{"DEP"}, ids(t, export(t, DependencyScanning, vulnerabilityReport(), Options{})))
}

func TestExport_AnExplicitBaselineIsTakenWhateverItsReportType(t *testing.T) {
	report := export(t, SAST, vulnerabilityReport(), Options{Baseline: "GitLab Vulnerability Report: Secret Detection"})
	assert.Equal(t, []string{"SECRET"}, ids(t, report))
}
