package gitlabreport

import (
	"bytes"
	"encoding/json"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	csschemas "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-container-scanning/schemas"
	dsschemas "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-dependency-scanning/schemas"
	sastschemas "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-sast/schemas"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testConverter = "hdf-to-gitlab-test"

func schemaFor(kind Kind) func(string) ([]byte, error) {
	if kind == DependencyScanning {
		return dsschemas.ForVersion
	}
	if kind == ContainerScanning {
		return csschemas.ForVersion
	}
	return sastschemas.ForVersion
}

func marshal(t *testing.T, doc any) []byte {
	t.Helper()
	b, err := json.Marshal(doc)
	require.NoError(t, err)
	return b
}

// export runs the full path (validation included) and returns the parsed report.
func export(t *testing.T, kind Kind, doc any, opts Options) map[string]any {
	t.Helper()
	out, err := Export(marshal(t, doc), kind, testConverter, "9.9.9", opts, schemaFor(kind))
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	return report
}

func vulns(t *testing.T, report map[string]any) []map[string]any {
	t.Helper()
	list, ok := report["vulnerabilities"].([]any)
	require.True(t, ok)
	out := make([]map[string]any, 0, len(list))
	for _, v := range list {
		m, ok := v.(map[string]any)
		require.True(t, ok)
		out = append(out, m)
	}
	return out
}

func at(ref string, line float64) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) { r.SourceLocation = &hdf.SourceLocation{Ref: &ref, Line: &line} }
}

func failed(id string, opts ...testhdf.ReqOption) hdf.EvaluatedRequirement {
	return testhdf.Req(id, append([]testhdf.ReqOption{testhdf.Status(hdf.Failed), at("src/app.py", 1)}, opts...)...)
}

func withPackages(pkgs ...hdf.AffectedPackage) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) { r.AffectedPackages = pkgs }
}

func ptr[T any](v T) *T { return &v }

// record carries a GitLab vulnerability on the first result, as gitlab-to-hdf writes it.
func record(content string) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) {
		r.Results[0].RawSourceRecord = &hdf.RawSourceRecord{
			Content: content, Encoding: hdf.UTF8, MediaType: "application/json", Pointer: ptr("/vulnerabilities/0"),
		}
	}
}

// fromGitLab is a document gitlab-to-hdf wrote from a report of type kind.
func fromGitLab(kind Kind, reqs ...hdf.EvaluatedRequirement) hdf.HDFResults {
	doc := testhdf.Results(reqs...)
	doc.Extensions = &hdf.Extensions{Passthrough: gitlabScan(kind, "2020-01-02T03:04:05")}
	return doc
}

func gitlabScan(kind Kind, start string) map[string]any {
	return map[string]any{"gitlab": map[string]any{"scan": map[string]any{
		"type": string(kind), "status": "success", "start_time": start, "end_time": "2020-01-02T03:05:05",
		"scanner":  map[string]any{"id": "s", "name": "s", "version": "1", "vendor": map[string]any{"name": "GitLab"}},
		"analyzer": map[string]any{"id": "s", "name": "s", "version": "1", "vendor": map[string]any{"name": "GitLab"}},
	}}}
}

func requirementMap(t *testing.T, req hdf.EvaluatedRequirement) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(marshal(t, req), &m))
	return m
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func mustSchema(t *testing.T, kind Kind, version string) []byte {
	t.Helper()
	raw, err := schemaFor(kind)(version)
	require.NoError(t, err)
	return raw
}

func TestExport_SchemaErrors(t *testing.T) {
	input := marshal(t, testhdf.Results(failed("R")))
	_, err := Export(input, SAST, testConverter, "", Options{}, func(string) ([]byte, error) { return nil, assert.AnError })
	assert.ErrorContains(t, err, "no vendored schema for 15.0.7")
	_, err = Export(input, SAST, testConverter, "", Options{}, func(string) ([]byte, error) { return []byte(`{}`), nil })
	assert.ErrorContains(t, err, "reading the cvss_vectors patterns of schema 15.0.7: no cvss_vectors forms found")
	_, err = Export(input, SAST, testConverter, "", Options{}, func(string) ([]byte, error) { return []byte(`not json`), nil })
	assert.ErrorContains(t, err, "reading the cvss_vectors patterns")
	bad := `{"properties":{"vulnerabilities":{"items":{"properties":{"cvss_vectors":{"items":{"oneOf":[{"properties":{"vector":{"pattern":"("}}}]}}}}}}}`
	_, err = Export(input, SAST, testConverter, "", Options{}, func(string) ([]byte, error) { return []byte(bad), nil })
	assert.ErrorContains(t, err, "reading the cvss_vectors patterns")
	_, err = Export([]byte(`{}`), SAST, testConverter, "", Options{}, schemaFor(SAST))
	assert.Error(t, err, "not an HDF results document")
	assert.Error(t, Validate(map[string]any{}, []byte(`not json`)))
}

func TestVersion_EachSupportedAndOthersRefused(t *testing.T) {
	doc := testhdf.Results(failed("R"))
	for _, version := range Versions {
		assert.Equal(t, version, export(t, SAST, doc, Options{Version: version})["version"])
	}
	assert.Equal(t, DefaultVersion, export(t, SAST, doc, Options{})["version"])
	_, err := Export(marshal(t, doc), SAST, testConverter, "", Options{Version: "15.0.6"}, schemaFor(SAST))
	assert.EqualError(t, err, `hdf-to-gitlab-test: unsupported GitLab report schema version "15.0.6"; supported: 15.0.7, 15.1.4, 15.2.5`)
}

func TestScan_ScannerFromToolAnalyzerIsTheExporter(t *testing.T) {
	doc := testhdf.Results(failed("R"))
	doc.Tool = &hdf.Tool{Name: ptr("SonarQube Server"), Version: ptr("10.4")}
	scan := export(t, SAST, doc, Options{})["scan"].(map[string]any)
	assert.Equal(t, map[string]any{"id": "sonarqube-server", "name": "SonarQube Server", "version": "10.4", "vendor": map[string]any{"name": "MITRE"}}, scan["scanner"])
	assert.Equal(t, map[string]any{"id": "hdf", "name": "hdf-to-gitlab-test", "version": "9.9.9", "vendor": map[string]any{"name": "MITRE"}}, scan["analyzer"])
	assert.Equal(t, "sast", scan["type"])
	assert.Equal(t, "success", scan["status"])

	doc.Tool = &hdf.Tool{Name: ptr("Snyk")}
	scanner := export(t, SAST, doc, Options{})["scan"].(map[string]any)["scanner"].(map[string]any)
	assert.Equal(t, "unknown", scanner["version"], "a tool with no version says so")

	doc.Tool = nil
	scanner = export(t, SAST, doc, Options{})["scan"].(map[string]any)["scanner"].(map[string]any)
	assert.Equal(t, map[string]any{"id": "testhdf", "name": "testhdf", "version": "0.0.0", "vendor": map[string]any{"name": "MITRE"}}, scanner, "the generator stands in")
	assert.Equal(t, "+++", slug("+++"), "a name with nothing to slug is its own id")
}

func TestScan_TimesSpanTheResultsElseTheTimestamp(t *testing.T) {
	timed := func(start string, runTime float64) hdf.RequirementResult {
		ts, err := time.Parse(time.RFC3339, start)
		require.NoError(t, err)
		return hdf.RequirementResult{Status: hdf.Failed, CodeDesc: "x", StartTime: ts, RunTime: &runTime}
	}
	doc := testhdf.Results(
		failed("A", testhdf.WithResults(timed("2024-03-01T10:00:05Z", 2.5))),
		failed("B", testhdf.WithResults(timed("2024-03-01T09:59:00+01:00", 0))),
	)
	scan := export(t, SAST, doc, Options{})["scan"].(map[string]any)
	assert.Equal(t, "2024-03-01T08:59:00", scan["start_time"], "UTC, with no zone")
	assert.Equal(t, "2024-03-01T10:00:07", scan["end_time"], "start plus runTime")

	empty := testhdf.Doc(testhdf.Baseline("b"))
	empty.Timestamp = ptr(time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC))
	scan = export(t, SAST, empty, Options{})["scan"].(map[string]any)
	assert.Equal(t, "2024-05-06T07:08:09", scan["start_time"])
	assert.Equal(t, "2024-05-06T07:08:09", scan["end_time"])

	scan = export(t, SAST, testhdf.Doc(testhdf.Baseline("b")), Options{})["scan"].(map[string]any)
	assert.Equal(t, "0001-01-01T00:00:00", scan["start_time"], "HDF's zero time: no time recorded")
	assert.Equal(t, "0001-01-01T00:00:00", scan["end_time"])
}

func TestOnlyEffectivelyFailedRequirements(t *testing.T) {
	waived := failed("WAIVED", func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.OverrideTypeWaiver, Status: ptr(hdf.Passed), Reason: "accepted",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	})
	notReviewed := testhdf.Req("NR", at("a.py", 1))
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R"), waived, notReviewed), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "R", v[0]["name"])
}

func overridden(id string, typ hdf.OverrideType, status *hdf.ResultStatus, reason string) hdf.EvaluatedRequirement {
	return failed(id, func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: typ, Status: status, Reason: reason,
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	})
}

func TestOverrides_FalsePositiveFlaggedOthersOmittedAndCounted(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(
		overridden("FP", hdf.FalsePositive, ptr(hdf.NotApplicable), "the input is a constant"),
		overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted"),
		overridden("ATTESTED", hdf.Attestation, ptr(hdf.Passed), "checked by hand"),
		overridden("INHERITED", hdf.Inherited, ptr(hdf.Passed), "provider control"),
		overridden("OPREQ", hdf.OperationalRequirement, nil, "needed"),
		overridden("POAM", hdf.Poam, ptr(hdf.Failed), "fix scheduled"),
	)
	v := vulns(t, export(t, SAST, doc, Options{}))
	require.Len(t, v, 3)
	assert.Equal(t, "FP", v[0]["name"])
	assert.Equal(t, []any{map[string]any{"type": "flagged-as-likely-false-positive", "origin": "hdf", "description": "the input is a constant"}}, v[0]["flags"])
	assert.Equal(t, "OPREQ", v[1]["name"], "an operationalRequirement adjudicates nothing, so the failure stands")
	assert.Equal(t, "POAM", v[2]["name"], "an override that leaves the requirement failing does not hide it")
	assert.NotContains(t, v[2], "flags")
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 1 with a waiver in force, 1 with an attestation in force, 1 with an inherited in force\n", logged.String())
}

// An override that clears a requirement with no finding to write names no count.
func TestOverrides_ClearedWithNoFindingCountsNoOverride(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted"))
	built, err := Build(marshal(t, doc), DependencyScanning, testConverter, "", Options{}, mustSchema(t, DependencyScanning, DefaultVersion))
	require.NoError(t, err)
	assert.Equal(t, map[string]int{SkipNoPackage: 1}, built.Skipped)
	_ = export(t, DependencyScanning, doc, Options{})
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no affected package (as with a license finding)\n", logged.String())
}

func TestOverrides_FalsePositiveWithNoReasonStillDescribed(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(overridden("FP", hdf.FalsePositive, ptr(hdf.Passed), "")), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, []any{map[string]any{"type": "flagged-as-likely-false-positive", "origin": "hdf", "description": "HDF falsePositive override"}}, v[0]["flags"])
}

func TestSAST_LocationsThatAreNotFilesAreSkipped(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(
		failed("URL", at("https://example.com/login", 0)),
		failed("HTTP", at("http://zero.webappsecurity.com/", 0)),
		failed("ARN", at("arn:aws:config:us-east-1:123456789012:config-rule/config-rule-7hytm9", 0)),
		failed("WINDOWS", at(`C:\src\app.cs`, 3)),
		failed("PLAIN", at("src/app.py", 4)),
	)
	v := vulns(t, export(t, SAST, doc, Options{}))
	require.Len(t, v, 2)
	assert.Equal(t, map[string]any{"file": "src/app.cs", "start_line": float64(3)}, v[0]["location"], "a drive letter is a path, not a scheme")
	assert.Equal(t, "PLAIN", v[1]["name"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 3 with a location that is not a file\n"+
		"WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given\n", logged.String())
}

func TestSAST_ScoutSuiteConfigurationPathsAreNotFiles(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(failed("TRAIL", at("cloudtrail.regions.id.trails.id", 0)))
	doc.Generator = &hdf.Generator{Name: "scoutsuite-to-hdf", Version: "1.0.0"}
	assert.Empty(t, vulns(t, exportEmpty(t, SAST, doc, Options{})))
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with a location that is not a file\n", logged.String())
}

func TestBaselines_AllByDefaultOrOneByName(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("site-a", failed("A")), testhdf.Baseline("site-b", failed("B")))
	assert.Len(t, vulns(t, export(t, SAST, doc, Options{})), 2)
	one := vulns(t, export(t, SAST, doc, Options{Baseline: "site-b"}))
	require.Len(t, one, 1)
	assert.Equal(t, "B", one[0]["name"])

	_, err := Export(marshal(t, doc), SAST, testConverter, "", Options{Baseline: "site-c"}, schemaFor(SAST))
	assert.EqualError(t, err, `hdf-to-gitlab-test: no baseline named "site-c"; the document has: site-a, site-b`)
}

func TestSeverity_FollowsADRLadder(t *testing.T) {
	farFuture := time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
	reScored := func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.RiskAdjustment, Impact: &hdf.ImpactOverride{Value: 0.95}, Reason: "re-scored",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: farFuture,
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	}
	origin := `{"id":"abc","severity":"Info","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`
	cases := []struct {
		name string
		opts []testhdf.ReqOption
		want string
	}{
		{"impact override in force wins", []testhdf.ReqOption{testhdf.Impact(0.3), reScored}, "Critical"},
		{"GitLab-origin severity next", []testhdf.ReqOption{testhdf.Impact(0.7), record(origin)}, "Info"},
		{"structured severity next", []testhdf.ReqOption{testhdf.Impact(0.3), testhdf.Severity("high")}, "High"},
		{"unrated marker is Unknown", []testhdf.ReqOption{testhdf.Impact(0.5), testhdf.Tag("severity_rating", "unrated")}, "Unknown"},
		{"impact 0.9 is Critical", []testhdf.ReqOption{testhdf.Impact(0.9)}, "Critical"},
		{"impact 0.7 is High", []testhdf.ReqOption{testhdf.Impact(0.7)}, "High"},
		{"impact 0.5 is Medium", []testhdf.ReqOption{testhdf.Impact(0.5)}, "Medium"},
		{"impact 0.3 is Low", []testhdf.ReqOption{testhdf.Impact(0.3)}, "Low"},
		{"impact 0 is Info", []testhdf.ReqOption{testhdf.Impact(0)}, "Info"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", c.opts...)), Options{}))
			require.Len(t, v, 1)
			assert.Equal(t, c.want, v[0]["severity"])
		})
	}
}

func TestSeverity_UnknownOriginValueFallsThrough(t *testing.T) {
	origin := `{"id":"abc","severity":"constructor","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", testhdf.Impact(0.7), record(origin))), Options{}))
	assert.Equal(t, "High", v[0]["severity"])
}

func TestIdentifiers_RequirementFirstThenCWEAndCVE(t *testing.T) {
	cvss := func(r *hdf.EvaluatedRequirement) {
		r.Cvss = []hdf.Cvss{
			{Version: "3.1", Source: ptr("CVE-2021-44228"), BaseVector: ptr("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")},
			{Version: "3.1", Source: ptr("CVE-2021-44228")},
			{Version: "3.1", Source: ptr("GHSA-jfh8-c2jp-5v3q")},
		}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("RULE-9", testhdf.CWE("CWE-502"), cvss)), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, []any{
		map[string]any{"type": "hdf_requirement", "name": "RULE-9", "value": "RULE-9"},
		map[string]any{"type": "cwe", "name": "CWE-502", "value": "502"},
		map[string]any{"type": "cve", "name": "CVE-2021-44228", "value": "CVE-2021-44228"},
	}, v[0]["identifiers"], "the first identifier is GitLab's primary; a CVE is listed once")
	assert.Equal(t, []any{map[string]any{"vendor": "unknown", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}, v[0]["cvss_vectors"])
}

func TestCVSSVectors_EachVersionAdmitsItsOwnForms(t *testing.T) {
	v4 := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	v2 := "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	cvss := func(r *hdf.EvaluatedRequirement) {
		r.Cvss = []hdf.Cvss{{Version: "4.0", BaseVector: &v4}, {Version: "2.0", BaseVector: &v2}, {Version: "3.1", BaseVector: ptr("not a vector")}}
	}
	doc := testhdf.Results(failed("R", cvss))
	old := vulns(t, export(t, SAST, doc, Options{Version: "15.0.7"}))
	assert.Equal(t, []any{map[string]any{"vendor": "unknown", "vector": v2}}, old[0]["cvss_vectors"], "15.0.7 has no CVSS 4.0 form")
	latest := vulns(t, export(t, SAST, doc, Options{Version: "15.2.5"}))
	assert.Equal(t, []any{
		map[string]any{"vendor": "unknown", "vector": v4},
		map[string]any{"vendor": "unknown", "vector": v2},
	}, latest[0]["cvss_vectors"], "15.2.5 admits CVSS 4.0")
}

func TestCVSSVectors_AtMostTen(t *testing.T) {
	cvss := func(r *hdf.EvaluatedRequirement) {
		for i := 0; i < 12; i++ {
			r.Cvss = append(r.Cvss, hdf.Cvss{Version: "2.0", BaseVector: ptr("AV:N/AC:L/Au:N/C:P/I:P/A:P")})
		}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", cvss)), Options{}))
	assert.Len(t, v[0]["cvss_vectors"], 10)
}

func TestNameAndSolution_CappedAtGitLabLimits(t *testing.T) {
	long := strings.Repeat("é", 300)
	fix := strings.Repeat("x", 7001)
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", testhdf.Title(long), testhdf.AddDesc("fix", fix))), Options{HDFDetails: true}))
	assert.Equal(t, strings.Repeat("é", 254)+"…", v[0]["name"])
	assert.Equal(t, strings.Repeat("x", 6999)+"…", v[0]["solution"])
	var carried map[string]any
	require.NoError(t, json.Unmarshal([]byte(v[0]["details"].(map[string]any)["hdf"].(map[string]any)["value"].(string)), &carried))
	assert.Equal(t, long, carried["title"], "the full title survives in details")
}

func TestDetails_OnlyOnRequest(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R"), failed("S")), Options{}))
	require.Len(t, v, 2)
	for _, vuln := range v {
		assert.NotContains(t, vuln, "details")
		assert.NotContains(t, vuln, "tracking")
	}
}

func TestDetails_OncePerRequirementOnItsFirstFinding(t *testing.T) {
	twoPlaces := failed("R", testhdf.WithResults(
		hdf.RequirementResult{Status: hdf.Failed, CodeDesc: "a"},
		hdf.RequirementResult{Status: hdf.Failed, CodeDesc: "b"},
	), func(r *hdf.EvaluatedRequirement) {
		r.Tags = map[string]interface{}{"sarif-results": []interface{}{
			map[string]interface{}{"location": map[string]interface{}{"ref": "a.py", "line": 1}},
			map[string]interface{}{"location": map[string]interface{}{"ref": "b.py", "line": 2}},
		}}
	})
	v := vulns(t, export(t, SAST, testhdf.Results(twoPlaces, failed("S")), Options{HDFDetails: true}))
	require.Len(t, v, 3)
	assert.Contains(t, v[0], "details", "R's first finding carries it")
	assert.NotContains(t, v[1], "details", "R's second finding does not")
	assert.Contains(t, v[2], "details", "S's first finding carries its own")
	assert.Equal(t, map[string]any{"type": "hdf_requirement", "name": "R", "value": "R"}, v[1]["identifiers"].([]any)[0], "the primary identifier names the requirement it belongs to")
}

func TestDetails_CarryTheWholeRequirementCanonically(t *testing.T) {
	req := failed("R", testhdf.Title("T"))
	v := vulns(t, export(t, SAST, testhdf.Results(req), Options{HDFDetails: true}))
	entry := v[0]["details"].(map[string]any)["hdf"].(map[string]any)
	assert.Equal(t, "HDF requirement", entry["name"])
	assert.Equal(t, "code", entry["type"])
	assert.Equal(t, "json", entry["lang"])
	assert.Equal(t,
		`{"descriptions":[{"data":"R","label":"default"}],"id":"R","impact":0,"results":[{"codeDesc":"R","startTime":"2020-01-01T00:00:00Z","status":"failed"}],"sourceLocation":{"line":1,"ref":"src/app.py"},"tags":{},"title":"T"}`,
		entry["value"], "keys sorted, compact")
}

func TestLocations_OnePerFailedResultLocationWithoutRepeats(t *testing.T) {
	carried := func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Passed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "c", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "d", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "a.py", "region": map[string]any{"startLine": 3, "endLine": 5}}},
			map[string]any{"location": map[string]any{"ref": "b.py", "region": map[string]any{"startLine": 9}}},
			map[string]any{"location": map[string]any{"ref": "c.py", "region": map[string]any{"startLine": 7}}},
			map[string]any{"location": map[string]any{"ref": "c.py", "region": map[string]any{"startLine": 7}}},
		}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", carried)), Options{}))
	require.Len(t, v, 2, "the passed result's place is not a finding, and a repeat is written once")
	assert.Equal(t, map[string]any{"file": "a.py", "start_line": 3.0, "end_line": 5.0}, v[0]["location"])
	assert.Equal(t, map[string]any{"file": "c.py", "start_line": 7.0}, v[1]["location"])
	assert.NotEqual(t, v[0]["id"], v[1]["id"])
}

func TestEndLine_FromRegionTag(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", at("a.py", 4), testhdf.Tag("sarif-region", map[string]any{"endLine": 6}))), Options{}))
	assert.Equal(t, map[string]any{"file": "a.py", "start_line": 4.0, "end_line": 6.0}, v[0]["location"])
}

func TestSkipped_NoFileIsCountedAndWarned(t *testing.T) {
	logged := captureLog(t)
	noFile := testhdf.Req("NOFILE", testhdf.Status(hdf.Failed))
	report := export(t, SAST, testhdf.Results(failed("R"), noFile, noFile), Options{})
	assert.Len(t, vulns(t, report), 1)
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with no file\n", logged.String())

	built, err := Build(marshal(t, testhdf.Results(noFile)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Equal(t, map[string]int{SkipNoFile: 1}, built.Skipped)
}

// A skip is counted per finding not written, even when the same requirement
// wrote others.
func TestSkipped_CountedPerFindingNotPerRequirement(t *testing.T) {
	partial := failed("R", func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "c", StartTime: testhdf.DefaultStartTime},
		}
		r.SourceLocation = nil
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "a.py", "region": map[string]any{"startLine": 3}}},
			map[string]any{"location": map[string]any{"region": map[string]any{"startLine": 4}}},
			map[string]any{"location": map[string]any{"region": map[string]any{"startLine": 5}}},
		}
	})
	built, err := Build(marshal(t, testhdf.Results(partial)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Len(t, built.Document["vulnerabilities"], 1)
	assert.Equal(t, map[string]int{SkipNoFile: 2}, built.Skipped)

	twoPlaces := failed("D", func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "package-lock.json"}},
			map[string]any{"location": map[string]any{"ref": "yarn.lock"}},
		}
	})
	built, err = Build(marshal(t, testhdf.Results(twoPlaces)), DependencyScanning, testConverter, "", Options{}, mustSchema(t, DependencyScanning, DefaultVersion))
	require.NoError(t, err)
	assert.Equal(t, map[string]int{SkipNoPackage: 1}, built.Skipped, "a Dependency Scanning finding is placed by its packages, not its results")
}

// A requirement's sourceLocation never names a manifest, so a package with no
// sourceTree location is skipped, never written from it.
func TestDependencyScanning_NeverFromSourceLocation(t *testing.T) {
	logged := captureLog(t)
	trivy := failed("CVE-2021-23337", at("home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar", 0), withPackages(
		hdf.AffectedPackage{Name: ptr("lodash"), Version: ptr("4.17.20"), Ecosystem: ptr(hdf.Npm)},
	))
	report := exportEmpty(t, DependencyScanning, testhdf.Results(trivy, failed("R"), testhdf.Req("NOFILE", testhdf.Status(hdf.Failed))), Options{})
	assert.Empty(t, vulns(t, report))
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 1 with a package with no sourceTree location, 2 with no affected package (as with a license finding)\n", logged.String())
}

func TestDependencyScanning_DependencyFilesOnlyAt1507(t *testing.T) {
	doc := testhdf.Results(failed("R", withPackages(hdf.AffectedPackage{Purl: ptr("pkg:pypi/django@1.11")})))
	assert.Equal(t, []any{}, exportEmpty(t, DependencyScanning, doc, Options{})["dependency_files"])
	assert.NotContains(t, exportEmpty(t, DependencyScanning, doc, Options{Version: "15.1.4"}), "dependency_files")

	files := []any{map[string]any{"path": "requirements.txt", "package_manager": "pip", "dependencies": []any{}}}
	doc.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{"dependency_files": files}}}
	assert.Equal(t, files, exportEmpty(t, DependencyScanning, doc, Options{})["dependency_files"])
}

func TestOrigin_RestoresTheGitLabVulnerabilityAndScan(t *testing.T) {
	origin := `{
  "id": "8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001",
  "severity": "Unknown",
  "identifiers": [{"type": "gemnasium", "name": "Gemnasium-1", "value": "1"}],
  "location": {"file": "yarn.lock", "dependency": {"package": {"name": "debug"}, "version": "1.0.5"}}
}`
	scan := map[string]any{
		"type": "dependency_scanning", "status": "success", "start_time": "2020-01-02T03:04:05", "end_time": "2020-01-02T03:05:05",
		"scanner":  map[string]any{"id": "gemnasium", "name": "gemnasium", "version": "3.10.7", "vendor": map[string]any{"name": "GitLab"}},
		"analyzer": map[string]any{"id": "gemnasium", "name": "gemnasium", "version": "3.10.7", "vendor": map[string]any{"name": "GitLab"}},
	}
	doc := testhdf.Results(failed("8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001", record(origin), testhdf.Impact(0.5)))
	doc.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{"scan": scan}}}

	report := export(t, DependencyScanning, doc, Options{})
	v := vulns(t, report)
	require.Len(t, v, 1)
	assert.Equal(t, "8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001", v[0]["id"])
	assert.Equal(t, "Unknown", v[0]["severity"])
	assert.Equal(t, []any{map[string]any{"type": "gemnasium", "name": "Gemnasium-1", "value": "1"}}, v[0]["identifiers"])
	assert.Equal(t, map[string]any{"file": "yarn.lock", "dependency": map[string]any{"package": map[string]any{"name": "debug"}, "version": "1.0.5"}}, v[0]["location"])

	restored := report["scan"].(map[string]any)
	assert.Equal(t, "dependency_scanning", restored["type"])
	assert.Equal(t, scan["scanner"], restored["scanner"])
	assert.Equal(t, "2020-01-02T03:04:05", restored["start_time"])
}

func TestOrigin_RestoresCVSSVectorsWithTheirVendor(t *testing.T) {
	v31 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v40 := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	origin := `{
  "id": "8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0002",
  "identifiers": [{"type": "cve", "name": "CVE-2023-41419", "value": "CVE-2023-41419"}],
  "location": {"file": "requirements.txt", "dependency": {"package": {"name": "gevent"}, "version": "1.2.2"}},
  "cvss_vectors": [{"vendor": "GitHub", "vector": "` + v40 + `"}, {"vendor": "NVD", "vector": "` + v31 + `"}]
}`
	hdfCvss := func(r *hdf.EvaluatedRequirement) {
		r.Cvss = []hdf.Cvss{{Version: "4.0", BaseVector: &v40}, {Version: "3.1", BaseVector: &v31}}
	}
	doc := fromGitLab(DependencyScanning, failed("R", record(origin), hdfCvss))

	for _, version := range []string{"15.0.7", "15.1.4"} {
		old := vulns(t, export(t, DependencyScanning, doc, Options{Version: version}))
		assert.Equal(t, []any{map[string]any{"vendor": "NVD", "vector": v31}}, old[0]["cvss_vectors"], "%s has no CVSS 4.0 form", version)
	}
	latest := vulns(t, export(t, DependencyScanning, doc, Options{Version: "15.2.5"}))
	assert.Equal(t, []any{
		map[string]any{"vendor": "GitHub", "vector": v40},
		map[string]any{"vendor": "NVD", "vector": v31},
	}, latest[0]["cvss_vectors"], "the origin's vectors, vendors and order")
}

func TestOrigin_RestoresAtMostTenCVSSVectors(t *testing.T) {
	entries := make([]string, 12)
	for i := range entries {
		entries[i] = `{"vendor":"NVD","vector":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}`
	}
	origin := `{"id":"abc","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"},"cvss_vectors":[` + strings.Join(entries, ",") + `]}`
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(origin))), Options{}))
	assert.Len(t, v[0]["cvss_vectors"], 10)
}

func TestOrigin_WithoutCVSSVectorsFallsBackToTheRequirementsCVSS(t *testing.T) {
	v31 := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	origin := `{"id":"abc","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`
	hdfCvss := func(r *hdf.EvaluatedRequirement) { r.Cvss = []hdf.Cvss{{Version: "3.1", BaseVector: &v31}} }
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(origin), hdfCvss)), Options{}))
	assert.Equal(t, []any{map[string]any{"vendor": "unknown", "vector": v31}}, v[0]["cvss_vectors"])
}

func TestOrigin_DependencyScanningRecordNotUsableIsSkipped(t *testing.T) {
	cases := map[string]string{
		"not JSON":          "describe file('x') do end",
		"invalid JSON":      "{not json",
		"no identifiers":    `{"id":"a","identifiers":[],"location":{"file":"a.py"}}`,
		"no file":           `{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{}}`,
		"SAST record in DS": `{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			req := failed("R", record(content), withPackages(hdf.AffectedPackage{Purl: ptr("pkg:npm/x@1")}))
			built, err := Build(marshal(t, fromGitLab(DependencyScanning, req)), DependencyScanning, testConverter, "", Options{}, mustSchema(t, DependencyScanning, DefaultVersion))
			require.NoError(t, err)
			assert.Empty(t, built.Document["vulnerabilities"])
			assert.Equal(t, map[string]int{SkipNoSourceTreeLocation: 1}, built.Skipped)
		})
	}
}

// The record is read from results[].rawSourceRecord alone (ADR-0017 §5): a
// document that still carries it in code is not GitLab-origin.
func TestOrigin_ReadFromTheResultRecordNotCode(t *testing.T) {
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(lowOrigin))), Options{}))
	assert.Equal(t, "o", v[0]["id"])
	v = vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", testhdf.Code(lowOrigin))), Options{}))
	assert.NotEqual(t, "o", v[0]["id"])
}

// A record is restored only into its own report type, and the scan with it.
func TestOrigin_OnlyIntoItsOwnReportType(t *testing.T) {
	report := export(t, SAST, fromGitLab(DependencyScanning, failed("R", record(lowOrigin))), Options{})
	v := vulns(t, report)
	assert.NotEqual(t, "o", v[0]["id"])
	assert.Equal(t, analyzerID, report["scan"].(map[string]any)["analyzer"].(map[string]any)["id"], "the scan is not restored either")
}

// A rawSourceRecord from another importer (grype, SARIF) is not a GitLab record.
func TestOrigin_NeedsTheGitLabScan(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", record(lowOrigin))), Options{}))
	assert.NotEqual(t, "o", v[0]["id"])
	doc := testhdf.Results(failed("R", record(lowOrigin)))
	doc.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{"dependency_files": []any{}}}}
	assert.NotEqual(t, "o", vulns(t, export(t, SAST, doc, Options{}))[0]["id"])
}

// Only a UTF-8 JSON record is read; base64 content is not decoded.
func TestOrigin_OnlyAUTF8JSONRecord(t *testing.T) {
	for name, change := range map[string]func(*hdf.RawSourceRecord){
		"base64":   func(r *hdf.RawSourceRecord) { r.Encoding = hdf.Base64 },
		"not JSON": func(r *hdf.RawSourceRecord) { r.MediaType = "text/plain" },
	} {
		t.Run(name, func(t *testing.T) {
			edit := func(r *hdf.EvaluatedRequirement) { change(r.Results[0].RawSourceRecord) }
			v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(lowOrigin), edit)), Options{}))
			assert.NotEqual(t, "o", v[0]["id"])
		})
	}
}

// The record may sit on any result, as long as it is the first one carrying a record.
func TestOrigin_FirstResultCarryingARecord(t *testing.T) {
	second := func(r *hdf.EvaluatedRequirement) {
		r.Results = append([]hdf.RequirementResult{{Status: hdf.Failed, CodeDesc: "first", StartTime: testhdf.DefaultStartTime}}, r.Results...)
	}
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(lowOrigin), second)), Options{}))
	assert.Equal(t, "o", v[0]["id"])
}

func TestExport_InvalidReportIsNeverWritten(t *testing.T) {
	broken := func(string) ([]byte, error) {
		return []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","required":["never"],"properties":{"vulnerabilities":{"items":{"properties":{"cvss_vectors":{"items":{"oneOf":[{"properties":{"vector":{"pattern":"^x$","minLength":1,"maxLength":2}}}]}}}}}}}`), nil
	}
	out, err := Export(marshal(t, testhdf.Results(failed("R"))), SAST, testConverter, "", Options{}, broken)
	assert.Nil(t, out)
	assert.ErrorContains(t, err, "hdf-to-gitlab-test: the report does not validate against GitLab schema 15.0.7: (root): never is required")
}

// The id is the RFC 9562 Appendix B.2 UUIDv8 the TypeScript peer gives (SHA-256
// over the URL namespace and the id prefix + "scan\x00RULE-1\x00src/app.py\x0012",
// computed independently with Python's hashlib and uuid modules).
func TestID_IsTheNameBasedUUIDv8(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Doc(testhdf.Baseline("scan", failed("RULE-1", at("src/app.py", 12)))), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "2fff0d44-7b29-82a7-acbd-64bd9b0143e9", v[0]["id"])
}

// Each origin guard on its own, as SAST, where no dependency guard runs first.
func TestOrigin_EachGuardFallsBackForSAST(t *testing.T) {
	cases := map[string]string{
		"empty id":       `{"id":"","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`,
		"no identifiers": `{"id":"a","identifiers":[],"location":{"file":"a.py"}}`,
		"no file":        `{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"start_line":3}}`,
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(code))), Options{}))
			require.Len(t, v, 1)
			assert.NotEqual(t, "a", v[0]["id"])
			assert.Equal(t, map[string]any{"file": "src/app.py", "start_line": 1.0}, v[0]["location"])
		})
	}
}

func TestIdentifiers_CVEPrefixIsCaseInsensitive(t *testing.T) {
	cvss := func(r *hdf.EvaluatedRequirement) {
		r.Cvss = []hdf.Cvss{{Version: "3.1", Source: ptr("cve-2021-44228")}}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", cvss)), Options{}))
	assert.Contains(t, v[0]["identifiers"], map[string]any{"type": "cve", "name": "cve-2021-44228", "value": "cve-2021-44228"})
}

func TestScan_AnalyzerVersionUnknownWhenUnset(t *testing.T) {
	out, err := Export(marshal(t, testhdf.Results(failed("R"))), SAST, testConverter, "", Options{}, schemaFor(SAST))
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	assert.Equal(t, "unknown", report["scan"].(map[string]any)["analyzer"].(map[string]any)["version"])
}

// ADR-0027 Decision 2: only results failed before overrides produce findings. The
// GitLab-origin case is the one a missing raw gate would write, from its record.
func TestOverrides_FailedOnlyByAnOverrideIsNotWritten(t *testing.T) {
	failedByPOAM := func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.Poam, Status: ptr(hdf.Failed), Reason: "tracked as a POA&M item",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	}
	for name, doc := range map[string]hdf.HDFResults{
		"derived":       testhdf.Results(failed("R", testhdf.Status(hdf.Passed), failedByPOAM)),
		"GitLab-origin": fromGitLab(SAST, failed("R", testhdf.Status(hdf.Passed), record(lowOrigin), failedByPOAM)),
	} {
		built, err := Build(marshal(t, doc), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
		require.NoError(t, err, name)
		assert.Equal(t, []interface{}{}, built.Document["vulnerabilities"], name)
		assert.Equal(t, map[string]int{}, built.Skipped, name)
	}
}

// A vector shorter than a form's minLength is not that form, even if the
// pattern matches: "AV:N" matches CVSS v2's pattern but not its 16-character minimum.
func TestCVSSVectors_LengthBoundsApply(t *testing.T) {
	cvss := func(r *hdf.EvaluatedRequirement) { r.Cvss = []hdf.Cvss{{Version: "2.0", BaseVector: ptr("AV:N")}} }
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", cvss)), Options{}))
	assert.NotContains(t, v[0], "cvss_vectors")
}

func TestDescription_IsTheDefaultDescription(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", testhdf.Desc("what is wrong"))), Options{}))
	assert.Equal(t, "what is wrong", v[0]["description"])
}

// A purl names the package over a name field, and a purl without a version
// keeps the version field.
func TestPackages_PurlPrecedence(t *testing.T) {
	req := failed("R", at("package-lock.json", 0), withPackages(
		hdf.AffectedPackage{Name: ptr("wrong-name"), Version: ptr("9.9.9"), Purl: ptr("pkg:npm/right-name@1.2.3")},
		hdf.AffectedPackage{Version: ptr("2.0.0"), Purl: ptr("pkg:npm/versionless")},
	))
	assert.Equal(t, []pkg{{"right-name", "1.2.3"}, {"versionless", "2.0.0"}}, packages(requirementMap(t, req)))
}

// Only a failed result says where the requirement failed: a result in another
// state does not add a place.
func TestLocations_OnlyFailedResultsSupplyPlaces(t *testing.T) {
	carried := func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.NotReviewed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Passed, CodeDesc: "c", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "a.py", "region": map[string]any{"startLine": 1}}},
			map[string]any{"location": map[string]any{"ref": "b.py", "region": map[string]any{"startLine": 2}}},
			map[string]any{"location": map[string]any{"ref": "c.py", "region": map[string]any{"startLine": 3}}},
		}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", carried)), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "a.py", v[0]["location"].(map[string]any)["file"])
}

func TestLocations_NoLineMeansNoStartLine(t *testing.T) {
	noLine := failed("R", func(r *hdf.EvaluatedRequirement) {
		ref := "a.py"
		r.SourceLocation = &hdf.SourceLocation{Ref: &ref}
	})
	v := vulns(t, export(t, SAST, testhdf.Results(noLine), Options{}))
	assert.Equal(t, map[string]any{"file": "a.py"}, v[0]["location"])
}

// A re-score goes through the severity scale like any impact.
func TestSeverity_ImpactOverrideUsesTheScale(t *testing.T) {
	reScored := func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.RiskAdjustment, Impact: &hdf.ImpactOverride{Value: 0.5}, Reason: "re-scored",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", testhdf.Impact(0.9), reScored)), Options{}))
	assert.Equal(t, "Medium", v[0]["severity"])
}

// The raw hash for this name has neither the version nor the variant bits set,
// so this pins both (computed independently with Python's hashlib and uuid).
func TestID_SetsVersionAndVariantBits(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Doc(testhdf.Baseline("scan", failed("RULE-3", at("src/app.py", 12)))), Options{}))
	assert.Equal(t, "cdfe842f-e28c-81d8-bf9c-a502596dd386", v[0]["id"])
}

// Reasons are listed in a fixed order whatever order the map yields them in;
// repeated because Go randomises map iteration.
func TestWarnSkipped_ReasonsSorted(t *testing.T) {
	logged := captureLog(t)
	for i := 0; i < 20; i++ {
		logged.Reset()
		warnSkipped("x", map[string]int{"c reason": 1, "a reason": 2, "b reason": 3})
		assert.Equal(t, "WARNING: x: 6 failed finding(s) not written: 2 with a reason, 3 with b reason, 1 with c reason\n", logged.String())
	}
}

func TestBaselines_FindingsInDocumentOrder(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("first", failed("A")), testhdf.Baseline("second", failed("B")), testhdf.Baseline("third", failed("C")))
	v := vulns(t, export(t, SAST, doc, Options{}))
	require.Len(t, v, 3)
	assert.Equal(t, []any{"A", "B", "C"}, []any{v[0]["name"], v[1]["name"], v[2]["name"]})
}

// The end is start plus the full runTime, fractions included: 10:00:05.7 + 0.5s
// is 10:00:06.2, which truncates to :06; dropping the fraction would give :05.
func TestScan_EndKeepsFractionalRunTime(t *testing.T) {
	start := time.Date(2024, 3, 1, 10, 0, 5, 700_000_000, time.UTC)
	runTime := 0.5
	doc := testhdf.Results(failed("A", testhdf.WithResults(hdf.RequirementResult{Status: hdf.Failed, CodeDesc: "x", StartTime: start, RunTime: &runTime})))
	scan := export(t, SAST, doc, Options{})["scan"].(map[string]any)
	assert.Equal(t, "2024-03-01T10:00:05", scan["start_time"])
	assert.Equal(t, "2024-03-01T10:00:06", scan["end_time"])
}

func TestValidate_ReportsEveryError(t *testing.T) {
	schema := []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","required":["a","b"]}`)
	err := Validate(map[string]interface{}{}, schema)
	require.Error(t, err)
	assert.Equal(t, "(root): a is required; (root): b is required", err.Error())
}

// A SAST report names places in code, so a requirement's packages do not turn
// its finding into a dependency finding.
func TestSAST_IgnoresAffectedPackages(t *testing.T) {
	req := failed("R", at("src/app.py", 4), withPackages(hdf.AffectedPackage{Purl: ptr("pkg:npm/lodash@4.17.20")}))
	v := vulns(t, export(t, SAST, testhdf.Results(req), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, map[string]any{"file": "src/app.py", "start_line": 4.0}, v[0]["location"])
}

func TestSAST_HasNoDependencyFiles(t *testing.T) {
	assert.NotContains(t, export(t, SAST, testhdf.Results(failed("R")), Options{}), "dependency_files")
}

// --- Behaviours pinned after review #7's mutation run. ---

func TestWarn_NothingWhenNothingSkipped(t *testing.T) {
	logged := captureLog(t)
	export(t, SAST, testhdf.Results(failed("R")), Options{})
	assert.Empty(t, logged.String())
}

func TestWarn_NothingWhenTheReportIsRejected(t *testing.T) {
	logged := captureLog(t)
	broken := func(string) ([]byte, error) {
		return []byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","required":["never"],"properties":{"vulnerabilities":{"items":{"properties":{"cvss_vectors":{"items":{"oneOf":[{"properties":{"vector":{"pattern":"^x$","minLength":1,"maxLength":2}}}]}}}}}}}`), nil
	}
	_, err := Export(marshal(t, testhdf.Results(testhdf.Req("NOFILE", testhdf.Status(hdf.Failed)))), SAST, testConverter, "", Options{}, broken)
	require.Error(t, err)
	assert.Empty(t, logged.String(), "no warning for a report that is not written")
}

const lowOrigin = `{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`

func TestSeverity_OverrideBeatsOriginAndOriginBeatsStructured(t *testing.T) {
	reScored := func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.RiskAdjustment, Impact: &hdf.ImpactOverride{Value: 0.95}, Reason: "re-scored",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	}
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(lowOrigin), reScored)), Options{}))
	assert.Equal(t, "Critical", v[0]["severity"], "an override in force beats the origin")
	v = vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(lowOrigin), testhdf.Severity("high"))), Options{}))
	assert.Equal(t, "Low", v[0]["severity"], "the origin beats a structured severity")
}

func TestOrigin_OneFindingWhateverTheLocations(t *testing.T) {
	several := func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "b.py"}},
			map[string]any{"location": map[string]any{"ref": "c.py"}},
		}
	}
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", several, record(lowOrigin))), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "o", v[0]["id"])
	dsOrigin := `{"id":"d","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"yarn.lock","dependency":{"package":{"name":"debug"},"version":"1.0.5"}}}`
	v = vulns(t, export(t, DependencyScanning, fromGitLab(DependencyScanning, failed("R", record(dsOrigin), withPackages(
		hdf.AffectedPackage{Purl: ptr("pkg:npm/a@1")}, hdf.AffectedPackage{Purl: ptr("pkg:npm/b@2")}))), Options{}))
	require.Len(t, v, 1, "the origin, not one finding per affected package")
	assert.Equal(t, "d", v[0]["id"])
}

func TestCaps_ExactLimitKeptAndCountedInCodePoints(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", testhdf.Title(strings.Repeat("x", 255)))), Options{}))
	assert.Equal(t, strings.Repeat("x", 255), v[0]["name"], "255 is within the limit")
	v = vulns(t, export(t, SAST, testhdf.Results(failed("R", testhdf.Title(strings.Repeat("𝒳", 255)))), Options{}))
	assert.Equal(t, strings.Repeat("𝒳", 255), v[0]["name"], "255 code points, whatever their bytes or UTF-16 units")
}

func TestSlug_CollapsesAndTrimsSeparators(t *testing.T) {
	assert.Equal(t, "sonar-qube", slug("--Sonar  Qube--"))
}

func TestScan_SpanCountsEveryTimedResult(t *testing.T) {
	at := func(s string) time.Time { ts, _ := time.Parse(time.RFC3339, s); return ts }
	doc := testhdf.Results(
		failed("A", testhdf.WithResults(hdf.RequirementResult{Status: hdf.Failed, CodeDesc: "x", StartTime: at("2024-03-01T10:00:00Z")})),
		testhdf.Req("B", testhdf.WithResults(hdf.RequirementResult{Status: hdf.Passed, CodeDesc: "y", StartTime: at("2024-03-01T09:00:00Z")})),
	)
	assert.Equal(t, "2024-03-01T09:00:00", export(t, SAST, doc, Options{})["scan"].(map[string]any)["start_time"], "a passed result is part of the scan")
}

// "CVSS:3.1/" plus repeated terms matches v3's pattern but is over its 128 maximum.
func TestCVSSVectors_OverLongVectorDropped(t *testing.T) {
	long := "CVSS:3.1/" + strings.Repeat("AV:N/", 30) + "AV:N"
	cvss := func(r *hdf.EvaluatedRequirement) { r.Cvss = []hdf.Cvss{{Version: "3.1", BaseVector: &long}} }
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", cvss)), Options{}))
	assert.NotContains(t, v[0], "cvss_vectors")
}

// A carried time that does not parse is kept as carried, not replaced by a
// fabricated one, so the report fails GitLab's schema and is not written.
func TestOrigin_UnparseableCarriedTimeIsNotReplaced(t *testing.T) {
	doc := testhdf.Results(failed("R"))
	doc.Extensions = &hdf.Extensions{Passthrough: map[string]any{"gitlab": map[string]any{"scan": map[string]any{
		"type": "sast", "status": "success", "start_time": "yesterday", "end_time": "2020-01-02T03:05:05",
		"scanner":  map[string]any{"id": "s", "name": "s", "version": "1", "vendor": map[string]any{"name": "GitLab"}},
		"analyzer": map[string]any{"id": "s", "name": "s", "version": "1", "vendor": map[string]any{"name": "GitLab"}},
	}}}}
	built, err := Build(marshal(t, doc), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Equal(t, "yesterday", built.Document["scan"].(map[string]any)["start_time"])
	_, err = Export(marshal(t, doc), SAST, testConverter, "", Options{}, schemaFor(SAST))
	assert.ErrorContains(t, err, "start_time")
}

func TestIdentifiers_CVEsDedupedByExactText(t *testing.T) {
	cvss := func(r *hdf.EvaluatedRequirement) {
		r.Cvss = []hdf.Cvss{{Version: "3.1", Source: ptr("CVE-2021-1")}, {Version: "3.1", Source: ptr("cve-2021-1")}}
	}
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", cvss)), Options{}))
	assert.Len(t, v[0]["identifiers"], 3, "the requirement, then both spellings as the source gave them")
}

func TestExport_DocumentShape(t *testing.T) {
	out, err := Export(marshal(t, testhdf.Results(failed("R"))), SAST, testConverter, "", Options{}, schemaFor(SAST))
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(out), "}\n") && !strings.HasSuffix(string(out), "\n\n"), "one trailing newline")
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	keys := make([]string, 0, len(report))
	for k := range report {
		keys = append(keys, k)
	}
	assert.ElementsMatch(t, []string{"version", "scan", "vulnerabilities"}, keys)
}

// HDF's zero time means "not recorded" (importers write it when the source has
// none), so it is no part of the scan's span; the TypeScript peer had counted it.
func TestScan_ZeroTimeIsNotATime(t *testing.T) {
	input := []byte(`{"generator":{"name":"g","version":"1"},"baselines":[{"name":"b","requirements":[{"id":"A","impact":0.5,"tags":{},
"descriptions":[{"label":"default","data":"d"}],"sourceLocation":{"ref":"a.py","line":1},
"results":[{"status":"failed","codeDesc":"x","startTime":"0001-01-01T00:00:00Z"},{"status":"failed","codeDesc":"y","startTime":"2024-03-01T10:00:00Z"}]}]}]}`)
	built, err := Build(input, SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Equal(t, "2024-03-01T10:00:00", built.Document["scan"].(map[string]any)["start_time"])
}

// --- Behaviours pinned after the end-to-end run of review #8's findings. ---

func rawDoc(results, extra string) []byte {
	return []byte(`{"generator":{"name":"g","version":"1"}` + extra + `,"baselines":[{"name":"b","requirements":[{"id":"R","impact":0.5,"tags":{},
"descriptions":[{"label":"default","data":"d"}],"sourceLocation":{"ref":"a.py","line":1},"results":` + results + `}]}]}`)
}

func scanOf(t *testing.T, input []byte) map[string]any {
	t.Helper()
	built, err := Build(input, SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	return built.Document["scan"].(map[string]any)
}

// 10:00:02.5 plus 2.4999999999s is 10:00:04.9999999999, which is second :04.
func TestScan_EndTruncatesAtTheSecondBoundary(t *testing.T) {
	scan := scanOf(t, rawDoc(`[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:02.5Z","runTime":2.4999999999}]`, ""))
	assert.Equal(t, "2024-03-01T10:00:04", scan["end_time"])
}

// RFC 3339 §5.6 allows a lowercase t and z.
func TestScan_LowercaseRFC3339IsATime(t *testing.T) {
	scan := scanOf(t, rawDoc(`[{"status":"failed","codeDesc":"x","startTime":"2024-03-01t10:00:00z"}]`, `,"timestamp":"2024-03-02T00:00:00Z"`))
	assert.Equal(t, "2024-03-01T10:00:00", scan["start_time"])
}

// A carried time that is not an RFC 3339 date-time is kept as carried, so the
// report fails GitLab's schema in both languages rather than being reinterpreted.
func TestOrigin_CarriedTimeMustBeRFC3339(t *testing.T) {
	for _, start := range []string{"2024-03-01", "2024-03-01T24:00:00Z", "2024-02-31T00:00:00Z", "March 1, 2024"} {
		doc := testhdf.Results(failed("R"))
		doc.Extensions = &hdf.Extensions{Passthrough: gitlabScan(SAST, start)}
		_, err := Export(marshal(t, doc), SAST, testConverter, "", Options{}, schemaFor(SAST))
		assert.ErrorContains(t, err, "start_time", start)
	}
}

// GitLab's zero time round-trips: the restore keeps it, whichever form the HDF
// decoder left it in. Only the scan span reads zero as "not recorded".
func TestOrigin_CarriedZeroTimeIsKept(t *testing.T) {
	for _, start := range []string{"0001-01-01T00:00:00", "0001-01-01T00:00:00Z"} {
		doc := testhdf.Results(failed("R"))
		doc.Extensions = &hdf.Extensions{Passthrough: gitlabScan(SAST, start)}
		assert.Equal(t, "0001-01-01T00:00:00", export(t, SAST, doc, Options{})["scan"].(map[string]any)["start_time"], start)
	}
}

// The scanner id is built from ASCII alone, so no Unicode case rule can make the
// two languages disagree: "İ" is not an ASCII letter and becomes a separator.
func TestSlug_ASCIIOnly(t *testing.T) {
	assert.Equal(t, "stanbul-scanner", slug("İstanbul Scanner"))
	assert.Equal(t, "a-b", slug("--a b!!"))
	assert.Equal(t, "my-tool", slug("my_tool"))
}

func TestPackages_NullEntryDoesNotStopTheList(t *testing.T) {
	input := []byte(`{"generator":{"name":"g","version":"1"},"baselines":[{"name":"b","requirements":[{"id":"R","impact":0.5,"tags":{},
"descriptions":[{"label":"default","data":"d"}],"sourceLocation":{"ref":"yarn.lock"},"affectedPackages":[null,{"purl":"pkg:npm/debug@1.0.5"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(input, &doc))
	req := doc["baselines"].([]any)[0].(map[string]any)["requirements"].([]any)[0].(map[string]any)
	assert.Equal(t, []pkg{{"debug", "1.0.5"}}, packages(req))
}

func TestLocations_DifferentEndLinesAreDifferentPlaces(t *testing.T) {
	carried := func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "a.py", "region": map[string]any{"startLine": 3, "endLine": 4}}},
			map[string]any{"location": map[string]any{"ref": "a.py", "region": map[string]any{"startLine": 3, "endLine": 9}}},
		}
	}
	assert.Len(t, vulns(t, export(t, SAST, testhdf.Results(failed("R", carried)), Options{})), 2)
}

// The span's start is the earliest start, even when that result ends later.
func TestScan_StartIsTheEarliestStart(t *testing.T) {
	scan := scanOf(t, rawDoc(`[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z","runTime":0},
{"status":"failed","codeDesc":"y","startTime":"2024-03-01T09:59:00Z","runTime":120}]`, ""))
	assert.Equal(t, "2024-03-01T09:59:00", scan["start_time"])
	assert.Equal(t, "2024-03-01T10:01:00", scan["end_time"])
}

func TestRFC3339_Grammar(t *testing.T) {
	accepted := map[string]string{
		"2024-03-01T10:00:00Z":            "2024-03-01T10:00:00Z",
		"2024-03-01t10:00:00z":            "2024-03-01T10:00:00Z",
		"2024-03-01T10:00:00.1234567891Z": "2024-03-01T10:00:00.123456789Z",
		"2024-03-01T10:00:00+23:59":       "2024-02-29T10:01:00Z",
		"2024-03-01T10:00:00-00:00":       "2024-03-01T10:00:00Z",
		"2024-02-29T10:00:00Z":            "2024-02-29T10:00:00Z",
		"0000-01-01T00:00:00Z":            "0000-01-01T00:00:00Z",
	}
	for in, want := range accepted {
		got, ok := rfc3339(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got.UTC().Format(time.RFC3339Nano), in)
	}
	for _, in := range []string{"", "2024-03-01", "2024-03-01T10:00:00", "2024-03-01 10:00:00Z", "2024-03-01T10:00:00+0000",
		"2024-03-01T10:00:00+24:00", "2024-03-01T10:00:00+23:60", "2023-02-29T10:00:00Z", "2024-04-31T10:00:00Z",
		"2024-03-01T23:59:60Z", "2024-03-01T24:00:00Z", "2024-13-01T00:00:00Z", "2024-00-01T00:00:00Z", "2024-03-00T00:00:00Z",
		"2024-03-32T00:00:00Z", "2024-03-01T10:60:00Z", "Fri, 01 Mar 2024 10:00:00 GMT", " 2024-03-01T10:00:00Z"} {
		_, ok := rfc3339(in)
		assert.False(t, ok, in)
	}
}

func TestRunDuration_TruncatesAndSaturates(t *testing.T) {
	assert.Equal(t, time.Duration(2499999999), runDuration(2.4999999999))
	assert.Equal(t, time.Duration(-1500000000), runDuration(-1.5))
	assert.Equal(t, time.Duration(math.MaxInt64), runDuration(1e300))
	assert.Equal(t, time.Duration(math.MinInt64), runDuration(-1e300))
	assert.Equal(t, time.Duration(0), runDuration(math.NaN()))
}

func withRefs(refs ...hdf.Reference) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) { r.Refs = refs }
}

// ADR-0027 Decision 4: one link per refs URL the schema admits, in order, no repeats.
func TestLinks_FromRefsTheSchemaAdmits(t *testing.T) {
	req := failed("R", withRefs(
		hdf.Reference{URL: ptr("https://example.com/a")},
		hdf.Reference{URL: ptr("ftp://example.com/b")},
		hdf.Reference{URL: ptr("https://example.com/a")},
		hdf.Reference{URL: ptr("mailto:security@example.com")},
		hdf.Reference{URL: ptr("https://\rexample.com/d")},
		hdf.Reference{URI: ptr("urn:example:c")},
	))
	v := vulns(t, export(t, SAST, testhdf.Results(req), Options{}))
	assert.Equal(t, []any{map[string]any{"url": "https://example.com/a"}, map[string]any{"url": "ftp://example.com/b"}}, v[0]["links"])
}

func TestLinks_OmittedWithNoURL(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", withRefs(hdf.Reference{URI: ptr("urn:example:c")}))), Options{}))
	assert.NotContains(t, v[0], "links")
}

// A GitLab-origin record keeps its own links, names included, over the refs.
func TestLinks_RestoredFromTheRecord(t *testing.T) {
	origin := `{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"},` +
		`"links":[{"name":"Advisory","url":"https://example.com/advisory"}]}`
	req := failed("R", record(origin), withRefs(hdf.Reference{URL: ptr("https://example.com/other")}))
	v := vulns(t, export(t, SAST, fromGitLab(SAST, req), Options{}))
	assert.Equal(t, []any{map[string]any{"name": "Advisory", "url": "https://example.com/advisory"}}, v[0]["links"])
}

// The link URL pattern is GitLab's, the same in every vendored schema.
func TestLinks_PatternIsEverySchemas(t *testing.T) {
	for _, kind := range []Kind{SAST, DependencyScanning} {
		for _, version := range Versions {
			var schema struct {
				Properties struct {
					Vulnerabilities struct {
						Items struct {
							Properties struct {
								Links struct {
									Items struct {
										Properties struct {
											URL struct {
												Pattern string `json:"pattern"`
											} `json:"url"`
										} `json:"properties"`
									} `json:"items"`
								} `json:"links"`
							} `json:"properties"`
						} `json:"items"`
					} `json:"vulnerabilities"`
				} `json:"properties"`
			}
			require.NoError(t, json.Unmarshal(mustSchema(t, kind, version), &schema))
			assert.Equal(t, linkPattern, schema.Properties.Vulnerabilities.Items.Properties.Links.Items.Properties.URL.Pattern, "%s %s", kind, version)
		}
	}
}

const flaggedOrigin = `{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"},` +
	`"flags":[{"type":"flagged-as-likely-false-positive","origin":"vet","description":"VET post-analyzer"}]}`

var vetFlag = map[string]any{"type": "flagged-as-likely-false-positive", "origin": "vet", "description": "VET post-analyzer"}

// A GitLab-origin record keeps its own flags.
func TestFlags_RestoredFromTheRecord(t *testing.T) {
	v := vulns(t, export(t, SAST, fromGitLab(SAST, failed("R", record(flaggedOrigin))), Options{}))
	assert.Equal(t, []any{vetFlag}, v[0]["flags"])
}

// An HDF false positive adds its flag after the record's, not over them.
func TestFlags_FalsePositiveAddsToTheRecordsFlags(t *testing.T) {
	fp := overridden("R", hdf.FalsePositive, ptr(hdf.NotApplicable), "the input is a constant")
	record(flaggedOrigin)(&fp)
	v := vulns(t, export(t, SAST, fromGitLab(SAST, fp), Options{}))
	assert.Equal(t, []any{vetFlag, map[string]any{
		"type": "flagged-as-likely-false-positive", "origin": "hdf", "description": "the input is a constant",
	}}, v[0]["flags"])
}

func fileOf(v map[string]any) any { return v["location"].(map[string]any)["file"] }

type repoPathCase struct {
	Name   string `json:"name"`
	Ref    string `json:"ref"`
	Root   string `json:"root"`
	File   string `json:"file"`
	Moved  bool   `json:"moved"`
	Reason string `json:"reason"`
}

func repoPathCases(t *testing.T) []repoPathCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "gitlab-repo-path-cases.json"))
	require.NoError(t, err)
	var table struct {
		Cases []repoPathCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)
	return table.Cases
}

// ADR-0027 Decision 2: each ref in the shared table becomes the repository path
// GitLab links, or is skipped for the reason the table gives.
func TestSAST_RepoPathCases(t *testing.T) {
	schema := mustSchema(t, SAST, DefaultVersion)
	for _, c := range repoPathCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			built, err := Build(marshal(t, testhdf.Results(failed("R", at(c.Ref, 1)))), SAST, testConverter, "", Options{ProjectRoot: c.Root}, schema)
			require.NoError(t, err)
			list := built.Document["vulnerabilities"].([]interface{})
			if c.Reason != "" {
				assert.Empty(t, list)
				assert.Equal(t, map[string]int{c.Reason: 1}, built.Skipped)
				return
			}
			require.Len(t, list, 1)
			assert.Equal(t, c.File, list[0].(map[string]interface{})["location"].(map[string]interface{})["file"])
			assert.Empty(t, built.Skipped)
			assert.Equal(t, map[bool]int{true: 1, false: 0}[c.Moved], built.Rerooted)
		})
	}
}

func TestSAST_RerootWarningNamesTheRoot(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(
		failed("IN", at("/builds/group/project/lib/db.py", 4)),
		failed("OUT", at("/opt/x.go", 6)),
		failed("WIN", at(`D:\src\App.cs`, 7)),
	)
	_ = export(t, SAST, doc, Options{ProjectRoot: "/builds/group/project/"})
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 finding(s) not under the project root /builds/group/project, written as repo-relative\n", logged.String())
}

func TestSAST_NoProjectRootWritesAbsolutePathsRepoRelative(t *testing.T) {
	logged := captureLog(t)
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", at("file:///home/runner/work/x/src/app.js", 1))), Options{}))
	assert.Equal(t, "home/runner/work/x/src/app.js", fileOf(v[0]))
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given\n", logged.String())
}

// Veracode joins paths with newlines (veracode-to-hdf's golden carries this ref).
func TestSAST_NewlineJoinedPathsAreOneFindingEach(t *testing.T) {
	v := vulns(t, export(t, SAST, testhdf.Results(failed("R", at("BlabController.java\nIgnoreCommand.java\nIgnoreCommand.java", 9))), Options{}))
	require.Len(t, v, 2)
	assert.Equal(t, "BlabController.java", fileOf(v[0]))
	assert.Equal(t, "IgnoreCommand.java", fileOf(v[1]))
	assert.NotEqual(t, v[0]["id"], v[1]["id"])
}

// Decision 2: an override that leaves the failure in place exports it at the
// effective impact, here a POAM that re-scores 0.3 (Low) to 0.95 (Critical).
func TestOverrides_StillFailingIsWrittenAtTheEffectiveImpact(t *testing.T) {
	poam := failed("POAM", testhdf.Impact(0.3), func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.Poam, Status: ptr(hdf.Failed), Impact: &hdf.ImpactOverride{Value: 0.95}, Reason: "fix scheduled",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	})
	v := vulns(t, export(t, SAST, testhdf.Results(poam), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "Critical", v[0]["severity"])
	assert.NotContains(t, v[0], "flags")
}

// Two ranges starting on one line are two findings, so they need two ids.
func TestSAST_EndLineIsPartOfTheID(t *testing.T) {
	two := failed("R", func(r *hdf.EvaluatedRequirement) {
		r.Results = []hdf.RequirementResult{
			{Status: hdf.Failed, CodeDesc: "a", StartTime: testhdf.DefaultStartTime},
			{Status: hdf.Failed, CodeDesc: "b", StartTime: testhdf.DefaultStartTime},
		}
		r.Tags["sarif-results"] = []any{
			map[string]any{"location": map[string]any{"ref": "src/a.go", "region": map[string]any{"startLine": 10, "endLine": 10}}},
			map[string]any{"location": map[string]any{"ref": "src/a.go", "region": map[string]any{"startLine": 10, "endLine": 14}}},
		}
	})
	v := vulns(t, export(t, SAST, testhdf.Results(two), Options{}))
	require.Len(t, v, 2)
	assert.NotEqual(t, v[0]["id"], v[1]["id"])
	one := testhdf.Results(failed("R", at("src/a.go", 10)))
	oldFormula := idPrefix + strings.Join([]string{one.Baselines[0].Name, "R", "src/a.go", "10"}, "\x00")
	assert.Equal(t, nameBasedUUID(oldFormula), vulns(t, export(t, SAST, one, Options{}))[0]["id"], "a location with no end line keeps the id it had")
}

// HDF admits an empty requirement id; its findings are skipped, not the report.
func TestSAST_EmptyRequirementIDIsSkippedAndCounted(t *testing.T) {
	logged := captureLog(t)
	v := vulns(t, export(t, SAST, testhdf.Results(failed("", at("src/a.go", 1)), failed("KEEP", at("src/b.go", 2))), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, "src/b.go", fileOf(v[0]))
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no requirement id\n", logged.String())
}

func TestClearedReason_EmptyTypeIsNamedAsAnOverride(t *testing.T) {
	assert.Equal(t, "an override in force", clearedReason(""))
	assert.Equal(t, "an attestation in force", clearedReason("attestation"))
	assert.Equal(t, "a waiver in force", clearedReason("waiver"))
}

// ownAt gives each failed result its own sourceLocation, in order; nil gives none.
func ownAt(locs ...*hdf.SourceLocation) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) {
		for i, loc := range locs {
			r.Results[i].SourceLocation = loc
		}
	}
}

func srcAt(ref string, line float64) *hdf.SourceLocation {
	return &hdf.SourceLocation{Ref: &ref, Line: &line}
}

func TestLocations_EachResultsOwnSourceLocationIsAFinding(t *testing.T) {
	logged := captureLog(t)
	r := failed("R", at("src/a.ts", 7), failedWith("m1", "m2", "m3"),
		ownAt(srcAt("src/a.ts", 7), srcAt("src/b.ts", 9), srcAt("src/c.ts", 11)))
	v := vulns(t, export(t, SAST, testhdf.Results(r), Options{}))
	require.Len(t, v, 3)
	for i, want := range []map[string]any{
		{"file": "src/a.ts", "start_line": 7.0}, {"file": "src/b.ts", "start_line": 9.0}, {"file": "src/c.ts", "start_line": 11.0},
	} {
		assert.Equal(t, want, v[i]["location"])
	}
	assert.Empty(t, logged.String())
}

func TestLocations_ResultsWithoutTheirOwnShareTheRequirementsOnce(t *testing.T) {
	logged := captureLog(t)
	r := failed("R", at("src/a.ts", 7), failedWith("m1", "m2", "m3"))
	built, err := Build(marshal(t, testhdf.Results(r)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Len(t, built.Document["vulnerabilities"], 1)
	assert.Equal(t, 2, built.Unlocated)
	assert.Empty(t, built.Skipped)

	export(t, SAST, testhdf.Results(r), Options{})
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed result(s) carry no location of their own"+
		" and were not written again at their requirement's location\n", logged.String())
}

func TestLocations_OnlyTheResultsWithoutTheirOwnAreCounted(t *testing.T) {
	r := failed("R", at("src/a.ts", 7), failedWith("m1", "m2", "m3", "m4"),
		ownAt(nil, srcAt("src/b.ts", 9), nil, srcAt("src/c.ts", 11)))
	built, err := Build(marshal(t, testhdf.Results(r)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	var files []any
	for _, raw := range built.Document["vulnerabilities"].([]any) {
		files = append(files, raw.(map[string]any)["location"].(map[string]any)["file"])
	}
	assert.Equal(t, []any{"src/a.ts", "src/b.ts", "src/c.ts"}, files)
	assert.Equal(t, 1, built.Unlocated)

	one := failed("ONE", at("src/a.ts", 7), failedWith("m1"))
	built, err = Build(marshal(t, testhdf.Results(one)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Zero(t, built.Unlocated, "a requirement with one failed result is unchanged")

	waived := overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")
	failedWith("m1", "m2")(&waived)
	built, err = Build(marshal(t, testhdf.Results(waived)), SAST, testConverter, "", Options{}, mustSchema(t, SAST, DefaultVersion))
	require.NoError(t, err)
	assert.Zero(t, built.Unlocated, "an omitted requirement's results are not counted twice")
}
