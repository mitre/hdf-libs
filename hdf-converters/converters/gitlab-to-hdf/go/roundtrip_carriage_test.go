package gitlab_to_hdf

import (
	"bytes"
	"encoding/json"
	"log"
	"strings"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The carriage ADR-0027 §5 adds so a GitLab report survives a trip through HDF:
// affectedPackages, the report's scan and dependency_files, and details["hdf"].

func dependencyReport(dependencyFiles string, vulns ...string) []byte {
	report := `{"version":"15.0.7","scan":{"type":"dependency_scanning","status":"success",` +
		`"start_time":"2020-01-02T03:04:05","end_time":"2020-01-02T03:05:05",` +
		`"scanner":{"id":"gemnasium","name":"gemnasium","version":"3.10.7","vendor":{"name":"GitLab"}},` +
		`"analyzer":{"id":"gemnasium","name":"gemnasium","version":"3.10.7","vendor":{"name":"GitLab"}}},`
	if dependencyFiles != "" {
		report += `"dependency_files":` + dependencyFiles + `,`
	}
	list := "["
	for i, v := range vulns {
		if i > 0 {
			list += ","
		}
		list += v
	}
	return []byte(report + `"vulnerabilities":` + list + `]}`)
}

func dependencyVuln(id, file, pkg, version string) string {
	return `{"id":"` + id + `","severity":"High","identifiers":[{"type":"cve","name":"CVE-1","value":"CVE-1"}],` +
		`"location":{"file":"` + file + `","dependency":{"package":{"name":"` + pkg + `"},"version":"` + version + `"}}}`
}

func TestAffectedPackages_EcosystemFromPackageManagerThenManifest(t *testing.T) {
	input := dependencyReport(`[{"path":"web/yarn.lock","package_manager":"yarn","dependencies":[]},{"path":"composer.lock","package_manager":"composer","dependencies":[]}]`,
		dependencyVuln("a", "web/yarn.lock", "debug", "1.0.5"),
		dependencyVuln("b", "api/Gemfile.lock", "rack", "2.0.1"),
		dependencyVuln("c", "composer.lock", "symfony/http", "4.0"),
		dependencyVuln("d", "node_modules/x/live.bundle.js", "jquery", "3.3.1"),
	)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 4)
	npm, gem := hdf.Npm, hdf.Gem
	in := func(file string) []hdf.PackageLocation {
		return []hdf.PackageLocation{{Path: file, Context: hdf.SourceTree}}
	}
	assert.Equal(t, []hdf.AffectedPackage{{Name: ptr("debug"), Version: ptr("1.0.5"), Ecosystem: &npm, Locations: in("web/yarn.lock")}},
		reqs[0].AffectedPackages, "the report's package manager")
	assert.Equal(t, []hdf.AffectedPackage{{Name: ptr("rack"), Version: ptr("2.0.1"), Ecosystem: &gem, Locations: in("api/Gemfile.lock")}},
		reqs[1].AffectedPackages, "the manifest's name")
	assert.Empty(t, reqs[2].AffectedPackages, "composer has no HDF ecosystem")
	assert.Empty(t, reqs[3].AffectedPackages, "a bundled file names no ecosystem, and none is guessed")
}

// The table's values are decoded straight into hdf.Ecosystem in both languages,
// so each must be one the schema admits, and never generic (the owner's rule).
func TestEcosystemTable_EveryValueIsAnHDFEcosystem(t *testing.T) {
	tables := map[string]map[string]hdf.Ecosystem{"packageManagers": ecosystems.PackageManagers, "manifests": ecosystems.Manifests}
	for table, entries := range tables {
		require.NotEmpty(t, entries, table)
		for key, eco := range entries {
			assert.NotEqual(t, hdf.Generic, eco, "%s[%q]", table, key)
			doc := `{"baselines":[{"name":"b","requirements":[{"id":"R","impact":0.5,"tags":{},` +
				`"descriptions":[{"label":"default","data":"d"}],"affectedPackages":[{"name":"p","version":"1","ecosystem":"` +
				string(eco) + `"}],"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`
			assert.True(t, hdfvalidators.ValidateResults([]byte(doc)).Valid, "%s[%q] = %q", table, key, eco)
		}
	}
}

func TestPassthrough_CarriesScanAndDependencyFiles(t *testing.T) {
	input := dependencyReport(`[{"path":"yarn.lock","package_manager":"yarn","dependencies":[{"package":{"name":"debug"},"version":"1.0.5"}]}]`,
		dependencyVuln("a", "yarn.lock", "debug", "1.0.5"))
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotNil(t, result.Extensions)
	carried, ok := result.Extensions.Passthrough["gitlab"].(map[string]any)
	require.True(t, ok)
	scan := carried["scan"].(map[string]any)
	assert.Equal(t, "2020-01-02T03:04:05", scan["start_time"], "carried as GitLab wrote it")
	assert.Equal(t, map[string]any{"name": "GitLab"}, scan["scanner"].(map[string]any)["vendor"])
	assert.Equal(t, []any{map[string]any{"path": "yarn.lock", "package_manager": "yarn",
		"dependencies": []any{map[string]any{"package": map[string]any{"name": "debug"}, "version": "1.0.5"}}}}, carried["dependency_files"])
}

// GitLab's premade report's remediations, diff included, are carried as read:
// HDF holds no patch, so the exporter can only restore them (ADR-0027 §5).
func TestPassthrough_CarriesRemediationsVerbatim(t *testing.T) {
	input := loadFixture(t, "input/gitlab-qa-dependency-scanning.json")
	var source struct {
		Remediations []any `json:"remediations"`
	}
	require.NoError(t, json.Unmarshal(input, &source))
	require.Len(t, source.Remediations, 1)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	carried := result.Extensions.Passthrough["gitlab"].(map[string]any)
	assert.Equal(t, source.Remediations, carried["remediations"])
}

func TestPassthrough_NoRemediationsWhenTheReportHasNone(t *testing.T) {
	result, err := ConvertGitlabToHDF(dependencyReport("", dependencyVuln("a", "yarn.lock", "debug", "1.0.5")), testVersion)
	require.NoError(t, err)
	assert.NotContains(t, result.Extensions.Passthrough["gitlab"], "remediations")
}

func TestPassthrough_AbsentWithoutAScan(t *testing.T) {
	result, err := ConvertGitlabToHDF([]byte(`{"vulnerabilities":[]}`), testVersion)
	require.NoError(t, err)
	assert.Nil(t, result.Extensions)
}

func carriedVuln(id, requirement string) string {
	value, _ := json.Marshal(requirement)
	return `{"id":"` + id + `","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],` +
		`"location":{"file":"a.py","start_line":3},` +
		`"details":{"hdf":{"name":"HDF requirement","type":"code","lang":"json","value":` + string(value) + `}}}`
}

const carriedRequirementJSON = `{"id":"RULE-1","title":"Original title","impact":0.95,"tags":{"nist":["SI-10"]},` +
	`"descriptions":[{"label":"default","data":"what HDF said"}],` +
	`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}`

func TestDetails_RestoresTheCarriedRequirementOnce(t *testing.T) {
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` +
		carriedVuln("v1", carriedRequirementJSON) + `,` + carriedVuln("v2", carriedRequirementJSON) + `]}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 1, "two findings of one requirement restore it once")
	assert.Equal(t, "RULE-1", reqs[0].ID)
	assert.Equal(t, "Original title", *reqs[0].Title)
	assert.InDelta(t, 0.95, reqs[0].Impact, 1e-9)
	assert.Equal(t, map[string]any{"nist": []any{"SI-10"}}, reqs[0].Tags)
}

func TestDetails_InvalidRequirementIsIgnoredWithAWarning(t *testing.T) {
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })

	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` +
		carriedVuln("v1", `{"id":"RULE-1","impact":"high"}`) + `,` + carriedVuln("v2", `not json`) + `]}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 2)
	assert.Equal(t, "v1", reqs[0].ID, "mapped from the report instead")
	assert.Equal(t, "WARNING: gitlab-to-hdf: vulnerability \"v1\" carries a details[\"hdf\"] requirement that is not valid HDF; mapped from the report instead\n"+
		"WARNING: gitlab-to-hdf: vulnerability \"v2\" carries a details[\"hdf\"] requirement that is not valid HDF; mapped from the report instead\n", buf.String())
}

func ptr[T any](v T) *T { return &v }

// The fidelity count is what the conversion produces: a requirement several
// findings carry counts once, and an invalid carried one counts per finding,
// because each is then mapped from the report.
func TestExpectedRequirementCount_CountsACarriedRequirementOnce(t *testing.T) {
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` +
		carriedVuln("v1", carriedRequirementJSON) + `,` + carriedVuln("v2", carriedRequirementJSON) + `,` +
		carriedVuln("v3", `not json`) + `,` + carriedVuln("v4", `not json`) + `]}`)
	count, _, err := ExpectedRequirementCount(input)
	require.NoError(t, err)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	assert.Equal(t, 3, count)
	assert.Len(t, result.Baselines[0].Requirements, count)
}

// followingVuln is a later finding of a requirement, as hdf-to-gitlab-* writes it
// with --gitlab-hdf-details: no details, the requirement id as primary identifier.
func followingVuln(id, requirementID string) string {
	return `{"id":"` + id + `","severity":"Low","identifiers":[{"type":"hdf_requirement","name":"` + requirementID + `","value":"` + requirementID + `"}],` +
		`"location":{"file":"b.py","start_line":7}}`
}

func TestDetails_LaterFindingsAttachByPrimaryIdentifier(t *testing.T) {
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` +
		followingVuln("v0", "RULE-1") + `,` +
		carriedVuln("v1", carriedRequirementJSON) + `,` +
		followingVuln("v2", "RULE-1") + `,` +
		followingVuln("v3", "OTHER") + `]}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	ids := make([]string, 0, len(reqs))
	for _, r := range reqs {
		ids = append(ids, r.ID)
	}
	assert.Equal(t, []string{"v0", "RULE-1", "v3"}, ids,
		"v2 belongs to the RULE-1 restored before it; v0 precedes it and v3 names another requirement, so both are mapped from the report")
	count, _, err := ExpectedRequirementCount(input)
	require.NoError(t, err)
	assert.Equal(t, 3, count, "the fidelity count follows the same rule")
}

// overriddenRequirementJSON carries every override field the reader drops.
const overriddenRequirementJSON = `{"id":"RULE-2","impact":0.7,"tags":{},"descriptions":[{"label":"default","data":"d"}],` +
	`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}],` +
	`"statusOverrides":[{"type":"waiver","status":"passed","reason":"accepted","appliedAt":"2024-03-01T10:00:00Z",` +
	`"expiresAt":"2099-12-31T00:00:00Z","appliedBy":{"type":"simple","identifier":"someone"}}],` +
	`"disposition":"waiver","effectiveStatus":"passed","effectiveImpact":0.7}`

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func TestDetails_OverridesAreDroppedWithOneWarning(t *testing.T) {
	buf := captureLog(t)
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` + carriedVuln("v1", overriddenRequirementJSON) + `,` +
		carriedVuln("v2", strings.Replace(overriddenRequirementJSON, "RULE-2", "RULE-3", 1)) + `,` +
		carriedVuln("v3", carriedRequirementJSON) + `]}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 3)
	for _, r := range reqs[:2] {
		assert.Empty(t, r.StatusOverrides, r.ID)
		assert.Nil(t, r.Disposition, r.ID)
		assert.Nil(t, r.EffectiveStatus, r.ID)
		assert.Nil(t, r.EffectiveImpact, r.ID)
	}
	assert.InDelta(t, 0.7, reqs[0].Impact, 1e-9, "the rest of the requirement is restored")
	assert.Equal(t, "WARNING: gitlab-to-hdf: dropped statusOverrides, disposition, effectiveStatus, effectiveImpact from 2 "+
		"requirement(s) carried in details[\"hdf\"]: a report is untrusted, and an override belongs in an HDF amendments "+
		"document; --trust-report-overrides keeps them\n", buf.String())
}

func TestDetails_OnlyTheOverrideFieldsPresentAreNamed(t *testing.T) {
	buf := captureLog(t)
	only := `{"id":"RULE-4","impact":0.7,"tags":{},"descriptions":[{"label":"default","data":"d"}],"effectiveImpact":0.2,` +
		`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}`
	_, err := ConvertGitlabToHDF([]byte(`{"scan":{"type":"sast"},"vulnerabilities":[`+carriedVuln("v1", only)+`]}`), testVersion)
	require.NoError(t, err)
	assert.Contains(t, buf.String(), "dropped effectiveImpact from 1 requirement(s)")
}

func TestDetails_NoWarningWhenNothingIsDropped(t *testing.T) {
	buf := captureLog(t)
	_, err := ConvertGitlabToHDF([]byte(`{"scan":{"type":"sast"},"vulnerabilities":[`+carriedVuln("v1", carriedRequirementJSON)+`]}`), testVersion)
	require.NoError(t, err)
	assert.Empty(t, buf.String())
}

func TestDetails_TrustReportOverridesKeepsThem(t *testing.T) {
	buf := captureLog(t)
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` + carriedVuln("v1", overriddenRequirementJSON) + `]}`)
	result, err := ConvertGitlabToHDFWithOptions(input, testVersion, Options{TrustReportOverrides: true})
	require.NoError(t, err)
	r := result.Baselines[0].Requirements[0]
	require.Len(t, r.StatusOverrides, 1)
	assert.Equal(t, "accepted", r.StatusOverrides[0].Reason)
	assert.Equal(t, hdf.OverrideTypeWaiver, *r.Disposition)
	assert.Equal(t, hdf.Passed, *r.EffectiveStatus)
	assert.InDelta(t, 0.7, *r.EffectiveImpact, 1e-9)
	assert.Empty(t, buf.String())
}

// riskAdjustedRequirementJSON carries an impact-only override (it may set no status).
const riskAdjustedRequirementJSON = `{"id":"RULE-6","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],` +
	`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}],` +
	`"statusOverrides":[{"type":"riskAdjustment","impact":{"value":0.3},"reason":"re-rated","appliedAt":"2024-03-01T10:00:00Z",` +
	`"expiresAt":"2099-12-31T00:00:00Z","appliedBy":{"type":"simple","identifier":"someone"}}],` +
	`"disposition":"riskAdjustment","effectiveStatus":"failed","effectiveImpact":0.3}`

func TestDetails_AnImpactOnlyOverrideIsDroppedAndTheScannerImpactKept(t *testing.T) {
	buf := captureLog(t)
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` + carriedVuln("v1", riskAdjustedRequirementJSON) + `]}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	r := result.Baselines[0].Requirements[0]
	assert.Equal(t, "RULE-6", r.ID)
	assert.Empty(t, r.StatusOverrides)
	assert.Nil(t, r.Disposition)
	assert.Nil(t, r.EffectiveStatus)
	assert.Nil(t, r.EffectiveImpact)
	assert.InDelta(t, 0.5, r.Impact, 1e-9, "the scanner's impact, not the override's")
	assert.Contains(t, buf.String(), "dropped statusOverrides, disposition, effectiveStatus, effectiveImpact from 1 requirement(s)")
}

func TestDetails_TrustReportOverridesKeepsAnImpactOnlyOverride(t *testing.T) {
	input := []byte(`{"scan":{"type":"sast"},"vulnerabilities":[` + carriedVuln("v1", riskAdjustedRequirementJSON) + `]}`)
	result, err := ConvertGitlabToHDFWithOptions(input, testVersion, Options{TrustReportOverrides: true})
	require.NoError(t, err)
	r := result.Baselines[0].Requirements[0]
	require.Len(t, r.StatusOverrides, 1)
	require.NotNil(t, r.StatusOverrides[0].Impact)
	assert.InDelta(t, 0.3, r.StatusOverrides[0].Impact.Value, 1e-9)
	assert.Nil(t, r.StatusOverrides[0].Status)
	assert.InDelta(t, 0.3, *r.EffectiveImpact, 1e-9)
	assert.InDelta(t, 0.5, r.Impact, 1e-9)
}

// The schema has no impactOverrides: an impact override is statusOverrides[].impact,
// and Evaluated_Requirement is closed, so such a requirement is not valid HDF.
func TestDetails_AnImpactOverridesKeyIsNotValidHDF(t *testing.T) {
	buf := captureLog(t)
	bad := `{"id":"RULE-5","impact":0.7,"tags":{},"descriptions":[{"label":"default","data":"d"}],"impactOverrides":[],` +
		`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}`
	result, err := ConvertGitlabToHDF([]byte(`{"scan":{"type":"sast"},"vulnerabilities":[`+carriedVuln("v1", bad)+`]}`), testVersion)
	require.NoError(t, err)
	assert.Equal(t, "v1", result.Baselines[0].Requirements[0].ID, "mapped from the report instead")
	assert.Contains(t, buf.String(), "not valid HDF")
}
