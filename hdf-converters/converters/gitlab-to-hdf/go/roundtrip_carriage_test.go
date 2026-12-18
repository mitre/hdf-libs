package gitlab_to_hdf

import (
	"bytes"
	"encoding/json"
	"log"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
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
	assert.Equal(t, []hdf.AffectedPackage{{Name: ptr("debug"), Version: ptr("1.0.5"), Ecosystem: &npm}}, reqs[0].AffectedPackages, "the report's package manager")
	assert.Equal(t, []hdf.AffectedPackage{{Name: ptr("rack"), Version: ptr("2.0.1"), Ecosystem: &gem}}, reqs[1].AffectedPackages, "the manifest's name")
	assert.Empty(t, reqs[2].AffectedPackages, "composer has no HDF ecosystem")
	assert.Empty(t, reqs[3].AffectedPackages, "a bundled file names no ecosystem, and none is guessed")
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
