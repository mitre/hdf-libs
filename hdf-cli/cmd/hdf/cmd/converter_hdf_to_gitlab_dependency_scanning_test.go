package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHdfToGitLabDependencyScanningConverter_IsRegistered(t *testing.T) {
	converter, err := GetConverter("hdf", "gitlab-dependency-scanning")
	require.NoError(t, err)
	assert.Equal(t, "HDF Results to GitLab Dependency Scanning", converter.Name())
	_, ok := converter.(OutputVersionSetter)
	assert.True(t, ok)
	_, ok = converter.(BaselineSetter)
	assert.True(t, ok)
	_, ok = converter.(ProjectRootSetter)
	assert.True(t, ok, "--project-root reaches it")
}

// A finding is written per package and per sourceTree location, its manifest;
// a GitLab-origin finding keeps its own location (ADR-0027 §2).
func TestHdfToGitLabDependencyScanningConverter_ConvertCommand(t *testing.T) {
	report, err := runGitLabExport(t, "--to", "gitlab-dependency-scanning")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"])
	assert.Equal(t, []any{}, report["dependency_files"], "15.0.7 requires the list; nothing carried it")
	assert.Equal(t, []any{}, report["vulnerabilities"], "no finding here names a package in the source tree")
	assert.Equal(t, "dependency_scanning", report["scan"].(map[string]any)["type"])

	fromGitLab, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "hdf-converters", "converters", "gitlab-to-hdf",
		"fixtures", "expected", "gitlab-qa-dependency-scanning.hdf.json"))
	require.NoError(t, err)
	report, err = runGitLabExportOf(t, fromGitLab, "--to", "gitlab-dependency-scanning@15.1.4")
	require.NoError(t, err)
	assert.NotContains(t, report, "dependency_files")
	assert.Len(t, report["vulnerabilities"], 4)
	assert.Equal(t, "gemnasium", report["scan"].(map[string]any)["analyzer"].(map[string]any)["id"], "the GitLab scan is restored")
}

// snyk-to-hdf's golden names package-lock.json; with --project-root a grype
// directory scan's /requirements.txt is not under the root, so it is written
// repo-relative.
func TestHdfToGitLabDependencyScanningConverter_SourceTreeManifests(t *testing.T) {
	converters := filepath.Join("..", "..", "..", "..", "hdf-converters", "converters")
	snyk, err := os.ReadFile(filepath.Join(converters, "snyk-to-hdf", "fixtures", "expected", "nodejs-goof-local.json.hdf.json"))
	require.NoError(t, err)
	firstFile := func(report map[string]any, n int) any {
		vulns, _ := report["vulnerabilities"].([]any)
		require.Len(t, vulns, n)
		return vulns[0].(map[string]any)["location"].(map[string]any)["file"]
	}
	report, err := runGitLabExportOf(t, snyk, "--to", "gitlab-dependency-scanning")
	require.NoError(t, err)
	assert.Equal(t, "package-lock.json", firstFile(report, 27))

	grype, err := os.ReadFile(filepath.Join(converters, "grype-to-hdf", "fixtures", "expected", "directory_scan.json.hdf.json"))
	require.NoError(t, err)
	report, err = runGitLabExportOf(t, grype, "--to", "gitlab-dependency-scanning", "--project-root", "/builds/g/p")
	require.NoError(t, err)
	assert.Equal(t, "requirements.txt", firstFile(report, 6))
}

func TestHdfToGitLabDependencyScanningConverter_HelpSaysSourceTreeOnly(t *testing.T) {
	long := buildConvertLong()
	assert.Contains(t, long, "--to gitlab-dependency-scanning writes one finding per affected package with a\n"+
		"  name and version and per sourceTree location of it, its manifest in the repository.")
	assert.Contains(t, long, "--to gitlab-sast, --to gitlab-codequality and --to gitlab-dependency-scanning")
	// Every skip reason the exporter counts is named.
	for _, reason := range []string{"with no affected package", "a package with no name or version",
		"a package with no\n  sourceTree location", "a location with no file or that is not a file"} {
		assert.Contains(t, long, reason)
	}
}
