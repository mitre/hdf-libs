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
}

// Only findings gitlab-to-hdf read from a Dependency Scanning report are written:
// nothing else names the manifest (ADR-0027 §2).
func TestHdfToGitLabDependencyScanningConverter_ConvertCommand(t *testing.T) {
	report, err := runGitLabExport(t, "--to", "gitlab-dependency-scanning")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"])
	assert.Equal(t, []any{}, report["dependency_files"], "15.0.7 requires the list; nothing carried it")
	assert.Equal(t, []any{}, report["vulnerabilities"], "no finding here came from GitLab")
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

func TestHdfToGitLabDependencyScanningConverter_HelpSaysGitLabOriginOnly(t *testing.T) {
	assert.Contains(t, buildConvertLong(),
		"--to gitlab-dependency-scanning writes only the findings gitlab-to-hdf read from a\n  GitLab Dependency Scanning report")
}
