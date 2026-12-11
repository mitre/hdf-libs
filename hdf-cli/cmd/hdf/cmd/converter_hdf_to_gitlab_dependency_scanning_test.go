package cmd

import (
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

func TestHdfToGitLabDependencyScanningConverter_ConvertCommand(t *testing.T) {
	report, err := runGitLabExport(t, "--to", "gitlab-dependency-scanning")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"])
	assert.Equal(t, []any{}, report["dependency_files"], "15.0.7 requires the list; nothing carried it")
	vulns := report["vulnerabilities"].([]any)
	require.Len(t, vulns, 2)
	assert.Equal(t, map[string]any{
		"file":       "src/a.py",
		"dependency": map[string]any{"package": map[string]any{"name": "django"}, "version": "1.11"},
	}, vulns[0].(map[string]any)["location"])
	assert.Equal(t, "dependency_scanning", report["scan"].(map[string]any)["type"])

	report, err = runGitLabExport(t, "--to", "gitlab-dependency-scanning@15.1.4", "--baseline", "site-a")
	require.NoError(t, err)
	assert.NotContains(t, report, "dependency_files")
	assert.Len(t, report["vulnerabilities"], 1)
}
