package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runCodeQualityExport runs `hdf convert --to gitlab-codequality` through cobra
// on gitlabExportInput and returns the written issues.
func runCodeQualityExport(t *testing.T, args ...string) ([]map[string]any, error) {
	t.Helper()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.json")
	outputPath := filepath.Join(dir, "gl-code-quality-report.json")
	require.NoError(t, os.WriteFile(inputPath, []byte(gitlabExportInput), 0o600))

	cmd := NewRootCmd()
	cmd.SetArgs(append([]string{"convert", "--from", "hdf", inputPath, "-o", outputPath}, args...))
	if err := cmd.Execute(); err != nil {
		return nil, err
	}
	written, err := os.ReadFile(filepath.Clean(outputPath))
	require.NoError(t, err)
	var issues []map[string]any
	require.NoError(t, json.Unmarshal(written, &issues))
	return issues, nil
}

func TestHdfToGitLabCodeQualityConverter_IsRegistered(t *testing.T) {
	converter, err := GetConverter("hdf", "gitlab-codequality")
	require.NoError(t, err)
	assert.Equal(t, "HDF Results to GitLab Code Quality", converter.Name())
	_, ok := converter.(BaselineSetter)
	assert.True(t, ok, "--baseline reaches the converter")
}

func TestConvert_HDFToGitLabCodeQuality(t *testing.T) {
	issues, err := runCodeQualityExport(t, "--to", "gitlab-codequality")
	require.NoError(t, err)
	require.Len(t, issues, 2, "every baseline by default")
	assert.Equal(t, "RULE-A", issues[0]["check_name"])
	assert.Equal(t, "critical", issues[0]["severity"], "impact 0.7 is High, one step down")
	assert.Equal(t, map[string]any{"path": "src/a.py", "lines": map[string]any{"begin": 3.0}}, issues[0]["location"])
	assert.Equal(t, "minor", issues[1]["severity"], "impact 0.3 is Low, one step down")
}

func TestConvert_HDFToGitLabCodeQuality_Baseline(t *testing.T) {
	issues, err := runCodeQualityExport(t, "--to", "gitlab-codequality", "--baseline", "site-b")
	require.NoError(t, err)
	require.Len(t, issues, 1)
	assert.Equal(t, "RULE-B", issues[0]["check_name"])

	_, err = runCodeQualityExport(t, "--to", "gitlab-codequality", "--baseline", "site-c")
	assert.ErrorContains(t, err, `no baseline named "site-c"; the document has: site-a, site-b`)
}

func TestConvert_HDFToGitLabCodeQuality_RefusesAVersion(t *testing.T) {
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.json")
	outputPath := filepath.Join(dir, "gl-code-quality-report.json")
	require.NoError(t, os.WriteFile(inputPath, []byte(gitlabExportInput), 0o600))

	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", inputPath, "--to", "gitlab-codequality@15.0.7", "-o", outputPath})
	assert.ErrorContains(t, cmd.Execute(), `GitLab Code Quality has no schema versions; drop "@15.0.7"`)
	assert.NoFileExists(t, outputPath, "a refused conversion writes nothing")
}

// ADR-0027 §2 for Code Quality: Checkov's "/main.tf" becomes the repository path
// GitLab links, with or without a project root.
func TestHdfToGitLabCodeQualityConverter_RepositoryPaths(t *testing.T) {
	t.Setenv("CI_PROJECT_DIR", "")
	input := "../../../../hdf-converters/converters/checkov-to-hdf/fixtures/expected/multi-framework.json.hdf.json"
	out := filepath.Join(t.TempDir(), "gl-code-quality-report.json")
	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", input, "--to", "gitlab-codequality", "--project-root", "/builds/g/p", "-o", out})
	require.NoError(t, cmd.Execute())
	raw, err := os.ReadFile(filepath.Clean(out))
	require.NoError(t, err)
	var issues []struct {
		Location struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}
	require.NoError(t, json.Unmarshal(raw, &issues))
	var places []string
	for _, i := range issues {
		places = append(places, fmt.Sprintf("%s:%d", i.Location.Path, i.Location.Lines.Begin))
	}
	assert.Equal(t, []string{"main.tf:26", "main.tf:51", "Dockerfile:22", "Dockerfile:1"}, places,
		"each failed resource at its own line")
}
