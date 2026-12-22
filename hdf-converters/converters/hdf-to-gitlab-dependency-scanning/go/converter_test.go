package hdftogitlabdependencyscanning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A document gitlab-to-hdf read from a Dependency Scanning report writes its
// findings back from their GitLab records.
func TestConvert_WritesADependencyScanningReport(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "expected", "gitlab-qa-dependency-scanning.hdf.json"))
	require.NoError(t, err)
	var doc struct {
		Baselines []struct {
			Requirements []struct {
				Results []struct {
					RawSourceRecord struct{ Content string } `json:"rawSourceRecord"`
				} `json:"results"`
			} `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(input, &doc))
	var first map[string]any
	require.NoError(t, json.Unmarshal([]byte(doc.Baselines[0].Requirements[0].Results[0].RawSourceRecord.Content), &first))

	out, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{Version: "15.2.5"})
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	assert.Equal(t, "15.2.5", report["version"])
	assert.Equal(t, "dependency_scanning", report["scan"].(map[string]any)["type"])
	vulns := report["vulnerabilities"].([]any)
	require.Len(t, vulns, 4)
	assert.Equal(t, first["id"], vulns[0].(map[string]any)["id"])
	assert.Equal(t, first["location"], vulns[0].(map[string]any)["location"])
}

func TestConvert_RejectsNonHDF(t *testing.T) {
	out, err := ConvertHDFToGitLabDependencyScanning([]byte(`{"vulnerabilities":[]}`), "1.0.0", gitlabreport.Options{})
	assert.Nil(t, out)
	assert.ErrorContains(t, err, "hdf-to-gitlab-dependency-scanning")
}

// snyk-to-hdf's nodejs-goof-local golden carries each package's displayTargetFile
// as a sourceTree location, so every finding names package-lock.json and its
// package. 15.2.5 so the report carries no dependency_files.
func TestConvert_WritesASourceTreeManifest(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "..", "snyk-to-hdf", "fixtures", "expected", "nodejs-goof-local.json.hdf.json"))
	require.NoError(t, err)
	out, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{Version: "15.2.5"})
	require.NoError(t, err)
	var report struct {
		Vulnerabilities []struct {
			Location struct {
				File       string `json:"file"`
				Dependency struct {
					Package struct{ Name string } `json:"package"`
					Version string                `json:"version"`
				} `json:"dependency"`
			} `json:"location"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(out, &report))
	require.NotEmpty(t, report.Vulnerabilities)
	for _, v := range report.Vulnerabilities {
		assert.Equal(t, "package-lock.json", v.Location.File)
		assert.NotEmpty(t, v.Location.Dependency.Package.Name)
		assert.NotEmpty(t, v.Location.Dependency.Version)
	}
}
