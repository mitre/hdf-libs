package hdftogitlabdependencyscanning

import (
	"encoding/json"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConvert_WritesADependencyScanningReport(t *testing.T) {
	input := []byte(`{"generator":{"name":"test","version":"1"},"baselines":[{"name":"b","requirements":[{"id":"R",
"impact":0.9,"tags":{},"descriptions":[{"label":"default","data":"d"}],"sourceLocation":{"ref":"Gemfile.lock"},
"affectedPackages":[{"purl":"pkg:gem/rack@2.0.1"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`)
	out, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{Version: "15.2.5"})
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	assert.Equal(t, "15.2.5", report["version"])
	assert.Equal(t, "dependency_scanning", report["scan"].(map[string]any)["type"])
	vulns := report["vulnerabilities"].([]any)
	require.Len(t, vulns, 1)
	assert.Equal(t, "Critical", vulns[0].(map[string]any)["severity"])
	assert.Equal(t, map[string]any{"file": "Gemfile.lock", "dependency": map[string]any{"package": map[string]any{"name": "rack"}, "version": "2.0.1"}},
		vulns[0].(map[string]any)["location"])
}

func TestConvert_RejectsNonHDF(t *testing.T) {
	out, err := ConvertHDFToGitLabDependencyScanning([]byte(`{"vulnerabilities":[]}`), "1.0.0", gitlabreport.Options{})
	assert.Nil(t, out)
	assert.ErrorContains(t, err, "hdf-to-gitlab-dependency-scanning")
}
