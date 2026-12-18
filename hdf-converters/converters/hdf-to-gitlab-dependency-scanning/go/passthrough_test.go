package hdftogitlabdependencyscanning

import (
	"encoding/json"
	"testing"

	gitlabtohdf "github.com/mitre/hdf-libs/hdf-converters/v3/converters/gitlab-to-hdf/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A requirement naming two packages becomes two findings, and they restore the
// one requirement, which the reader's fidelity count agrees with (ADR-0027 §5).
func TestPassthrough_OneRequirementTwoPackages(t *testing.T) {
	input := []byte(`{"generator":{"name":"test","version":"1"},"tool":{"name":"Grype","version":"0.79.0"},
"baselines":[{"name":"grype","requirements":[{"id":"CVE-2021-23337","impact":0.7,"tags":{},
"descriptions":[{"label":"default","data":"lodash command injection"}],
"sourceLocation":{"ref":"package-lock.json"},
"affectedPackages":[{"name":"lodash","version":"4.17.20","ecosystem":"npm"},{"purl":"pkg:npm/lodash@4.17.15"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`)
	report, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)
	var parsed struct{ Vulnerabilities []any }
	require.NoError(t, json.Unmarshal(report, &parsed))
	require.Len(t, parsed.Vulnerabilities, 2)

	back, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	require.Len(t, back.Baselines[0].Requirements, 1)
	assert.Equal(t, "CVE-2021-23337", back.Baselines[0].Requirements[0].ID)
	assert.Len(t, back.Baselines[0].Requirements[0].AffectedPackages, 2)
	expected, _, err := gitlabtohdf.ExpectedRequirementCount(report)
	require.NoError(t, err)
	assert.Equal(t, 1, expected)
}
