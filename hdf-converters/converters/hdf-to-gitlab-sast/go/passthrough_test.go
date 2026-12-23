package hdftogitlabsast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gitlabtohdf "github.com/mitre/hdf-libs/hdf-converters/v3/converters/gitlab-to-hdf/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requirementsOf is a document's requirements as generic JSON.
func requirementsOf(t *testing.T, doc any) []any {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	var parsed struct {
		Baselines []struct {
			Requirements []any `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(raw, &parsed))
	var out []any
	for _, b := range parsed.Baselines {
		out = append(out, b.Requirements...)
	}
	return out
}

// HDF from a tool other than GitLab, with requirements found in several places,
// goes to a GitLab report and back to the same requirements (ADR-0027 §5), and
// the reader's fidelity count, which the CLI enforces, agrees with what it
// produced.
func TestPassthrough_NonGitLabHDFSurvivesTheTrip(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "..", "sarif-to-hdf", "fixtures", "expected", "sarif_input.sarif.hdf.json"))
	require.NoError(t, err)
	report, err := ConvertHDFToGitLabSAST(input, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)

	back, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	var original map[string]any
	require.NoError(t, json.Unmarshal(input, &original))
	assert.Equal(t, requirementsOf(t, original), requirementsOf(t, back), "73 findings restore the 21 requirements unchanged")

	expected, _, err := gitlabtohdf.ExpectedRequirementCount(report)
	require.NoError(t, err)
	assert.Equal(t, 21, expected)
	assert.Len(t, back.Baselines[0].Requirements, expected)
}
