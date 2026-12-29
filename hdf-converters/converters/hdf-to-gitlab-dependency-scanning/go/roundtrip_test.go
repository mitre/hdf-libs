package hdftogitlabdependencyscanning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gitlabtohdf "github.com/mitre/hdf-libs/hdf-converters/v3/converters/gitlab-to-hdf/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// asJSON is a document as generic JSON, without the input checksum, which
// differs by construction: each reader run hashes a different report.
func asJSON(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(raw, &doc))
	for _, b := range doc["baselines"].([]any) {
		delete(b.(map[string]any), "resultsChecksum")
	}
	return doc
}

// GitLab's own report (gitlab-to-hdf's real fixture, ADR-0027 §10) read, exported
// and read again gives the same HDF, and exporting that gives the same report.
func TestRoundTrip_GitLabReportIsStable(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-qa-dependency-scanning.json"))
	require.NoError(t, err)

	first, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	firstJSON, err := json.Marshal(first)
	require.NoError(t, err)
	exported, err := ConvertHDFToGitLabDependencyScanning(firstJSON, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)

	second, err := gitlabtohdf.ConvertGitlabToHDF(exported, "1.0.0")
	require.NoError(t, err)
	require.Len(t, second.Baselines[0].Requirements, 4)
	assert.Equal(t, asJSON(t, first), asJSON(t, second))

	secondJSON, err := json.Marshal(second)
	require.NoError(t, err)
	again, err := ConvertHDFToGitLabDependencyScanning(secondJSON, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)
	assert.JSONEq(t, string(exported), string(again))
}

// Without --gitlab-hdf-details, GitLab's own report comes back with its
// remediations as GitLab wrote them, diff included (ADR-0027 §5).
func TestRoundTrip_RemediationsRestoredWithoutDetails(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-qa-dependency-scanning.json"))
	require.NoError(t, err)
	read, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	readJSON, err := json.Marshal(read)
	require.NoError(t, err)
	exported, err := ConvertHDFToGitLabDependencyScanning(readJSON, "1.0.0", gitlabreport.Options{})
	require.NoError(t, err)

	var source, back struct {
		Remediations json.RawMessage `json:"remediations"`
	}
	require.NoError(t, json.Unmarshal(report, &source))
	require.NoError(t, json.Unmarshal(exported, &back))
	require.NotEmpty(t, source.Remediations)
	assert.JSONEq(t, string(source.Remediations), string(back.Remediations))
}

// A real GitLab report's cvss_vectors leave as they came, vendor and order kept,
// less the forms the target version does not admit (CVSS 4.0 before 15.2.0).
func TestRoundTrip_KeepsEachCVSSVectorTheTargetVersionAdmits(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-dependency-scanning-sbom.json"))
	require.NoError(t, err)
	var in struct {
		Vulnerabilities []struct {
			ID          string `json:"id"`
			CVSSVectors []any  `json:"cvss_vectors"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(report, &in))
	first, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	hdfJSON, err := json.Marshal(first)
	require.NoError(t, err)

	for _, tc := range []struct {
		version string
		admits  func(vector string) bool
	}{
		{"15.0.7", func(v string) bool { return !strings.HasPrefix(v, "CVSS:4.0/") }},
		{"15.1.4", func(v string) bool { return !strings.HasPrefix(v, "CVSS:4.0/") }},
		{"15.2.5", func(string) bool { return true }},
	} {
		t.Run(tc.version, func(t *testing.T) {
			out, err := ConvertHDFToGitLabDependencyScanning(hdfJSON, "1.0.0", gitlabreport.Options{Version: tc.version})
			require.NoError(t, err)
			var got struct {
				Vulnerabilities []struct {
					ID          string `json:"id"`
					CVSSVectors []any  `json:"cvss_vectors"`
				} `json:"vulnerabilities"`
			}
			require.NoError(t, json.Unmarshal(out, &got))
			byID := map[string][]any{}
			for _, v := range got.Vulnerabilities {
				byID[v.ID] = v.CVSSVectors
			}
			require.Len(t, byID, len(in.Vulnerabilities))
			for _, v := range in.Vulnerabilities {
				var want []any
				for _, cv := range v.CVSSVectors {
					if tc.admits(cv.(map[string]any)["vector"].(string)) {
						want = append(want, cv)
					}
				}
				assert.Equal(t, want, byID[v.ID], v.ID)
			}
		})
	}
}
