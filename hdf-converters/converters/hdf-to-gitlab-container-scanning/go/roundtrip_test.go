package hdftogitlabcontainerscanning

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
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-qa-container-scanning.json"))
	require.NoError(t, err)

	first, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	firstJSON, err := json.Marshal(first)
	require.NoError(t, err)
	exported, err := ConvertHDFToGitLabContainerScanning(firstJSON, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)

	second, err := gitlabtohdf.ConvertGitlabToHDF(exported, "1.0.0")
	require.NoError(t, err)
	require.Len(t, second.Baselines[0].Requirements, 8)
	assert.Equal(t, asJSON(t, first), asJSON(t, second))

	secondJSON, err := json.Marshal(second)
	require.NoError(t, err)
	again, err := ConvertHDFToGitLabContainerScanning(secondJSON, "1.0.0", gitlabreport.Options{HDFDetails: true})
	require.NoError(t, err)
	assert.JSONEq(t, string(exported), string(again))
}

// Without details["hdf"] the export still restores GitLab's own report: each
// vulnerability's id, location and severity, and the scan, from the records.
func TestRoundTrip_RestoresGitLabsReport(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-qa-container-scanning.json"))
	require.NoError(t, err)
	hdfDoc, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	hdfJSON, err := json.Marshal(hdfDoc)
	require.NoError(t, err)
	exported, err := ConvertHDFToGitLabContainerScanning(hdfJSON, "1.0.0", gitlabreport.Options{Version: "15.2.5"})
	require.NoError(t, err)

	var original, again struct {
		Scan            map[string]any   `json:"scan"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(report, &original))
	require.NoError(t, json.Unmarshal(exported, &again))
	assert.Equal(t, original.Scan, again.Scan)
	require.Len(t, again.Vulnerabilities, len(original.Vulnerabilities))
	for i, v := range original.Vulnerabilities {
		for _, key := range []string{"id", "identifiers", "links", "location", "severity"} {
			assert.Equal(t, v[key], again.Vulnerabilities[i][key], "%d %s", i, key)
		}
	}
}

// GitLab's current analyzer report (no name, "debian 11.7", details) comes back
// finding for finding, with no name, so GitLab titles each one as it did.
func TestRoundTrip_CurrentAnalyzerReport(t *testing.T) {
	report, err := os.ReadFile(filepath.Join("..", "..", "gitlab-to-hdf", "fixtures", "input", "gitlab-container-scanning-trivy-debian.json"))
	require.NoError(t, err)
	hdfDoc, err := gitlabtohdf.ConvertGitlabToHDF(report, "1.0.0")
	require.NoError(t, err)
	hdfJSON, err := json.Marshal(hdfDoc)
	require.NoError(t, err)

	var original struct {
		Scan            map[string]any   `json:"scan"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(report, &original))
	for _, version := range gitlabreport.Versions {
		exported, err := ConvertHDFToGitLabContainerScanning(hdfJSON, "1.0.0", gitlabreport.Options{Version: version})
		require.NoError(t, err)
		var again struct {
			Scan            map[string]any   `json:"scan"`
			Vulnerabilities []map[string]any `json:"vulnerabilities"`
		}
		require.NoError(t, json.Unmarshal(exported, &again))
		assert.Equal(t, original.Scan, again.Scan, version)
		require.Len(t, again.Vulnerabilities, len(original.Vulnerabilities), version)
		for i, v := range original.Vulnerabilities {
			for _, key := range []string{"id", "identifiers", "links", "location", "severity", "details"} {
				assert.Equal(t, v[key], again.Vulnerabilities[i][key], "%s %d %s", version, i, key)
			}
			assert.NotContains(t, again.Vulnerabilities[i], "name", "%s %d", version, i)
		}
	}
}
