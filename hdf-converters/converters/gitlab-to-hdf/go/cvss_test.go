package gitlab_to_hdf

import (
	"encoding/json"
	"strings"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The version a GitLab cvss_vectors entry names: its CVSS: prefix, or 2.0 for
// the prefix-less form the schema admits only for CVSS 2.0.
func expectedCvssVersion(t *testing.T, vector string) hdf.Version {
	t.Helper()
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		return hdf.The40
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		return hdf.The31
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		return hdf.The30
	case !strings.HasPrefix(vector, "CVSS:"):
		return hdf.The20
	}
	t.Fatalf("vector form not in the fixture's set: %s", vector)
	return ""
}

func TestConvertGitlabToHDF_CarriesEveryCvssVector(t *testing.T) {
	input := loadFixture(t, "input/gitlab-dependency-scanning-sbom.json")
	var report struct {
		Vulnerabilities []struct {
			ID          string `json:"id"`
			Identifiers []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"identifiers"`
			CVSSVectors []struct {
				Vendor string `json:"vendor"`
				Vector string `json:"vector"`
			} `json:"cvss_vectors"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(input, &report))

	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, req := range result.Baselines[0].Requirements {
		byID[req.ID] = req
	}

	withVectors, without := 0, 0
	for _, v := range report.Vulnerabilities {
		req, ok := byID[v.ID]
		require.True(t, ok, "no requirement for %s", v.ID)
		if len(v.CVSSVectors) == 0 {
			without++
			assert.Empty(t, req.Cvss, "%s carries no cvss_vectors", v.ID)
			continue
		}
		withVectors++
		cve := ""
		for _, id := range v.Identifiers {
			if id.Type == "cve" {
				cve = id.Value
				break
			}
		}
		require.Len(t, req.Cvss, len(v.CVSSVectors), v.ID)
		for i, cv := range v.CVSSVectors {
			got := req.Cvss[i]
			require.NotNil(t, got.BaseVector, "%s cvss[%d]", v.ID, i)
			assert.Equal(t, cv.Vector, *got.BaseVector, "%s cvss[%d] keeps source order", v.ID, i)
			assert.Equal(t, expectedCvssVersion(t, cv.Vector), got.Version, "%s cvss[%d]", v.ID, i)
			assert.NotNil(t, got.BaseScore, "%s cvss[%d] scores from its vector", v.ID, i)
			if cve == "" {
				assert.Nil(t, got.Source, "%s has no CVE identifier", v.ID)
			} else if assert.NotNil(t, got.Source, "%s cvss[%d]", v.ID, i) {
				assert.Equal(t, cve, *got.Source, "%s cvss[%d] source is the CVE, not the vendor", v.ID, i)
			}
		}
	}
	require.Positive(t, withVectors)
	require.Positive(t, without)
}

func TestCvssFromVectors_KeepsAVectorThatDoesNotScore(t *testing.T) {
	got := cvssFromVectors([]GitLabCVSSVector{{Vendor: "NVD", Vector: "CVSS:3.1/AV:N"}}, "CVE-2018-1000656")
	require.Len(t, got, 1)
	require.NotNil(t, got[0].BaseVector)
	assert.Equal(t, "CVSS:3.1/AV:N", *got[0].BaseVector)
	assert.Nil(t, got[0].BaseScore)
	assert.Nil(t, got[0].BaseSeverity)
}
