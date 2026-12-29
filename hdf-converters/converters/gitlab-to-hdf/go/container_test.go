package gitlab_to_hdf

import (
	"os"
	"path/filepath"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const premadeImage = "registry.gitlab.com/gitlab-org/security-products/dast/webgoat-8.0@sha256:" +
	"bc09fe2e0721dfaeee79364115aeedf2174cce0947b9ae5fe7c33312ee019a4e"

// GitLab's premade Container Scanning report names one image, on debian:9: the
// document's component is that image, with its operating system.
func TestContainerScanning_ImageComponentFromTheLocations(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "fixtures", "input", "gitlab-qa-container-scanning.json"))
	require.NoError(t, err)
	result, err := ConvertGitlabToHDF(input, "1.0.0")
	require.NoError(t, err)
	require.Len(t, result.Components, 1)
	c := result.Components[0]
	assert.Equal(t, premadeImage, c.Name)
	assert.Equal(t, hdf.TargetTypeContainerImage, c.Type)
	assert.Equal(t, "debian", *c.OSName)
	assert.Equal(t, "9", *c.OSVersion)
}

func containerReport(locations ...string) []byte {
	vulns := ""
	for i, loc := range locations {
		if i > 0 {
			vulns += ","
		}
		vulns += `{"id":"v` + string(rune('0'+i)) + `","identifiers":[{"type":"cve","name":"C","value":"C"}],"location":` + loc + `}`
	}
	return []byte(`{"version":"15.0.0","scan":{"type":"container_scanning","scanner":{"id":"trivy","name":"Trivy","version":"1"}},` +
		`"vulnerabilities":[` + vulns + `]}`)
}

// One component per image in the order the report first names it; the
// operating system only when it is one name:version, or name and version split
// at the first space as GitLab's current analyzer writes it, for every finding on it.
func TestContainerScanning_ImagesAndOperatingSystems(t *testing.T) {
	result, err := ConvertGitlabToHDF(containerReport(
		`{"image":"a","operating_system":"alpine:3.20"}`,
		`{"image":"b","operating_system":"debian:12"}`,
		`{"image":"a","operating_system":"alpine:3.20"}`,
		`{"image":"b","operating_system":"debian:11"}`,
		`{"image":"c","operating_system":"debian"}`,
		`{"image":"d","operating_system":"x:y:z"}`,
		`{"image":"e"}`,
		`{"operating_system":"debian:9"}`,
		`{"image":"f","operating_system":"debian 11.7"}`,
		`{"image":"g","operating_system":"amazon 2 (Karoo)"}`,
		`{"image":"h","operating_system":"debian "}`,
	), "1.0.0")
	require.NoError(t, err)
	type component struct{ name, osName, osVersion string }
	var got []component
	for _, c := range result.Components {
		assert.Equal(t, hdf.TargetTypeContainerImage, c.Type)
		got = append(got, component{c.Name, deref(c.OSName), deref(c.OSVersion)})
	}
	assert.Equal(t, []component{{"a", "alpine", "3.20"}, {"b", "", ""}, {"c", "", ""}, {"d", "", ""}, {"e", "", ""},
		{"f", "debian", "11.7"}, {"g", "amazon", "2 (Karoo)"}, {"h", "", ""}}, got)
}

// A Container Scanning report that names no image keeps the scanner's component.
func TestContainerScanning_NoImageKeepsTheScannerComponent(t *testing.T) {
	result, err := ConvertGitlabToHDF(containerReport(), "1.0.0")
	require.NoError(t, err)
	require.Len(t, result.Components, 1)
	assert.Equal(t, "Trivy", result.Components[0].Name)
	assert.Equal(t, hdf.TargetTypeContainerImage, result.Components[0].Type)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// GitLab's current analyzer writes the operating system as "debian 11.7".
func TestContainerScanning_CurrentAnalyzerOperatingSystem(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "fixtures", "input", "gitlab-container-scanning-trivy-debian.json"))
	require.NoError(t, err)
	result, err := ConvertGitlabToHDF(input, "1.0.0")
	require.NoError(t, err)
	require.Len(t, result.Components, 1)
	assert.Equal(t, "debian", deref(result.Components[0].OSName))
	assert.Equal(t, "11.7", deref(result.Components[0].OSVersion))
}
