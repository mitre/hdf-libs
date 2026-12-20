package hdftogitlabcontainerscanning

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readConverterFixture(t *testing.T, path ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, path...)...))
	require.NoError(t, err)
	return raw
}

func vulnerabilities(t *testing.T, out []byte) []map[string]any {
	t.Helper()
	var report struct {
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(out, &report))
	return report.Vulnerabilities
}

// The grype alpine golden has one containerImage, alpine 3.11.3: every finding
// names that image and operating system, and the package GitLab can name.
func TestConvert_ImageAndOperatingSystemFromTheOnlyContainerImage(t *testing.T) {
	input := readConverterFixture(t, "grype-to-hdf", "fixtures", "expected", "anchore_grype.json.hdf.json")
	out, err := ConvertHDFToGitLabContainerScanning(input, "1.0.0", gitlabreport.Options{})
	require.NoError(t, err)
	vulns := vulnerabilities(t, out)
	require.NotEmpty(t, vulns)
	const image = "golang@sha256:3f8e3ad3e7c128d29ac3004ac8314967c5ddbfa5bfa7caa59b0de493fc01686a"
	for _, v := range vulns {
		loc := v["location"].(map[string]any)
		assert.Equal(t, image, loc["image"])
		assert.Equal(t, "alpine:3.11.3", loc["operating_system"])
	}
	// Grype/CVE-2021-36159's package is pkg:apk/alpine/apk-tools@2.10.4-r3.
	assert.Equal(t, map[string]any{"package": map[string]any{"name": "alpine/apk-tools"}, "version": "2.10.4-r3"},
		vulns[0]["location"].(map[string]any)["dependency"])
}

func TestConvert_RejectsNonHDFAndUnsupportedVersions(t *testing.T) {
	out, err := ConvertHDFToGitLabContainerScanning([]byte(`{"vulnerabilities":[]}`), "1.0.0", gitlabreport.Options{})
	assert.Nil(t, out)
	assert.ErrorContains(t, err, "hdf-to-gitlab-container-scanning")
	input := readConverterFixture(t, "grype-to-hdf", "fixtures", "expected", "anchore_grype.json.hdf.json")
	_, err = ConvertHDFToGitLabContainerScanning(input, "1.0.0", gitlabreport.Options{Version: "15.0.0"})
	assert.ErrorContains(t, err, "supported: 15.0.7, 15.1.4, 15.2.5")
	for _, version := range gitlabreport.Versions {
		out, err := ConvertHDFToGitLabContainerScanning(input, "1.0.0", gitlabreport.Options{Version: version})
		require.NoError(t, err, version)
		var report struct{ Version string }
		require.NoError(t, json.Unmarshal(out, &report))
		assert.Equal(t, version, report.Version)
	}
}

// The NeuVector rhel golden: the image's operating system is rhel:8.10, and a
// package with no purl is named by its name and version.
func TestConvert_NeuVectorImageAndPackage(t *testing.T) {
	input := readConverterFixture(t, "neuvector-to-hdf", "fixtures", "expected", "neuvector-mitre-heimdall2.json.hdf.json")
	out, err := ConvertHDFToGitLabContainerScanning(input, "1.0.0", gitlabreport.Options{})
	require.NoError(t, err)
	loc := vulnerabilities(t, out)[0]["location"].(map[string]any)
	assert.Equal(t, "https://registry.hub.docker.com/mitre/heimdall2:latest", loc["image"])
	assert.Equal(t, "rhel:8.10", loc["operating_system"])
	assert.Equal(t, map[string]any{"package": map[string]any{"name": "ca-certificates"}, "version": "2023.2.60_v7.0.306-80.0.el8_8"}, loc["dependency"])
}
