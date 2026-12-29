package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHdfToGitLabContainerScanningConverter_IsRegistered(t *testing.T) {
	converter, err := GetConverter("hdf", "gitlab-container-scanning")
	require.NoError(t, err)
	assert.Equal(t, "HDF Results to GitLab Container Scanning", converter.Name())
	for _, ok := range []bool{
		func() bool { _, ok := converter.(OutputVersionSetter); return ok }(),
		func() bool { _, ok := converter.(BaselineSetter); return ok }(),
		func() bool { _, ok := converter.(HDFDetailsSetter); return ok }(),
	} {
		assert.True(t, ok)
	}
}

func convertersFixture(t *testing.T, path ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "..", "..", "hdf-converters", "converters"}, path...)...))
	require.NoError(t, err)
	return raw
}

// An image scan exports with the image and operating system of its
// containerImage component; a document with none writes nothing (ADR-0027 §2).
func TestHdfToGitLabContainerScanningConverter_ConvertCommand(t *testing.T) {
	grype := convertersFixture(t, "grype-to-hdf", "fixtures", "expected", "anchore_grype.json.hdf.json")
	report, err := runGitLabExportOf(t, grype, "--to", "gitlab-container-scanning@15.2.5")
	require.NoError(t, err)
	assert.Equal(t, "15.2.5", report["version"])
	assert.Equal(t, "container_scanning", report["scan"].(map[string]any)["type"])
	vulns := report["vulnerabilities"].([]any)
	require.Len(t, vulns, 89)
	assert.Equal(t, "alpine:3.11.3", vulns[0].(map[string]any)["location"].(map[string]any)["operating_system"])

	report, err = runGitLabExport(t, "--to", "gitlab-container-scanning")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"])
	assert.Equal(t, []any{}, report["vulnerabilities"], "no containerImage component names an image")

	_, err = runGitLabExportOf(t, grype, "--to", "gitlab-container-scanning@15.0.0")
	assert.ErrorContains(t, err, "supported: 15.0.7, 15.1.4, 15.2.5")
}

// GitLab's own Container Scanning report, read by gitlab-to-hdf, exports back
// with its scan restored.
func TestHdfToGitLabContainerScanningConverter_RestoresGitLabsReport(t *testing.T) {
	fromGitLab := convertersFixture(t, "gitlab-to-hdf", "fixtures", "expected", "gitlab-qa-container-scanning.hdf.json")
	report, err := runGitLabExportOf(t, fromGitLab, "--to", "gitlab-container-scanning", "--gitlab-hdf-details")
	require.NoError(t, err)
	assert.Len(t, report["vulnerabilities"], 8)
	assert.Equal(t, "gcs", report["scan"].(map[string]any)["analyzer"].(map[string]any)["id"])
	assert.Contains(t, report["vulnerabilities"].([]any)[0], "details")
}

func TestHdfToGitLabContainerScanningConverter_Help(t *testing.T) {
	long := buildConvertLong()
	assert.Contains(t, long, "--to gitlab-container-scanning")
	assert.Contains(t, long, "on the document's containerImage component (with several, the one whose")
	// Every skip reason the exporter counts is named.
	for _, reason := range []string{"no\n  image or no one image for its baseline", "no operating system",
		"no affected package", "a package with no version"} {
		assert.Contains(t, long, reason)
	}
	assert.Contains(t, NewConvertCmd().Flags().Lookup("gitlab-hdf-details").Usage, "gitlab-container-scanning")
}
