package gitlab_to_hdf

import (
	"encoding/json"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitlab-qa-dependency-scanning.json names each finding's manifest in
// location.file: "package.json" for mixin-deep, "yarn.lock" for debug and
// saml2-js. jquery's "node_modules/webpack-dev-server/client/live.bundle.js"
// names no ecosystem, so it has no package to carry a location on.
func TestPackageLocations_ManifestFromLocationFile(t *testing.T) {
	result, err := ConvertGitlabToHDF(loadFixture(t, "input/gitlab-qa-dependency-scanning.json"), testVersion)
	require.NoError(t, err)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 4)
	want := []string{"package.json", "", "yarn.lock", "yarn.lock"}
	for i, req := range reqs {
		if want[i] == "" {
			assert.Empty(t, req.AffectedPackages, req.ID)
			continue
		}
		require.Len(t, req.AffectedPackages, 1, req.ID)
		assert.Equal(t, []hdf.PackageLocation{{Path: want[i], Context: hdf.SourceTree}}, req.AffectedPackages[0].Locations, req.ID)
	}
}

// No fixture has a Dependency Scanning finding with an empty location.file, so
// the case is debug's yarn.lock entry from gitlab-qa-dependency-scanning.json
// with its file emptied: no manifest names an ecosystem, so no package and no
// location with an empty path is written.
func TestPackageLocations_EmptyFileWritesNoLocation(t *testing.T) {
	var report map[string]any
	require.NoError(t, json.Unmarshal(loadFixture(t, "input/gitlab-qa-dependency-scanning.json"), &report))
	vulns := report["vulnerabilities"].([]any)
	debug := vulns[2].(map[string]any)
	require.Equal(t, "yarn.lock", debug["location"].(map[string]any)["file"])
	debug["location"].(map[string]any)["file"] = ""
	report["vulnerabilities"] = []any{debug}
	input, err := json.Marshal(report)
	require.NoError(t, err)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines[0].Requirements, 1)
	assert.Empty(t, result.Baselines[0].Requirements[0].AffectedPackages)
}
