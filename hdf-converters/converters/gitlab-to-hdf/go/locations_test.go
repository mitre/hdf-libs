package gitlab_to_hdf

import (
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
