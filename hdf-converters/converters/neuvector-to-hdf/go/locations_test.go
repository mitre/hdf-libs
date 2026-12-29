package neuvector

import (
	"encoding/json"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// neuvector-mitre-heimdall2.json reports CVE-2024-4068 on braces 3.0.2 twice, at
// "app/apps/backend/node_modules/braces/package.json" and
// "usr/lib/node_modules/nodemon/node_modules/braces/package.json", paths inside
// the image; the duplicate's location joins the first. CVE-2023-37920 on
// ca-certificates has an empty file_name.
func TestPackageLocations_FileNameIsInImage(t *testing.T) {
	doc, err := ConvertNeuVectorToHDF(loadFixture(t, "input/neuvector-mitre-heimdall2.json"), testVersion)
	require.NoError(t, err)
	var braces []string
	for _, req := range doc.Baselines[0].Requirements {
		require.Len(t, req.AffectedPackages, 1, req.ID)
		locs := req.AffectedPackages[0].Locations
		switch req.ID {
		case "CVE-2024-4068/braces/3.0.2":
			for _, loc := range locs {
				assert.Equal(t, hdf.PackageLocationContextContainerImage, loc.Context)
				assert.Nil(t, loc.LayerID)
				braces = append(braces, loc.Path)
			}
		case "CVE-2023-37920/ca-certificates/2023.2.60_v7.0.306-80.0.el8_8":
			assert.Nil(t, locs)
		}
	}
	assert.Equal(t, []string{
		"app/apps/backend/node_modules/braces/package.json",
		"usr/lib/node_modules/nodemon/node_modules/braces/package.json",
	}, braces)
}

// No fixture repeats an entry at the same file_name, so the case is built from
// neuvector-mitre-heimdall2.json's first braces entry, listed twice.
func TestPackageLocations_RepeatedFileNameOnce(t *testing.T) {
	scan, err := parseScan(loadFixture(t, "input/neuvector-mitre-heimdall2.json"))
	require.NoError(t, err)
	var braces NeuVectorVuln
	for _, v := range scan.Report.Vulnerabilities {
		if v.PackageName == "braces" {
			braces = v
			break
		}
	}
	scan.Report.Vulnerabilities = []NeuVectorVuln{braces, braces}
	input, err := json.Marshal(scan)
	require.NoError(t, err)
	doc, err := ConvertNeuVectorToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, doc.Baselines[0].Requirements, 1)
	assert.Equal(t, []hdf.PackageLocation{{Path: braces.FileName, Context: hdf.PackageLocationContextContainerImage}},
		doc.Baselines[0].Requirements[0].AffectedPackages[0].Locations)
}
