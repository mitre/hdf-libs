package grype_to_hdf

import (
	"encoding/json"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func packageByPurl(t *testing.T, doc *hdf.HDFResults, reqID, purl string) hdf.AffectedPackage {
	t.Helper()
	for _, req := range doc.Baselines[0].Requirements {
		if req.ID != reqID {
			continue
		}
		for _, pkg := range req.AffectedPackages {
			if pkg.Purl != nil && *pkg.Purl == purl {
				return pkg
			}
		}
	}
	t.Fatalf("no package %s on %s", purl, reqID)
	return hdf.AffectedPackage{}
}

// directory_scan.json: "source": {"type": "directory"}, and every artifact
// reports "locations": [{"path": "/requirements.txt", ...}].
func TestPackageLocations_DirectoryScanIsSourceTree(t *testing.T) {
	doc, err := ConvertGrypeToHDF(loadFixture(t, "input/directory_scan.json"), testConverterVersion)
	require.NoError(t, err)
	want := []hdf.PackageLocation{{Path: "/requirements.txt", Context: hdf.SourceTree}}
	for _, req := range doc.Baselines[0].Requirements {
		require.NotEmpty(t, req.AffectedPackages, req.ID)
		for _, pkg := range req.AffectedPackages {
			assert.Equal(t, want, pkg.Locations, req.ID)
		}
	}
}

// amazon.json: "source": {"type": "image"}; matches[0] (ALAS-2024-2607) reports
// "locations": [{"path": "/var/lib/rpm/Packages", "layerID": "sha256:0044..."}].
func TestPackageLocations_ImageScanCarriesLayer(t *testing.T) {
	doc, err := ConvertGrypeToHDF(loadFixture(t, "input/amazon.json"), testConverterVersion)
	require.NoError(t, err)
	pkg := packageByPurl(t, doc, "Grype/ALAS-2024-2607",
		"pkg:rpm/amzn/ca-certificates@2023.2.64-1.amzn2.0.1?arch=noarch&upstream=ca-certificates-2023.2.64-1.amzn2.0.1.src.rpm&distro=amzn-2")
	layer := "sha256:0044b36762beca646f20eb6730e3575ec671a8857b39485f38ba0e715d375483"
	assert.Equal(t, []hdf.PackageLocation{{
		Path: "/var/lib/rpm/Packages", Context: hdf.PackageLocationContextContainerImage, LayerID: &layer,
	}}, pkg.Locations)
}

// debian-12.json: CVE-2011-3374's apt artifact reports eleven locations, the
// dpkg database first; every one is carried, in the scanner's order.
func TestPackageLocations_EveryLocationInOrder(t *testing.T) {
	doc, err := ConvertGrypeToHDF(loadFixture(t, "input/debian-12.json"), testConverterVersion)
	require.NoError(t, err)
	pkg := packageByPurl(t, doc, "Grype/CVE-2011-3374", "pkg:deb/debian/apt@2.6.2?arch=amd64&distro=debian-12.15")
	require.Len(t, pkg.Locations, 11)
	assert.Equal(t, "/var/lib/dpkg/status", pkg.Locations[0].Path)
	assert.Equal(t, "/var/lib/dpkg/info/apt.triggers", pkg.Locations[10].Path)
	for _, loc := range pkg.Locations {
		assert.Equal(t, hdf.PackageLocationContextContainerImage, loc.Context)
		assert.NotNil(t, loc.LayerID)
	}
}

// Only "directory" and "image" say what a path is relative to; any other source
// type, and a location with no path, is not carried.
func TestPackageLocations_OtherSourcesNotCarried(t *testing.T) {
	report, err := parseInput(loadFixture(t, "input/directory_scan.json"))
	require.NoError(t, err)
	match := report.Matches[0]
	for _, sourceType := range []string{"file", ""} {
		pkgs := buildAffectedPackages(match, sourceType)
		require.Len(t, pkgs, 1)
		assert.Nil(t, pkgs[0].Locations, sourceType)
	}

	pathless := match
	pathless.Artifact.Locations = []GrypeLocation{{LayerID: "sha256:00"}}
	assert.Nil(t, buildAffectedPackages(pathless, "image")[0].Locations)
}

// No fixture reports one package twice for one CVE, so the case is built from
// debian-12.json: CVE-2011-3374's apt match again, at libgnutls30's locations.
func TestPackageLocations_RollUpMergesLocations(t *testing.T) {
	var report map[string]any
	require.NoError(t, json.Unmarshal(loadFixture(t, "input/debian-12.json"), &report))
	matches := report["matches"].([]any)
	var apt, other map[string]any
	for _, raw := range matches {
		m := raw.(map[string]any)
		name := artifactOf(m)["name"]
		vuln := m["vulnerability"].(map[string]any)
		if apt == nil && vuln["id"] == "CVE-2011-3374" && name == "apt" {
			apt = m
		} else if other == nil && name == "libgnutls30" {
			other = m
		}
	}
	require.NotNil(t, apt)
	require.NotNil(t, other)
	var again map[string]any
	b, err := json.Marshal(apt)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &again))
	artifactOf(again)[locationsKey] = artifactOf(other)[locationsKey]
	report["matches"] = append(matches, again)
	input, err := json.Marshal(report)
	require.NoError(t, err)

	want := wantMergedLocations(apt, other)
	doc, err := ConvertGrypeToHDF(input, testConverterVersion)
	require.NoError(t, err)
	pkg := packageByPurl(t, doc, "Grype/CVE-2011-3374", "pkg:deb/debian/apt@2.6.2?arch=amd64&distro=debian-12.15")
	assert.Equal(t, want, pkg.Locations)
	assert.Greater(t, len(want), 11, "the second entry's own locations are kept")
	assert.Less(t, len(want), 14, "a location both entries report is written once")
}

// wantMergedLocations is the first match's locations, then the second's not
// already listed, read straight from the source.
func wantMergedLocations(matches ...map[string]any) []hdf.PackageLocation {
	var out []hdf.PackageLocation
	seen := map[string]bool{}
	for _, m := range matches {
		for _, raw := range artifactOf(m)[locationsKey].([]any) {
			loc := raw.(map[string]any)
			path, layer := loc["path"].(string), loc["layerID"].(string)
			if seen[path+"\x00"+layer] {
				continue
			}
			seen[path+"\x00"+layer] = true
			out = append(out, hdf.PackageLocation{Path: path, Context: hdf.PackageLocationContextContainerImage, LayerID: &layer})
		}
	}
	return out
}

const locationsKey = "locations"

func artifactOf(match map[string]any) map[string]any {
	return match["artifact"].(map[string]any)
}
