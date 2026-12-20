package shared

import (
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
)

func imageLoc(path string) hdf.PackageLocation {
	return hdf.PackageLocation{Path: path, Context: hdf.PackageLocationContextContainerImage}
}

func purlPackage(purl string, locations ...hdf.PackageLocation) hdf.AffectedPackage {
	return hdf.AffectedPackage{Purl: &purl, Locations: locations}
}

// A repeated package keeps its first place and gains the repeat's locations in
// order, each once; a new package is appended after.
func TestMergePackages_LocationsJoinInFirstSeenOrder(t *testing.T) {
	const apt, zlib = "pkg:deb/debian/apt@2.6.2", "pkg:deb/debian/zlib1g@1.2.13"
	status, copyright := imageLoc("/var/lib/dpkg/status"), imageLoc("/usr/share/doc/apt/copyright")
	list := imageLoc("/var/lib/dpkg/info/apt.list")
	a := []hdf.AffectedPackage{purlPackage(apt, status, copyright)}
	b := []hdf.AffectedPackage{purlPackage(zlib, status), purlPackage(apt, copyright, list)}

	want := []hdf.AffectedPackage{purlPackage(apt, status, copyright, list), purlPackage(zlib, status)}
	assert.Equal(t, want, mergePackages(a, b))
	assert.Equal(t, []hdf.AffectedPackage{purlPackage(apt, status, copyright)}, a, "the input is not modified")
	assert.Equal(t, a, mergePackages(a, nil))

	bare := []hdf.AffectedPackage{purlPackage(apt)}
	assert.Equal(t, []hdf.AffectedPackage{purlPackage(apt, copyright, list)}, mergePackages(bare, b[1:]))
}
