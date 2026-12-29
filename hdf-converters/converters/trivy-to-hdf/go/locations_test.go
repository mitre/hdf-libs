package trivy

import (
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func requirement(t *testing.T, doc *hdf.HDFResults, id string) hdf.EvaluatedRequirement {
	t.Helper()
	for _, req := range doc.Baselines[0].Requirements {
		if req.ID == id {
			return req
		}
	}
	t.Fatalf("no requirement %s", id)
	return hdf.EvaluatedRequirement{}
}

// image-webgoat.json ("ArtifactType": "container_image"): the lang-pkgs jar
// finding CVE-2020-26217 reports "PkgPath":
// "home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar", a path inside the
// image; the os-pkgs finding CVE-2025-6965 reports no PkgPath.
func TestPackageLocations_PkgPathIsInImage(t *testing.T) {
	doc := convert(t, "image-webgoat.json")
	jar := requirement(t, doc, "Trivy/CVE-2020-26217")
	require.Len(t, jar.AffectedPackages, 1)
	assert.Equal(t, []hdf.PackageLocation{{
		Path:    "home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar",
		Context: hdf.PackageLocationContextContainerImage,
	}}, jar.AffectedPackages[0].Locations)

	osPkg := requirement(t, doc, "Trivy/CVE-2025-6965")
	require.Len(t, osPkg.AffectedPackages, 1)
	assert.Nil(t, osPkg.AffectedPackages[0].Locations)
}

// Only an image scan says a PkgPath is inside an image.
func TestPackageLocations_NotCarriedOutsideAnImage(t *testing.T) {
	path := "home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar"
	assert.Nil(t, packageLocations(path, "filesystem"))
	assert.Nil(t, packageLocations("", "container_image"))
}
