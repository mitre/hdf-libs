package gitlabreport

import (
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inTree(path string) hdf.PackageLocation {
	return hdf.PackageLocation{Path: path, Context: hdf.SourceTree}
}

func inImage(path string) hdf.PackageLocation {
	return hdf.PackageLocation{Path: path, Context: hdf.PackageLocationContextContainerImage}
}

func npmPackage(name, version string, locations ...hdf.PackageLocation) hdf.AffectedPackage {
	return hdf.AffectedPackage{Name: ptr(name), Version: ptr(version), Ecosystem: ptr(hdf.Npm), Locations: locations}
}

func dependencyOf(name, version string) map[string]any {
	return map[string]any{"package": map[string]any{"name": name}, "version": version}
}

func manifestAt(file, name, version string) map[string]any {
	return map[string]any{"file": file, "dependency": dependencyOf(name, version)}
}

// One finding per package and per sourceTree location, its path written as a
// repository path by SAST's rule; an in-image path is never a manifest.
func TestDependencyScanning_OneFindingPerSourceTreeLocation(t *testing.T) {
	const lodash, lodashVersion = "lodash", "4.17.4"
	req := failed("CVE-2019-10744", withPackages(npmPackage(lodash, lodashVersion,
		inTree("/builds/g/p/web/package-lock.json"), inImage("usr/lib/node_modules/lodash/package.json"), inTree("yarn.lock"),
	)))
	for _, version := range Versions {
		v := vulns(t, export(t, DependencyScanning, testhdf.Results(req), Options{Version: version, ProjectRoot: "/builds/g/p"}))
		require.Len(t, v, 2, version)
		assert.Equal(t, manifestAt("web/package-lock.json", lodash, lodashVersion), v[0]["location"])
		assert.Equal(t, manifestAt("yarn.lock", lodash, lodashVersion), v[1]["location"])
		assert.NotEqual(t, v[0]["id"], v[1]["id"], "the file is part of the id")
	}
}

// ADR-0027 §2: a requirement with an empty id gives no identifier, so its
// findings are skipped and counted, as for every target.
func TestDependencyScanning_EmptyRequirementIDIsSkippedAndCounted(t *testing.T) {
	logged := captureLog(t)
	doc := testhdf.Results(
		failed("", withPackages(npmPackage("lodash", "4.17.4", inTree("package-lock.json"), inTree("yarn.lock")))),
		failed("KEEP", withPackages(npmPackage("debug", "1.0.5", inTree("package-lock.json")))),
	)
	v := vulns(t, export(t, DependencyScanning, doc, Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, manifestAt("package-lock.json", "debug", "1.0.5"), v[0]["location"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with no requirement id\n", logged.String())
}

// The package is named as Container Scanning names it: a purl's namespace and
// name, else name and version.
func TestDependencyScanning_PackageFromPurl(t *testing.T) {
	req := failed("R", withPackages(hdf.AffectedPackage{Purl: ptr("pkg:npm/%40babel/traverse@7.22.5"), Locations: []hdf.PackageLocation{inTree("package-lock.json")}}))
	v := vulns(t, export(t, DependencyScanning, testhdf.Results(req), Options{}))
	require.Len(t, v, 1)
	assert.Equal(t, dependencyOf("@babel/traverse", "7.22.5"), locationOf(v[0])["dependency"])
}

// Each package that cannot be written is counted once, by reason; a location
// that names no file is counted by SAST's reasons.
func TestDependencyScanning_SkippedByReason(t *testing.T) {
	logged := captureLog(t)
	reqs := []hdf.EvaluatedRequirement{
		failed("IMAGE", withPackages(npmPackage("braces", "3.0.2", inImage("app/node_modules/braces/package.json")))),
		failed("NOLOCATION", withPackages(npmPackage("debug", "1.0.5"))),
		failed("NOPACKAGE"),
		failed("CPEONLY", withPackages(hdf.AffectedPackage{Cpe: ptr("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"), Locations: []hdf.PackageLocation{inTree("Dockerfile")}})),
		failed("URL", withPackages(npmPackage("qs", "6.5.2", inTree("https://example.com/package-lock.json")))),
	}
	built, err := Build(marshal(t, testhdf.Results(reqs...)), DependencyScanning, testConverter, "", Options{}, mustSchema(t, DependencyScanning, DefaultVersion))
	require.NoError(t, err)
	assert.Empty(t, built.Document["vulnerabilities"])
	assert.Equal(t, map[string]int{SkipNoSourceTreeLocation: 2, SkipNoPackage: 1, SkipNoPackageVersion: 1, SkipNotAFile: 1}, built.Skipped)

	_ = exportEmpty(t, DependencyScanning, testhdf.Results(reqs...), Options{})
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 5 failed finding(s) not written: 1 with a location that is not a file, "+
		"1 with a package with no name or version, 2 with a package with no sourceTree location, 1 with no affected package (as with a license finding)\n", logged.String())
}

// A package listed twice at one manifest is written once; an absolute path not
// under the project root is written as repo-relative and named in the warning.
func TestDependencyScanning_RepeatsOnceAndRerootedCounted(t *testing.T) {
	logged := captureLog(t)
	pkg := npmPackage("jinja2", "2.10", inTree("/requirements.txt"))
	req := failed("CVE-2019-10906", withPackages(pkg, pkg))
	built, err := Build(marshal(t, testhdf.Results(req)), DependencyScanning, testConverter, "", Options{}, mustSchema(t, DependencyScanning, DefaultVersion))
	require.NoError(t, err)
	assert.Len(t, built.Document["vulnerabilities"], 1)
	assert.Equal(t, 1, built.Rerooted)
	v := vulns(t, export(t, DependencyScanning, testhdf.Results(req), Options{}))
	assert.Equal(t, "requirements.txt", locationOf(v[0])["file"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given\n", logged.String())
}
