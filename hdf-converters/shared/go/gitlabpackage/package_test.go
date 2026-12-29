package gitlabpackage

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// The table's values are decoded straight into hdf.Ecosystem in both languages,
// so each must be one the schema admits, and never generic (the owner's rule).
func TestEcosystemTable_EveryValueIsAnHDFEcosystem(t *testing.T) {
	e := Ecosystems()
	tables := map[string]map[string]hdf.Ecosystem{"packageManagers": e.PackageManagers, "manifests": e.Manifests}
	for table, entries := range tables {
		require.NotEmpty(t, entries, table)
		for key, eco := range entries {
			assert.NotEqual(t, hdf.Generic, eco, "%s[%q]", table, key)
			doc := `{"baselines":[{"name":"b","requirements":[{"id":"R","impact":0.5,"tags":{},` +
				`"descriptions":[{"label":"default","data":"d"}],"affectedPackages":[{"name":"p","version":"1","ecosystem":"` +
				string(eco) + `"}],"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`
			assert.True(t, hdfvalidators.ValidateResults([]byte(doc)).Valid, "%s[%q] = %q", table, key, eco)
		}
	}
}

func TestEcosystems_ReturnsACopy(t *testing.T) {
	Ecosystems().Manifests["package.json"] = hdf.Gem
	Ecosystems().PackageManagers["npm"] = hdf.Gem
	assert.Equal(t, hdf.Npm, Ecosystems().Manifests["package.json"])
	assert.Equal(t, hdf.Npm, Ecosystems().PackageManagers["npm"])
}

func TestDependency(t *testing.T) {
	npm, gem := hdf.Npm, hdf.Gem
	in := func(file string) []hdf.PackageLocation {
		return []hdf.PackageLocation{{Path: file, Context: hdf.SourceTree}}
	}
	name, version := "debug", "1.0.5"
	assert.Equal(t, []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &npm, Locations: in("web/yarn.lock")}},
		Dependency(name, version, "web/yarn.lock", "yarn"), "the package manager")
	assert.Equal(t, []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &gem, Locations: in("api/Gemfile.lock")}},
		Dependency(name, version, "api/Gemfile.lock", ""), "the manifest's name")
	assert.Equal(t, []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &gem, Locations: in("a/odd.txt")}},
		Dependency(name, version, "a/odd.txt", "bundler"), "the package manager wins over the name")
	assert.Nil(t, Dependency(name, version, "composer.lock", "composer"), "composer has no HDF ecosystem")
	assert.Nil(t, Dependency(name, version, ".", ""), "no manifest")
	assert.Nil(t, Dependency("", version, "yarn.lock", ""), "no name")
	assert.Nil(t, Dependency(name, "", "yarn.lock", ""), "no version")
	assert.Nil(t, Dependency(name, version, "", "yarn"), "no file")
}
