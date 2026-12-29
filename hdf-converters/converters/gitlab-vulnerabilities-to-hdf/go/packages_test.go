package gitlab_vulnerabilities_to_hdf

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

// Each Dependency Scanning finding names its manifest and package, so the
// requirement carries that package where the exporters read it.
func TestDependencyScanningFixture_CarriesAffectedPackages(t *testing.T) {
	var env struct {
		Vulnerabilities []struct {
			UUID     string   `json:"uuid"`
			Location Location `json:"location"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(readInput(t, "dependency-scanning.json"), &env))
	require.Len(t, env.Vulnerabilities, 25)

	byID := map[string]hdf.EvaluatedRequirement{}
	for _, b := range convertFixture(t, "dependency-scanning.json").Baselines {
		for _, r := range b.Requirements {
			byID[r.ID] = r
		}
	}
	npm := hdf.Npm
	for _, v := range env.Vulnerabilities {
		name, version := v.Location.Dependency.Package.Name, v.Location.Dependency.Version
		want := []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &npm,
			Locations: []hdf.PackageLocation{{Path: "package-lock.json", Context: hdf.SourceTree}}}}
		assert.Equal(t, want, byID[v.UUID].AffectedPackages, v.UUID)
	}
}

func dependencyAt(file, name, version string) *Location {
	dep := &Dependency{Version: version}
	dep.Package.Name = name
	return &Location{Typename: "VulnerabilityLocationDependencyScanning", File: file, Dependency: dep}
}

// GitLab reports a dependency found without a manifest at ".", which names no
// ecosystem, so no package is written; anything but Dependency Scanning has none.
func TestAffectedPackages_OnlyANamedManifest(t *testing.T) {
	gem := hdf.Gem
	got := affectedPackages(&Vulnerability{ReportType: "DEPENDENCY_SCANNING", Location: dependencyAt("api/Gemfile.lock", "rack", "2.0.1")})
	assert.Equal(t, []hdf.AffectedPackage{{Name: str("rack"), Version: str("2.0.1"), Ecosystem: &gem,
		Locations: []hdf.PackageLocation{{Path: "api/Gemfile.lock", Context: hdf.SourceTree}}}}, got)

	assert.Nil(t, affectedPackages(&Vulnerability{ReportType: "DEPENDENCY_SCANNING", Location: dependencyAt(".", "idna", "3.13")}), "no manifest")
	assert.Nil(t, affectedPackages(&Vulnerability{ReportType: "DEPENDENCY_SCANNING", Location: dependencyAt("composer.lock", "x", "1")}), "no HDF ecosystem")
	assert.Nil(t, affectedPackages(&Vulnerability{ReportType: "DEPENDENCY_SCANNING", Location: dependencyAt("package-lock.json", "x", "")}), "no version")
	assert.Nil(t, affectedPackages(&Vulnerability{ReportType: "CONTAINER_SCANNING", Location: dependencyAt("package-lock.json", "x", "1")}), "not dependency scanning")
	assert.Nil(t, affectedPackages(&Vulnerability{ReportType: "DEPENDENCY_SCANNING"}), "no location")
}

func TestConvert_WarnsOnDependenciesWithNoManifest(t *testing.T) {
	assert.Equal(t, "", noManifestWarning(0))
	assert.Equal(t, "WARNING: gitlab-vulnerabilities-to-hdf: 2 dependency finding(s) name no manifest "+
		`(GitLab reported "."), so they carry no affectedPackages and cannot be exported as Dependency Scanning`,
		noManifestWarning(2))
}

// Each baseline records the GitLab report type its findings came from, so an
// exporter takes only the baseline of its own type.
func TestBaselines_RecordTheirGitLabReportType(t *testing.T) {
	cases := map[string]map[string]string{
		"triaged.json": {
			"GitLab Vulnerability Report: SAST":             "SAST",
			"GitLab Vulnerability Report: Secret Detection": "SECRET_DETECTION",
		},
		"dependency-scanning.json": {"GitLab Vulnerability Report: Dependency Scanning": "DEPENDENCY_SCANNING"},
	}
	for fixture, want := range cases {
		got := map[string]string{}
		for _, b := range convertFixture(t, fixture).Baselines {
			require.NotNil(t, b.Extensions, b.Name)
			block, ok := b.Extensions.Passthrough["gitlab"].(map[string]interface{})
			require.True(t, ok, b.Name)
			got[b.Name], _ = block["reportType"].(string)
		}
		assert.Equal(t, want, got, fixture)
	}
}
