// Package gitlabpackage names the package a GitLab Dependency Scanning location
// is about, for the importers that read GitLab (ADR-0027). Mirrored by
// shared/typescript/gitlab-package.ts.
package gitlabpackage

import (
	_ "embed"
	"encoding/json"
	"path"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

//go:embed ecosystems.json
var ecosystemsJSON []byte

// Tables are ecosystems.json's two tables.
type Tables struct {
	PackageManagers map[string]hdf.Ecosystem `json:"packageManagers"`
	Manifests       map[string]hdf.Ecosystem `json:"manifests"`
}

var tables = func() Tables {
	var t Tables
	if err := json.Unmarshal(ecosystemsJSON, &t); err != nil {
		panic("gitlabpackage: ecosystems.json: " + err.Error())
	}
	return t
}()

// Ecosystems returns a copy of the tables, so a caller cannot change them.
func Ecosystems() Tables {
	out := Tables{PackageManagers: map[string]hdf.Ecosystem{}, Manifests: map[string]hdf.Ecosystem{}}
	for k, v := range tables.PackageManagers {
		out.PackageManagers[k] = v
	}
	for k, v := range tables.Manifests {
		out.Manifests[k] = v
	}
	return out
}

// Dependency is the affectedPackages entry for a package found in manifest
// file, or nil when the name, version or file is missing or the ecosystem
// cannot be named without guessing. packageManager is the report's
// dependency_files[].package_manager for file, empty when none is known.
func Dependency(name, version, file, packageManager string) []hdf.AffectedPackage {
	// An empty file is no manifest, and a location path must not be empty.
	if name == "" || version == "" || file == "" {
		return nil
	}
	eco, ok := tables.PackageManagers[packageManager]
	if !ok {
		eco, ok = tables.Manifests[path.Base(file)]
	}
	if !ok {
		return nil
	}
	// A Dependency Scanning location.file is the manifest, a repository path.
	locations := []hdf.PackageLocation{{Path: file, Context: hdf.SourceTree}}
	return []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &eco, Locations: locations}}
}
