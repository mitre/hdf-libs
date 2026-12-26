// Package schemas embeds the vendored GitLab Dependency Scanning report schemas, so the
// exporter validates its output before writing it (ADR-0027).
package schemas

import "embed"

//go:embed dependency-scanning-report-format-*.json
var files embed.FS

// ForVersion returns the schema for one supported version.
func ForVersion(version string) ([]byte, error) {
	return files.ReadFile("dependency-scanning-report-format-" + version + ".json")
}
