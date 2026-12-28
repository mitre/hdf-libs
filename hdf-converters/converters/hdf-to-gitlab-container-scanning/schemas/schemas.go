// Package schemas embeds the vendored GitLab Container Scanning report schemas, so the
// exporter validates its output before writing it (ADR-0027).
package schemas

import "embed"

//go:embed container-scanning-report-format-*.json
var files embed.FS

// ForVersion returns the schema for one supported version.
func ForVersion(version string) ([]byte, error) {
	return files.ReadFile("container-scanning-report-format-" + version + ".json")
}
