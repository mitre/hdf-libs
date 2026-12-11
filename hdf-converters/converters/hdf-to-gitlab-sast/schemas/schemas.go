// Package schemas embeds the vendored GitLab SAST report schemas, so the
// exporter validates its output before writing it (ADR-0027).
package schemas

import "embed"

//go:embed sast-report-format-*.json
var files embed.FS

// ForVersion returns the schema for one supported version.
func ForVersion(version string) ([]byte, error) {
	return files.ReadFile("sast-report-format-" + version + ".json")
}
