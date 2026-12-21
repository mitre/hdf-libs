package hdftogitlabdependencyscanning

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-dependency-scanning/schemas"
	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goldenCases are real HDF documents this repository's importers produced from
// real inputs (see fixtures/provenance.txt), read in place so no copy can drift.
// unscanned marks an input whose source records no scan time: its importer
// synthesizes startTime and its golden masks it, so the scan times are masked here.
var goldenCases = []struct {
	golden, input string
	findings      int
	skipped       map[string]int
	unscanned     bool
}{
	{"gitlab-qa-dependency-scanning", "gitlab-to-hdf/fixtures/expected/gitlab-qa-dependency-scanning.hdf.json", 4, map[string]int{}, false},
	{"deptrack-fpf", "deptrack-to-hdf/fixtures/expected/fpf-default.json.hdf.json", 0,
		map[string]int{gitlabreport.SkipNoSourceTreeLocation: 2}, false},
	{"snyk-nodejs-goof-local", "snyk-to-hdf/fixtures/expected/nodejs-goof-local.json.hdf.json", 27, map[string]int{}, true},
	{"grype-directory-scan", "grype-to-hdf/fixtures/expected/directory_scan.json.hdf.json", 6, map[string]int{}, false},
	{"neuvector-mitre-heimdall2", "neuvector-to-hdf/fixtures/expected/neuvector-mitre-heimdall2.json.hdf.json", 0,
		map[string]int{gitlabreport.SkipNoSourceTreeLocation: 104}, true},
}

var scanTime = regexp.MustCompile(`"(start|end)_time": "[^"]*"`)

func maskScanTimes(b []byte, unscanned bool) string {
	if !unscanned {
		return string(b)
	}
	return scanTime.ReplaceAllString(string(b), `"${1}_time": "masked"`)
}

func TestGoldens(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.golden, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", c.input)))
			require.NoError(t, err)
			out, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{})
			requireWritten(t, err, c.findings)

			raw, err := schemas.ForVersion(gitlabreport.DefaultVersion)
			require.NoError(t, err)
			built, err := gitlabreport.Build(input, gitlabreport.DependencyScanning, converterName, "1.0.0", gitlabreport.Options{}, raw)
			require.NoError(t, err)
			assert.Len(t, built.Document["vulnerabilities"], c.findings)
			assert.Equal(t, c.skipped, built.Skipped)

			path := filepath.Join("..", "fixtures", "expected", c.golden+".gl-dependency-scanning-report.json")
			if shared.UpdateSnapshots() {
				require.NoError(t, os.WriteFile(path, out, 0o600))
			}
			want, err := os.ReadFile(filepath.Clean(path))
			require.NoError(t, err)
			assert.Equal(t, maskScanTimes(want, c.unscanned), maskScanTimes(out, c.unscanned), "run with -update after an intended change")
		})
	}
}

// requireWritten expects an export with no finding to say its report is empty:
// every such golden skips failed findings it could not write.
func requireWritten(t *testing.T, err error, findings int) {
	t.Helper()
	if findings > 0 {
		require.NoError(t, err)
		return
	}
	var empty *gitlabreport.EmptyReportError
	require.ErrorAs(t, err, &empty)
}
