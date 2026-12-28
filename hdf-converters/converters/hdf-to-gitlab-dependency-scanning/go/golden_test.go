package hdftogitlabdependencyscanning

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-dependency-scanning/schemas"
	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goldenCases are real HDF documents this repository's importers produced from
// real inputs (see fixtures/provenance.txt), read in place so no copy can drift.
var goldenCases = []struct {
	golden, input string
	findings      int
	skipped       map[string]int
}{
	{"gitlab-qa-dependency-scanning", "gitlab-to-hdf/fixtures/expected/gitlab-qa-dependency-scanning.hdf.json", 4, map[string]int{}},
	{"deptrack-fpf", "deptrack-to-hdf/fixtures/expected/fpf-default.json.hdf.json", 0, map[string]int{gitlabreport.SkipNotGitLabOrigin: 2}},
}

func TestGoldens(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.golden, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", c.input)))
			require.NoError(t, err)
			out, err := ConvertHDFToGitLabDependencyScanning(input, "1.0.0", gitlabreport.Options{})
			require.NoError(t, err)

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
			assert.Equal(t, string(want), string(out), "run with -update after an intended change")
		})
	}
}
