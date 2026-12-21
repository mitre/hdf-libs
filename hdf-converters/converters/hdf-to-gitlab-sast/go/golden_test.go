package hdftogitlabsast

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-sast/schemas"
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
	{"flawfinder-sarif", "sarif-to-hdf/fixtures/expected/sarif_input.sarif.hdf.json", 73, map[string]int{}},
	{"nikto-web", "nikto-to-hdf/fixtures/expected/zero.webappsecurity.json.hdf.json", 0, map[string]int{gitlabreport.SkipNoFile: 14}},
	{"gitlab-qa-sast", "gitlab-to-hdf/fixtures/expected/gitlab-qa-sast.hdf.json", 8, map[string]int{}},
}

func TestGoldens(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.golden, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", c.input)))
			require.NoError(t, err)
			out, err := ConvertHDFToGitLabSAST(input, "1.0.0", gitlabreport.Options{})
			requireWritten(t, err, c.findings)

			raw, err := schemas.ForVersion(gitlabreport.DefaultVersion)
			require.NoError(t, err)
			built, err := gitlabreport.Build(input, gitlabreport.SAST, converterName, "1.0.0", gitlabreport.Options{}, raw)
			require.NoError(t, err)
			assert.Len(t, built.Document["vulnerabilities"], c.findings)
			assert.Equal(t, c.skipped, built.Skipped)

			path := filepath.Join("..", "fixtures", "expected", c.golden+".gl-sast-report.json")
			if shared.UpdateSnapshots() {
				require.NoError(t, os.WriteFile(path, out, 0o600))
			}
			want, err := os.ReadFile(filepath.Clean(path))
			require.NoError(t, err)
			assert.Equal(t, string(want), string(out), "run with -update after an intended change")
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
