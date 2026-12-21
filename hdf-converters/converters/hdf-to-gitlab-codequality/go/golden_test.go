package hdftogitlabcodequality

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// goldenCases are real HDF documents this repository's importers produced from
// real inputs (see fixtures/provenance.txt), read in place so no copy can drift.
var goldenCases = []struct {
	golden, input string
	issues        int
	skipped       map[string]int
	unlocated     int
}{
	{"flawfinder-sarif", "sarif-to-hdf/fixtures/expected/sarif_input.sarif.hdf.json", 73, map[string]int{}, 0},
	{"gitlab-qa-sast", "gitlab-to-hdf/fixtures/expected/gitlab-qa-sast.hdf.json", 8, map[string]int{}, 0},
	{"hadolint-real", "hadolint-to-hdf/fixtures/expected/real.json.hdf.json", 3, map[string]int{}, 1},
	{"gitlab-qa-dependency-scanning", "gitlab-to-hdf/fixtures/expected/gitlab-qa-dependency-scanning.hdf.json", 0, map[string]int{gitlabreport.SkipNoLine: 4}, 0},
	{"nikto-web", "nikto-to-hdf/fixtures/expected/zero.webappsecurity.json.hdf.json", 0, map[string]int{gitlabreport.SkipNoFile: 14}, 0},
}

func TestGoldens(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.golden, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", c.input)))
			require.NoError(t, err)
			out, err := ConvertHDFToGitLabCodeQuality(input, gitlabreport.Options{})
			requireWritten(t, err, c.issues)

			built, err := gitlabreport.BuildCodeQuality(input, converterName, gitlabreport.Options{})
			require.NoError(t, err)
			assert.Len(t, built.Issues, c.issues)
			assert.Equal(t, c.skipped, built.Skipped)
			assert.Equal(t, c.unlocated, built.Unlocated)

			path := filepath.Join("..", "fixtures", "expected", c.golden+".gl-code-quality-report.json")
			if shared.UpdateSnapshots() {
				require.NoError(t, os.WriteFile(path, out, 0o600))
			}
			want, err := os.ReadFile(filepath.Clean(path))
			require.NoError(t, err)
			assert.Equal(t, string(want), string(out), "run with -update after an intended change")
		})
	}
}

// The goldens stay within GitLab's documented field table, which stands in for
// the schema GitLab does not publish (ADR-0027 §8).
func TestGoldens_MeetTheDocumentedFieldTable(t *testing.T) {
	for _, c := range goldenCases {
		raw, err := os.ReadFile(filepath.Clean(filepath.Join("..", "fixtures", "expected", c.golden+".gl-code-quality-report.json")))
		require.NoError(t, err)
		var issues []interface{}
		require.NoError(t, json.Unmarshal(raw, &issues), c.golden)
		assert.NoError(t, gitlabreport.CheckCodeQuality(issues), c.golden)
	}
}

// requireWritten expects an export with no issue to say its report is empty:
// every such golden skips failed places it could not write.
func requireWritten(t *testing.T, err error, issues int) {
	t.Helper()
	if issues > 0 {
		require.NoError(t, err)
		return
	}
	var empty *gitlabreport.EmptyReportError
	require.ErrorAs(t, err, &empty)
}
