package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// triagedHDF is real gitlab-vulnerabilities-to-hdf output with two false
// positives, which --to gitlab-sast keeps and flags.
const triagedHDF = "../../../../hdf-converters/converters/gitlab-vulnerabilities-to-hdf/fixtures/expected/triaged.hdf.json"

// falsePositiveID is a failed requirement of triagedHDF with a false positive,
// exported whether or not that override is still in force.
const falsePositiveID = "7d15c752-ab8a-5710-9f9c-d4936f767c19"

// roundTripOverrides writes triagedHDF to GitLab SAST with details and reads it
// back with args. It returns the ids whose carried requirement has
// statusOverrides in the report, and the ids that still have them after reading.
func roundTripOverrides(t *testing.T, args ...string) (carried, kept []string) {
	t.Helper()
	dir := t.TempDir()
	report := filepath.Join(dir, "gl-sast-report.json")
	back := filepath.Join(dir, "back.hdf.json")
	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", "--to", "gitlab-sast", "--gitlab-hdf-details", triagedHDF, "-o", report})
	require.NoError(t, cmd.Execute())
	cmd = NewRootCmd()
	cmd.SetArgs(append([]string{"convert", "--from", "gitlab", report, "-o", back}, args...))
	require.NoError(t, cmd.Execute())

	type requirement struct {
		ID              string            `json:"id"`
		StatusOverrides []json.RawMessage `json:"statusOverrides"`
	}
	var sast struct {
		Vulnerabilities []struct {
			Details map[string]struct {
				Value string `json:"value"`
			} `json:"details"`
		} `json:"vulnerabilities"`
	}
	require.NoError(t, json.Unmarshal(readFile(t, report), &sast))
	for _, v := range sast.Vulnerabilities {
		entry, ok := v.Details["hdf"]
		if !ok {
			continue
		}
		var r requirement
		require.NoError(t, json.Unmarshal([]byte(entry.Value), &r))
		if len(r.StatusOverrides) > 0 {
			carried = append(carried, r.ID)
		}
	}
	var doc struct {
		Baselines []struct {
			Requirements []requirement `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(readFile(t, back), &doc))
	for _, b := range doc.Baselines {
		for _, r := range b.Requirements {
			if len(r.StatusOverrides) > 0 {
				kept = append(kept, r.ID)
			}
		}
	}
	return carried, kept
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)
	return b
}

func TestGitlabConverter_DropsReportOverridesUnlessTrusted(t *testing.T) {
	carried, kept := roundTripOverrides(t, "--trust-report-overrides")
	assert.Contains(t, carried, falsePositiveID, "the report carries the false positive's override")
	assert.ElementsMatch(t, carried, kept, "trusted, every override the report carries is kept")
	// The registry holds one converter instance; the next run does not ask.
	_, kept = roundTripOverrides(t)
	assert.Empty(t, kept, "by default a report's overrides are dropped")
}

func TestGitlabConverter_TrustReportOverridesOnlyForTheGitLabReader(t *testing.T) {
	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", "--to", "sarif", "--trust-report-overrides", triagedHDF, "-o", filepath.Join(t.TempDir(), "out.sarif")})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Equal(t, "--trust-report-overrides does not apply to --from hdf", err.Error())
}

func TestGitlabConverter_HelpSaysReportOverridesAreDropped(t *testing.T) {
	assert.Contains(t, buildConvertLong(),
		"--from gitlab drops the overrides (waivers, false positives and the like) of a\n"+
			"  requirement a report carries in details[\"hdf\"], because anyone can edit a report;\n"+
			"  --trust-report-overrides keeps them, for a pipeline reading back its own reports.")
}
