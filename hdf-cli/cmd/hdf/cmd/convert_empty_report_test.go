package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unwritableFinding fails one requirement no GitLab report can carry: it names
// no file, no line and no package.
const unwritableFinding = `{"generator":{"name":"t","version":"1"},"baselines":[{"name":"b","requirements":[
{"id":"R","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`

// An empty GitLab report would read as clean, so with failed findings it could
// not write the command still writes it, then exits 3 and says why.
func TestConvert_EmptyGitLabReportIsWrittenAndExitsPartial(t *testing.T) {
	for _, target := range []string{"gitlab-sast", "gitlab-dependency-scanning", "gitlab-codequality"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "in.json"), filepath.Join(dir, "out.json")
			require.NoError(t, os.WriteFile(input, []byte(unwritableFinding), 0o600))

			cmd := NewRootCmd()
			cmd.SetArgs([]string{"convert", "--from", "hdf", input, "-o", output, "--to", target})
			err := cmd.Execute()
			code, report := ExitStatus(err)
			assert.Equal(t, exitPartial, code)
			assert.True(t, report, "the reason is printed")
			assert.ErrorContains(t, err, "hdf-to-"+target+": no finding was written, but 1 failed finding(s) that no override leaves out could not be written")

			written, readErr := os.ReadFile(filepath.Clean(output))
			require.NoError(t, readErr, "the report is written all the same")
			assert.True(t, json.Valid(written))
		})
	}
}
