package convert

import (
	"encoding/json"
	"errors"
	"testing"
)

// unwritableInput fails one requirement that no GitLab report can carry: it has
// no file, no line and no package.
const unwritableInput = `{"generator":{"name":"t","version":"1"},"baselines":[{"name":"b","requirements":[
{"id":"R","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`

// Every GitLab exporter hands back the empty report it wrote together with an
// IncompleteOutput error, so the caller can write the report and still fail.
func TestGitLabWrappers_EmptyReportComesWithIncompleteOutput(t *testing.T) {
	for _, target := range []string{"gitlab-sast", "gitlab-dependency-scanning", "gitlab-container-scanning", "gitlab-codequality"} {
		t.Run(target, func(t *testing.T) {
			c, err := GetConverter("hdf", target)
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.Convert([]byte(unwritableInput))
			var incomplete IncompleteOutput
			if !errors.As(err, &incomplete) || !incomplete.IncompleteOutput() {
				t.Fatalf("error %v is not IncompleteOutput", err)
			}
			if !json.Valid(out) {
				t.Fatalf("output %q is not the report", out)
			}
		})
	}
}
