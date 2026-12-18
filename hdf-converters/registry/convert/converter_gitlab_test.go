package convert

import (
	"encoding/json"
	"strconv"
	"testing"
)

// gitlabCarriedOverride is a GitLab report whose one finding carries, in
// details["hdf"], a requirement with a waiver.
var gitlabCarriedOverride = `{"scan":{"type":"sast"},"vulnerabilities":[{"id":"v1","severity":"Low",` +
	`"identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py","start_line":3},` +
	`"details":{"hdf":{"name":"HDF requirement","type":"code","lang":"json","value":` + strconv.Quote(
	`{"id":"RULE-1","impact":0.7,"tags":{},"descriptions":[{"label":"default","data":"d"}],`+
		`"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}],`+
		`"statusOverrides":[{"type":"waiver","status":"passed","reason":"accepted","appliedAt":"2024-03-01T10:00:00Z",`+
		`"expiresAt":"2099-12-31T00:00:00Z","appliedBy":{"type":"simple","identifier":"someone"}}],`+
		`"disposition":"waiver","effectiveStatus":"passed"}`) + `}}}]}`

// Every GitLab reader name passes --trust-report-overrides through, and false
// restores the default, since the registry holds one instance.
func TestGitLabReader_TrustReportOverrides(t *testing.T) {
	for _, from := range []string{"gitlab", "gitlab-sast", "gitlab-dast"} {
		t.Run(from, func(t *testing.T) {
			c, err := GetConverter(from, "hdf")
			if err != nil {
				t.Fatal(err)
			}
			setter, ok := c.(TrustReportOverridesSetter)
			if !ok {
				t.Fatal("the reader takes --trust-report-overrides")
			}
			setter.SetTrustReportOverrides(true)
			if got := carriedOverrides(t, c); got != 1 {
				t.Errorf("trusted: %d statusOverrides, want 1", got)
			}
			setter.SetTrustReportOverrides(false)
			if got := carriedOverrides(t, c); got != 0 {
				t.Errorf("default restored: %d statusOverrides, want 0", got)
			}
		})
	}
}

func carriedOverrides(t *testing.T, c Converter) int {
	t.Helper()
	out, err := c.Convert([]byte(gitlabCarriedOverride))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Baselines []struct {
			Requirements []struct {
				StatusOverrides []json.RawMessage `json:"statusOverrides"`
			} `json:"requirements"`
		} `json:"baselines"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	return len(doc.Baselines[0].Requirements[0].StatusOverrides)
}
