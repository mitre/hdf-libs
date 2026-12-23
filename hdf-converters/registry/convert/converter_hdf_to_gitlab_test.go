package convert

import (
	"encoding/json"
	"strings"
	"testing"
)

// gitlabWrapperInput is what gitlab-to-hdf writes for a Dependency Scanning report:
// the target restores each record, and SAST, another type, derives its findings.
const gitlabWrapperInput = `{"generator":{"name":"t","version":"1"},"baselines":[
{"name":"a","requirements":[{"id":"A","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"sourceLocation":{"ref":"package.json","line":2},"affectedPackages":[{"purl":"pkg:npm/x@1"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z","rawSourceRecord":{"encoding":"utf-8",
"mediaType":"application/json","pointer":"/vulnerabilities/0","content":` + gitlabRecordA + `}}]}]},
{"name":"b","requirements":[{"id":"B","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"sourceLocation":{"ref":"yarn.lock","line":3},"affectedPackages":[{"purl":"pkg:npm/y@2"}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z","rawSourceRecord":{"encoding":"utf-8",
"mediaType":"application/json","pointer":"/vulnerabilities/1","content":` + gitlabRecordB + `}}]}]}],
"extensions":{"passthrough":{"gitlab":{"scan":{"type":"dependency_scanning","status":"success",
"start_time":"2024-03-01T10:00:00","end_time":"2024-03-01T10:01:00",
"scanner":{"id":"gemnasium","name":"Gemnasium","version":"1","vendor":{"name":"GitLab"}},
"analyzer":{"id":"gemnasium","name":"Gemnasium","version":"1","vendor":{"name":"GitLab"}}}}}}}`

const (
	gitlabRecordA = `"{\"id\":\"a\",\"identifiers\":[{\"type\":\"cve\",\"name\":\"CVE-1\",\"value\":\"CVE-1\"}],` +
		`\"location\":{\"file\":\"package.json\",\"dependency\":{\"package\":{\"name\":\"x\"},\"version\":\"1\"}}}"`
	gitlabRecordB = `"{\"id\":\"b\",\"identifiers\":[{\"type\":\"cve\",\"name\":\"CVE-2\",\"value\":\"CVE-2\"}],` +
		`\"location\":{\"file\":\"yarn.lock\",\"dependency\":{\"package\":{\"name\":\"y\"},\"version\":\"2\"}}}"`
)

// The wrappers pass --to <target>@<version>, --baseline and --gitlab-hdf-details
// through, an empty value restoring the default, and name their converter in a
// failure.
func TestGitLabWrappers_VersionBaselineAndErrors(t *testing.T) {
	for _, target := range []string{"gitlab-sast", "gitlab-dependency-scanning"} {
		t.Run(target, func(t *testing.T) {
			c, err := GetConverter("hdf", target)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(c.Name(), "GitLab") {
				t.Errorf("name %q", c.Name())
			}
			c.(OutputVersionSetter).SetOutputVersion("15.2.5")
			c.(BaselineSetter).SetBaseline("b")
			c.(HDFDetailsSetter).SetHDFDetails(true)
			if got, want := convertReport(t, c), (reportSummary{"15.2.5", 1, 1}); got != want {
				t.Errorf("with version and baseline: %+v, want %+v", got, want)
			}
			c.(OutputVersionSetter).SetOutputVersion("")
			c.(BaselineSetter).SetBaseline("")
			c.(HDFDetailsSetter).SetHDFDetails(false)
			if got, want := convertReport(t, c), (reportSummary{"15.0.7", 2, 0}); got != want {
				t.Errorf("defaults restored: %+v, want %+v", got, want)
			}
			if _, err := c.Convert([]byte(`not json`)); err == nil || !strings.Contains(err.Error(), "hdf-to-"+target+" conversion failed") {
				t.Errorf("error %v", err)
			}
		})
	}
}

type reportSummary struct {
	Version string
	Count   int
	Details int
}

func convertReport(t *testing.T, c Converter) reportSummary {
	t.Helper()
	out, err := c.Convert([]byte(gitlabWrapperInput))
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Version         string           `json:"version"`
		Vulnerabilities []map[string]any `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatal(err)
	}
	details := 0
	for _, v := range r.Vulnerabilities {
		if _, ok := v["details"]; ok {
			details++
		}
	}
	return reportSummary{r.Version, len(r.Vulnerabilities), details}
}

// The SAST wrapper passes --project-root through; Dependency Scanning, which
// writes only GitLab's own locations, takes none.
func TestGitLabWrappers_ProjectRootOnlyForSAST(t *testing.T) {
	const input = `{"generator":{"name":"t","version":"1"},"baselines":[{"name":"a","requirements":[
{"id":"A","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"sourceLocation":{"ref":"file:///builds/g/p/src/a.go","line":2},
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`
	c, err := GetConverter("hdf", "gitlab-sast")
	if err != nil {
		t.Fatal(err)
	}
	fileWritten := func() string {
		out, err := c.Convert([]byte(input))
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Vulnerabilities []struct {
				Location struct {
					File string `json:"file"`
				} `json:"location"`
			} `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(out, &r); err != nil || len(r.Vulnerabilities) != 1 {
			t.Fatalf("report %s: %v", out, err)
		}
		return r.Vulnerabilities[0].Location.File
	}
	c.(ProjectRootSetter).SetProjectRoot("/builds/g/p")
	if got := fileWritten(); got != "src/a.go" {
		t.Errorf("with a root: %q", got)
	}
	c.(ProjectRootSetter).SetProjectRoot("")
	if got := fileWritten(); got != "builds/g/p/src/a.go" {
		t.Errorf("without one: %q", got)
	}
	ds, err := GetConverter("hdf", "gitlab-dependency-scanning")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ds.(ProjectRootSetter); ok {
		t.Error("Dependency Scanning takes no project root")
	}
}
