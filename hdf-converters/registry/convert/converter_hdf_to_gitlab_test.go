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
	return summaryOf(t, out)
}

func summaryOf(t *testing.T, out []byte) reportSummary {
	t.Helper()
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

// The Code Quality wrapper passes --baseline through, refuses any @version (the
// format has none) and names its converter in a failure.
func TestGitLabCodeQualityWrapper(t *testing.T) {
	c, err := GetConverter("hdf", "gitlab-codequality")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "HDF Results to GitLab Code Quality" {
		t.Errorf("name %q", c.Name())
	}
	count := func() int {
		t.Helper()
		out, err := c.Convert([]byte(gitlabWrapperInput))
		if err != nil {
			t.Fatal(err)
		}
		var issues []any
		if err := json.Unmarshal(out, &issues); err != nil {
			t.Fatal(err)
		}
		return len(issues)
	}
	c.(BaselineSetter).SetBaseline("b")
	if got := count(); got != 1 {
		t.Errorf("with --baseline b: %d issues", got)
	}
	c.(BaselineSetter).SetBaseline("")
	if got := count(); got != 2 {
		t.Errorf("every baseline: %d issues", got)
	}
	c.(OutputVersionSetter).SetOutputVersion("1")
	if _, err := c.Convert([]byte(gitlabWrapperInput)); err == nil || !strings.Contains(err.Error(), `has no schema versions; drop "@1"`) {
		t.Errorf("version error %v", err)
	}
	c.(OutputVersionSetter).SetOutputVersion("")
	if _, err := c.Convert([]byte(`not json`)); err == nil || !strings.Contains(err.Error(), "hdf-to-gitlab-codequality conversion failed") {
		t.Errorf("error %v", err)
	}
}

// The SAST, Code Quality and Dependency Scanning wrappers pass --project-root
// through: each writes a path from the repository root.
func TestGitLabWrappers_ProjectRootForSASTAndCodeQuality(t *testing.T) {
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
	const dsInput = `{"generator":{"name":"t","version":"1"},"baselines":[{"name":"a","requirements":[
{"id":"A","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"affectedPackages":[{"purl":"pkg:npm/debug@1.0.5","locations":[{"path":"/builds/g/p/web/yarn.lock","context":"sourceTree"}]}],
"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`
	dsSetter, ok := ds.(ProjectRootSetter)
	if !ok {
		t.Fatal("Dependency Scanning takes the project root")
	}
	dsSetter.SetProjectRoot("/builds/g/p")
	out, err := ds.Convert([]byte(dsInput))
	if err != nil || !strings.Contains(string(out), `"file": "web/yarn.lock"`) {
		t.Errorf("Dependency Scanning with a root: %s %v", out, err)
	}
	dsSetter.SetProjectRoot("")
	cq, err := GetConverter("hdf", "gitlab-codequality")
	if err != nil {
		t.Fatal(err)
	}
	cq.(ProjectRootSetter).SetProjectRoot("/builds/g/p")
	out, err = cq.Convert([]byte(input))
	if err != nil || !strings.Contains(string(out), `"path": "src/a.go"`) {
		t.Errorf("Code Quality with a root: %s %v", out, err)
	}
	cq.(ProjectRootSetter).SetProjectRoot("")
}

// gitlabContainerWrapperInput has one image and two baselines, so --baseline
// halves the report.
const gitlabContainerWrapperInput = `{"generator":{"name":"t","version":"1"},
"components":[{"name":"img","type":"containerImage","osName":"debian","osVersion":"12"}],"baselines":[
{"name":"a","requirements":[{"id":"A","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"affectedPackages":[{"purl":"pkg:deb/debian/x@1"}],"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]},
{"name":"b","requirements":[{"id":"B","impact":0.5,"tags":{},"descriptions":[{"label":"default","data":"d"}],
"affectedPackages":[{"purl":"pkg:deb/debian/y@2"}],"results":[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]}]}]}`

// The Container Scanning wrapper passes the version, --baseline and
// --gitlab-hdf-details through, takes no project root, and names its converter
// in a failure.
func TestGitLabContainerScanningWrapper(t *testing.T) {
	c, err := GetConverter("hdf", "gitlab-container-scanning")
	if err != nil {
		t.Fatal(err)
	}
	if c.Name() != "HDF Results to GitLab Container Scanning" {
		t.Errorf("name %q", c.Name())
	}
	if _, ok := c.(ProjectRootSetter); ok {
		t.Error("Container Scanning takes no project root")
	}
	summary := func() reportSummary {
		t.Helper()
		out, err := c.Convert([]byte(gitlabContainerWrapperInput))
		if err != nil {
			t.Fatal(err)
		}
		return summaryOf(t, out)
	}
	c.(OutputVersionSetter).SetOutputVersion("15.1.4")
	c.(BaselineSetter).SetBaseline("b")
	c.(HDFDetailsSetter).SetHDFDetails(true)
	if got, want := summary(), (reportSummary{"15.1.4", 1, 1}); got != want {
		t.Errorf("with version and baseline: %+v, want %+v", got, want)
	}
	c.(OutputVersionSetter).SetOutputVersion("")
	c.(BaselineSetter).SetBaseline("")
	c.(HDFDetailsSetter).SetHDFDetails(false)
	if got, want := summary(), (reportSummary{"15.0.7", 2, 0}); got != want {
		t.Errorf("defaults restored: %+v, want %+v", got, want)
	}
	if _, err := c.Convert([]byte(`not json`)); err == nil || !strings.Contains(err.Error(), "hdf-to-gitlab-container-scanning conversion failed") {
		t.Errorf("error %v", err)
	}
}
