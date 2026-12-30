package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	sonarqubeconv "github.com/mitre/hdf-libs/hdf-converters/v3/converters/sonarqube-to-hdf/go"
	awsconfigfetch "github.com/mitre/hdf-libs/hdf-converters/v3/fetchers/awsconfig/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fetchSystemCase sets one fetch command up against a local server. setup
// returns the arguments to run it with and a reader for the HDF it writes.
type fetchSystemCase struct {
	name    string
	partial bool // the run reports an error for some of what it fetched
	setup   func(t *testing.T) (args []string, outputs func(t *testing.T) []map[string]any)
}

func runFetch(t *testing.T, args ...string) error {
	t.Helper()
	cmd := NewFetchCmd()
	cmd.SetArgs(args)
	var err error
	captureStderr(t, func() { err = cmd.Execute() })
	return err
}

// toFile adds an output file to args and returns a reader for it.
func toFile(t *testing.T, args ...string) ([]string, func(t *testing.T) []map[string]any) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.json")
	return append(args, "--output", out), func(t *testing.T) []map[string]any {
		return []map[string]any{readJSONMap(t, out)}
	}
}

func fetchToFile(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	args, outputs := toFile(t, args...)
	require.NoError(t, runFetch(t, args...))
	return outputs(t)
}

func sonarServer(t *testing.T, requests *atomic.Int32) *httptest.Server {
	t.Helper()
	line := 10
	issue := sonarqubeconv.Issue{
		Key: "issue-1", Rule: "java:S001", Severity: "MAJOR", Component: "proj:File.java",
		Project: "proj", Line: &line, Status: "OPEN", Message: "Test issue",
		CreationDate: "2026-01-01T00:00:00+0000", UpdateDate: "2026-01-01T00:00:00+0000", Type: "CODE_SMELL",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			requests.Add(1)
		}
		if r.URL.Path == "/api/server/version" {
			_, _ = fmt.Fprint(w, "10.8.1")
			return
		}
		writeSonarIssuesPage(w, []sonarqubeconv.Issue{issue}, 1)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fetchSonar(t *testing.T, extra ...string) []map[string]any {
	t.Helper()
	return fetchToFile(t, append(sonarArgs(t), extra...)...)
}

// splunkEventsServer answers a search job with the events of the splunk-to-hdf
// converter's own fixture, one event per result row.
func splunkEventsServer(t *testing.T) *httptest.Server {
	t.Helper()
	data, err := os.ReadFile(converterFixturePath(t, "splunk-to-hdf", "input/splunk-minimal.json"))
	require.NoError(t, err)
	var events []json.RawMessage
	require.NoError(t, json.Unmarshal(data, &events))
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		rows = append(rows, []string{"2099-12-31T00:00:00Z", "source", "sourcetype", string(e)})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			_, _ = fmt.Fprint(w, `{"sid": "1234.5678"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"fields": []map[string]string{{"name": "_time"}, {"name": "source"}, {"name": "sourcetype"}, {"name": "_raw"}},
			"rows":   rows,
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// securityHubServer answers GetFindings with the asff-to-hdf converter's
// Security Hub sample; the SDK is pointed at it through AWS_ENDPOINT_URL.
func securityHubServer(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(converterFixturePath(t, "asff-to-hdf", "input/securityhub_sample.json"))
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/findings", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test-access-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
}

func sonarArgs(t *testing.T) []string {
	t.Setenv("SONARQUBE_TOKEN", "tok")
	return []string{"sonarqube", "--url", sonarServer(t, nil).URL, "--project-key", "proj"}
}

func everyFetchCommand() []fetchSystemCase {
	type outputs = func(t *testing.T) []map[string]any
	return []fetchSystemCase{
		{name: "aws-config", setup: func(t *testing.T) ([]string, outputs) {
			withStubAWSConfigFetcher(t, stubAWSConfigFetcher{res: awsconfigfetch.FetchResult{Data: []byte(oneRuleExport)}})
			return toFile(t, "aws-config", "--region", "us-east-1")
		}},
		{name: "aws-securityhub", setup: func(t *testing.T) ([]string, outputs) {
			securityHubServer(t)
			return toFile(t, "aws-securityhub", "--region", "us-east-1")
		}},
		{name: "defectdojo", setup: func(t *testing.T) ([]string, outputs) {
			t.Setenv("DEFECTDOJO_API_TOKEN", "tok")
			srv := ddFindingsServer(t)
			t.Cleanup(srv.Close)
			return toFile(t, "defectdojo", "--url", srv.URL)
		}},
		{name: "gitlab", setup: func(t *testing.T) ([]string, outputs) {
			t.Setenv("GITLAB_TOKEN", "tok")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, minimalGitLabReportJSON)
			}))
			t.Cleanup(srv.Close)
			return toFile(t, "gitlab", "--url", srv.URL, "--project", "p", "--job", "semgrep-sast")
		}},
		{name: "gitlab-vulnerabilities --project", setup: func(t *testing.T) ([]string, outputs) {
			t.Setenv("GITLAB_TOKEN", "tok")
			srv := gvServer(t)
			t.Cleanup(srv.Close)
			return toFile(t, "gitlab-vulnerabilities", "--url", srv.URL, "--project", "security-demo/juice-shop")
		}},
		// Two of the recorded projects cannot be fetched, so the run reports an error.
		{name: "gitlab-vulnerabilities --group", partial: true, setup: func(t *testing.T) ([]string, outputs) {
			t.Setenv("GITLAB_TOKEN", "tok")
			srv := gvServer(t)
			t.Cleanup(srv.Close)
			outDir := filepath.Join(t.TempDir(), "hdf")
			return []string{"gitlab-vulnerabilities", "--url", srv.URL, "--group", "security-demo", "--out-dir", outDir},
				func(t *testing.T) []map[string]any {
					var docs []map[string]any
					for _, name := range []string{"security-demo__juice-shop.hdf.json", "security-demo__web-goat.hdf.json"} {
						docs = append(docs, readJSONMap(t, filepath.Join(outDir, name)))
					}
					return docs
				}
		}},
		{name: "sonarqube", setup: func(t *testing.T) ([]string, outputs) {
			return toFile(t, sonarArgs(t)...)
		}},
		{name: "splunk", setup: func(t *testing.T) ([]string, outputs) {
			t.Setenv("SPLUNK_TOKEN", "tok")
			srv := splunkEventsServer(t)
			return toFile(t, "splunk", "--url", srv.URL, "--index", "hdf", "--guid", "PQhDfe2W10YJD6nlsvA2OLz8L326p9")
		}},
	}
}

func TestFetch_SystemFileFromEnvironmentAppliesToEveryFetchCommand(t *testing.T) {
	subs := map[string]bool{}
	for _, sub := range NewFetchCmd().Commands() {
		subs[sub.Name()] = true
	}
	for _, tc := range everyFetchCommand() {
		delete(subs, strings.Fields(tc.name)[0])
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(systemFileEnv, writeSystemFile(t, "system.yml", testSystemYAML))
			args, outputs := tc.setup(t)
			if err := runFetch(t, args...); !tc.partial {
				require.NoError(t, err)
			}
			docs := outputs(t)
			require.NotEmpty(t, docs)
			for _, doc := range docs {
				assert.Equal(t, systemRootLabels, doc["labels"])
				assert.Equal(t, systemRootExternalIDs, doc["externalIds"])
			}
		})
	}
	assert.Empty(t, subs, "every fetch command must be covered")
}

func TestFetch_NoSystemFileWritesNoRootValues(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	doc := fetchSonar(t)[0]
	assert.NotContains(t, doc, "labels")
	assert.NotContains(t, doc, "externalIds")
}

func TestFetch_SystemFlagWinsOverTheEnvironment(t *testing.T) {
	t.Setenv(systemFileEnv, writeSystemFile(t, "env.yml", testSystemYAML))
	flagged := writeSystemFile(t, "flag.json", `{"name": "Flagged", "labels": {"system": "Flagged"},
		"components": [{"name": "c", "type": "host", "componentId": "`+engineeringID+`"}]}`)
	doc := fetchSonar(t, systemFlagArg, flagged)[0]
	assert.Equal(t, map[string]any{"system": "Flagged"}, doc["labels"])
	assert.NotContains(t, doc, "externalIds")
}

func TestFetch_SystemFileWithRawFormat(t *testing.T) {
	t.Setenv("SONARQUBE_TOKEN", "tok")
	srv := sonarServer(t, nil)
	args := []string{"sonarqube", "--url", srv.URL, "--project-key", "proj", "--format", "raw"}

	t.Run("--system is refused", func(t *testing.T) {
		t.Setenv(systemFileEnv, "")
		err := runFetch(t, append(args, systemFlagArg, writeSystemFile(t, "system.yml", testSystemYAML))...)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--system applies to --format hdf only, not --format raw")
	})
	t.Run("$HDF_SYSTEM_FILE is not read", func(t *testing.T) {
		t.Setenv(systemFileEnv, filepath.Join(t.TempDir(), "missing.yml"))
		out := filepath.Join(t.TempDir(), "raw.json")
		require.NoError(t, runFetch(t, append(args, "--output", out)...))
		assert.NotContains(t, readJSONMap(t, out), "labels")
	})
}

func TestFetch_InvalidSystemFileIsAnErrorOnEveryFetchCommand(t *testing.T) {
	for _, tc := range everyFetchCommand() {
		t.Run(tc.name, func(t *testing.T) {
			bad := writeSystemFile(t, "bad.yml", "name: no components\n")
			t.Setenv(systemFileEnv, bad)
			args, _ := tc.setup(t)
			err := runFetch(t, args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "$HDF_SYSTEM_FILE: "+bad+": not a valid hdf-system document")
		})
	}
}

func TestFetch_InvalidSystemFileFailsBeforeFetching(t *testing.T) {
	t.Setenv("SONARQUBE_TOKEN", "tok")
	var requests atomic.Int32
	srv := sonarServer(t, &requests)
	bad := writeSystemFile(t, "bad.yml", "name: no components\n")
	t.Setenv(systemFileEnv, bad)

	err := runFetch(t, "sonarqube", "--url", srv.URL, "--project-key", "proj", "--output", filepath.Join(t.TempDir(), "o.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "$HDF_SYSTEM_FILE: "+bad+": not a valid hdf-system document")
	assert.Equal(t, int32(0), requests.Load(), "a bad system file must fail before the API is called")
}

// --check writes no HDF, so a system file the environment names is not read.
func TestFetch_CheckDoesNotReadTheSystemFile(t *testing.T) {
	t.Setenv(systemFileEnv, filepath.Join(t.TempDir(), "missing.yml"))
	t.Run("defectdojo", func(t *testing.T) {
		t.Setenv("DEFECTDOJO_API_TOKEN", "tok")
		srv := ddFindingsServer(t)
		t.Cleanup(srv.Close)
		require.NoError(t, runFetch(t, "defectdojo", "--url", srv.URL, "--check"))
	})
	t.Run("gitlab-vulnerabilities", func(t *testing.T) {
		t.Setenv("GITLAB_TOKEN", "tok")
		srv := gvServer(t)
		t.Cleanup(srv.Close)
		_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "--check")
		require.NoError(t, err)
	})
}

func TestWriteFetchedHDF_RefusesADocumentItCannotWriteOn(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	err := writeFetchedHDF(NewFetchCmd(), []byte(`{"baselines": [], "labels": "x"}`),
		&hdfdoc.System{Labels: map[string]string{"env": "prod"}}, out)
	require.EqualError(t, err, "failed to apply the system file: results root: labels is not an object")
	assert.NoFileExists(t, out)
}
