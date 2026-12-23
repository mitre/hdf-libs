package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gvTestdata reads a recorded GraphQL response from the fetcher's corpus.
func gvTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "hdf-converters", "fetchers", "gitlab-vulnerabilities", "go", "testdata", name))
	require.NoError(t, err)
	return data
}

func gvPageAfter(t *testing.T, name, after string) []byte {
	t.Helper()
	for i := 1; i < 100; i++ {
		page := gvTestdata(t, fmt.Sprintf("pages-%s-%d.json", name, i))
		var p struct {
			Data struct {
				Project struct {
					Vulnerabilities struct {
						PageInfo struct {
							EndCursor string `json:"endCursor"`
						} `json:"pageInfo"`
					} `json:"vulnerabilities"`
				} `json:"project"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(page, &p))
		if p.Data.Project.Vulnerabilities.PageInfo.EndCursor == after {
			return gvTestdata(t, fmt.Sprintf("pages-%s-%d.json", name, i+1))
		}
	}
	t.Fatalf("no recorded page for %s follows cursor %q", name, after)
	return nil
}

// gvServer replays the recorded probe, page and group responses for the
// security-demo group, keyed by GraphQL operation name and the fullPath /
// after variables.
//
// gvPageAfter follows the recorded cursor chain so a replay walks however many
// pages were recorded, rather than assuming two.
func gvServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "tok", r.Header.Get("PRIVATE-TOKEN"))
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		fullPath, _ := req.Variables["fullPath"].(string)
		name := strings.TrimPrefix(fullPath, "security-demo/")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(req.Query, "query GroupProjects"):
			_, _ = w.Write(gvTestdata(t, "group-projects.json"))
		case strings.Contains(req.Query, "query VulnerabilityReportProbe"):
			_, _ = w.Write(gvTestdata(t, "probe-"+name+".json"))
		case strings.Contains(req.Query, "query VulnerabilityReportPage"):
			if after, _ := req.Variables["after"].(string); after != "" {
				_, _ = w.Write(gvPageAfter(t, name, after))
				return
			}
			_, _ = w.Write(gvTestdata(t, "pages-"+name+"-1.json"))
		default:
			t.Errorf("unexpected query: %.60s", req.Query)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func runFetchGV(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewFetchCmd()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"gitlab-vulnerabilities"}, args...))
	err := cmd.Execute()
	return out.String() + errOut.String(), err
}

func TestFetchGitlabVulnerabilitiesCmd_IsSubcommand(t *testing.T) {
	root := NewRootCmd()
	found, _, err := root.Find([]string{"fetch", "gitlab-vulnerabilities"})
	require.NoError(t, err)
	assert.Equal(t, "gitlab-vulnerabilities", found.Name())
}

func TestFetchCmd_Help_ListsGitlabVulnerabilities(t *testing.T) {
	root := NewRootCmd()
	root.SetArgs([]string{"fetch", "--help"})
	var out bytes.Buffer
	root.SetOut(&out)
	_ = root.Execute()
	assert.Contains(t, out.String(), "gitlab-vulnerabilities")
}

func TestFetchGitlabVulnerabilitiesCmd_GroupWritesOneFilePerProject(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	outDir := filepath.Join(t.TempDir(), "hdf")

	var err error
	out := captureStderr(t, func() {
		_, err = runFetchGV(t, "--url", srv.URL, "--group", "security-demo", "--out-dir", outDir)
	})
	require.Error(t, err, "two of the four recorded projects cannot be fetched, so the run must not exit clean")
	assert.Contains(t, out, "security-demo/unscanned-app: error")
	assert.Contains(t, out, "security-demo/juice-shop: ok")
	assert.Contains(t, out, "security-demo/unscanned-app")
	assert.Contains(t, out, "REPORT_ERROR")
	assert.Contains(t, out, "security-demo/empty-app")

	entries, readErr := os.ReadDir(outDir)
	require.NoError(t, readErr)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.ElementsMatch(t, []string{"security-demo__juice-shop.hdf.json", "security-demo__web-goat.hdf.json"}, names)

	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(outDir, name))
		require.NoError(t, err)
		assertHDFOutput(t, data)
	}
	juice, err := os.ReadFile(filepath.Join(outDir, "security-demo__juice-shop.hdf.json"))
	require.NoError(t, err)
	var doc struct {
		Components []struct {
			Name   string `json:"name"`
			Commit string `json:"commit"`
		} `json:"components"`
		Baselines []struct {
			Requirements []json.RawMessage `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(juice, &doc))
	assert.Equal(t, "security-demo/juice-shop", doc.Components[0].Name)
	assert.Equal(t, "359de365164ddd2aef60a48f4687d153bf9adb44", doc.Components[0].Commit)
	assert.Equal(t, 100, len(doc.Baselines[0].Requirements)+len(doc.Baselines[1].Requirements))
}

func TestFetchGitlabVulnerabilitiesCmd_GroupAllSucceedExitsClean(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	// A group listing that names only the two fetchable projects.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		name := strings.TrimPrefix(req.Variables["fullPath"].(string), "security-demo/")
		switch {
		case strings.Contains(req.Query, "query GroupProjects"):
			_, _ = w.Write([]byte(`{"data":{"group":{"fullPath":"security-demo","projects":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[{"fullPath":"security-demo/web-goat","archived":false},{"fullPath":"security-demo/juice-shop","archived":false}]}}}}`))
		case strings.Contains(req.Query, "query VulnerabilityReportProbe"):
			_, _ = w.Write(gvTestdata(t, "probe-"+name+".json"))
		default:
			if after, _ := req.Variables["after"].(string); after != "" {
				_, _ = w.Write(gvPageAfter(t, name, after))
				return
			}
			_, _ = w.Write(gvTestdata(t, "pages-"+name+"-1.json"))
		}
	}))
	defer srv.Close()
	outDir := filepath.Join(t.TempDir(), "hdf")

	_, err := runFetchGV(t, "--url", srv.URL, "--group", "security-demo", "--out-dir", outDir)
	require.NoError(t, err)
	entries, err := os.ReadDir(outDir)
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestFetchGitlabVulnerabilitiesCmd_ProjectSuccessAndRaw(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()

	outFile := filepath.Join(t.TempDir(), "out.json")
	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", outFile)
	require.NoError(t, err)
	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	assertHDFOutput(t, data)
	assert.Contains(t, string(data), "gitlab-vulnerabilities-to-hdf")

	rawFile := filepath.Join(t.TempDir(), "raw.json")
	_, err = runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "--format", "raw", "-o", rawFile)
	require.NoError(t, err)
	raw, err := os.ReadFile(rawFile)
	require.NoError(t, err)
	var env map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &env))
	assert.Contains(t, env, "vulnerabilities")
	assert.Contains(t, env, "fetchedAt")
	assert.NotContains(t, env, "baselines")
}

func TestFetchGitlabVulnerabilitiesCmd_StateAndReportTypeFilters(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		if strings.Contains(req.Query, "query VulnerabilityReportPage") {
			got = req.Variables
			_, _ = w.Write(gvTestdata(t, "pages-web-goat-1.json"))
			return
		}
		_, _ = w.Write(gvTestdata(t, "probe-web-goat.json"))
	}))
	defer srv.Close()

	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/web-goat", "--state", "DETECTED,CONFIRMED", "--report-type", "SAST,DAST", "-o", filepath.Join(t.TempDir(), "o.json"))
	require.NoError(t, err)
	assert.Equal(t, []any{"DETECTED", "CONFIRMED"}, got["state"])
	assert.Equal(t, []any{"SAST", "DAST"}, got["reportType"])
}

func TestFetchGitlabVulnerabilitiesCmd_EnumFiltersAreCaseInsensitive(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		if strings.Contains(req.Query, "query VulnerabilityReportPage") {
			got = req.Variables
			_, _ = w.Write(gvTestdata(t, "pages-web-goat-1.json"))
			return
		}
		_, _ = w.Write(gvTestdata(t, "probe-web-goat.json"))
	}))
	defer srv.Close()

	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/web-goat", "--state", "dismissed, resolved", "--report-type", "secret_detection", "-o", filepath.Join(t.TempDir(), "o.json"))
	require.NoError(t, err)
	assert.Equal(t, []any{"DISMISSED", "RESOLVED"}, got["state"], "values are upper-cased and trimmed before they are sent")
	assert.Equal(t, []any{"SECRET_DETECTION"}, got["reportType"])
}

func TestFetchGitlabVulnerabilitiesCmd_CheckGroupNeedsNoOutDir(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()

	out, err := runFetchGV(t, "--url", srv.URL, "--group", "security-demo", "--check")
	require.NoError(t, err, "--check is a probe; it neither needs nor writes an output directory")
	assert.Contains(t, out, "group security-demo: 4 projects, 2 with a populated Vulnerability Report, 2 never populated")
	for _, line := range []string{
		"security-demo/unscanned-app: Vulnerability Report never populated",
		"security-demo/empty-app: Vulnerability Report never populated",
		"security-demo/web-goat: Vulnerability Report populated (0 open)",
		"security-demo/juice-shop: Vulnerability Report populated (177 open)",
	} {
		assert.Contains(t, out, line, "every project in the group is diagnosed")
	}
}

func TestFetchGitlabVulnerabilitiesCmd_Check(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()

	out, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "--check")
	require.NoError(t, err)
	assert.Contains(t, out, "Vulnerability Report populated (177 open)")

	out, err = runFetchGV(t, "--url", srv.URL, "--project", "security-demo/empty-app", "--check")
	require.NoError(t, err, "--check reports the diagnosis; it does not fail on a never-populated report")
	assert.Contains(t, out, "never populated")
}

func TestFetchGitlabVulnerabilitiesCmd_NeverIngestedErrorReachesTheUser(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()

	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/unscanned-app", "-o", filepath.Join(t.TempDir(), "o.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sast: REPORT_ERROR")

	_, err = runFetchGV(t, "--url", srv.URL, "--project", "security-demo/empty-app", "-o", filepath.Join(t.TempDir(), "o.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no default-branch pipeline")
}

func TestFetchGitlabVulnerabilitiesCmd_FlagValidation(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"neither project nor group", []string{"--url", "https://gitlab.example.com"}, "--project or --group"},
		{"both project and group", []string{"--url", "https://gitlab.example.com", "--project", "g/p", "--group", "g"}, "mutually exclusive"},
		{"group without out-dir", []string{"--url", "https://gitlab.example.com", "--group", "g"}, "--out-dir is required"},
		{"project with out-dir", []string{"--url", "https://gitlab.example.com", "--project", "g/p", "--out-dir", "x"}, "--out-dir applies to --group"},
		{"bad format", []string{"--url", "https://gitlab.example.com", "--project", "g/p", "--format", "xml"}, "invalid --format"},
		{"bad scheme", []string{"--url", "ftp://gitlab.example.com", "--project", "g/p"}, "must use http or https"},
		{"bad state", []string{"--url", "https://gitlab.example.com", "--project", "g/p", "--state", "OPEN"}, "invalid --state value"},
		{"bad report type", []string{"--url", "https://gitlab.example.com", "--project", "g/p", "--report-type", "IAST"}, "invalid --report-type value"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runFetchGV(t, tc.args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestFetchGitlabVulnerabilitiesCmd_NoTokenFlagAndHelp(t *testing.T) {
	cmd := newFetchGitlabVulnerabilitiesCmd()
	assert.Nil(t, cmd.Flags().Lookup("token"), "credentials are never accepted as a flag")
	assert.NotNil(t, cmd.Flags().Lookup("check"))
	assert.Equal(t, "true", cmd.Flags().Lookup("include-subgroups").DefValue)
	assert.Contains(t, cmd.Long, "GITLAB_TOKEN")
	assert.Contains(t, cmd.Long, "Ultimate")

	t.Setenv("GITLAB_TOKEN", "")
	t.Setenv("GLAB_TOKEN", "")
	t.Setenv("GLAB_CONFIG_DIR", t.TempDir())
	_, err := runFetchGV(t, "--url", "https://gitlab.example.com", "--project", "g/p", "-o", filepath.Join(t.TempDir(), "o.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no GitLab API token found")
}

// A project path comes from the server's group listing, so a misbehaving or
// compromised instance chooses the file name. Joining it under --out-dir must
// never land outside that directory: a `..` would otherwise write beside it.
func TestGroupOutputTarget_StaysInsideOutDir(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "hdf")
	got, err := groupOutputTarget(outDir, "security-demo/juice-shop")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(outDir, "security-demo__juice-shop"), got)

	for _, bad := range []string{"..", ".", "../x", "a/..", "../../etc/passwd", "..\\..\\x", ""} {
		_, err := groupOutputTarget(outDir, bad)
		assert.Error(t, err, "%q must be refused, not written", bad)
	}
}

// fetchedTimestamp reads the results timestamp the extraction judged expiry at.
func fetchedTimestamp(t *testing.T, results []byte) string {
	t.Helper()
	var doc struct {
		Timestamp string `json:"timestamp"`
	}
	require.NoError(t, json.Unmarshal(results, &doc))
	require.NotEmpty(t, doc.Timestamp)
	return doc.Timestamp
}

func TestFetchGitlabVulnerabilitiesCmd_ProjectAmendments(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	dir := t.TempDir()
	resultsPath := filepath.Join(dir, "juice-shop.hdf.json")
	amendmentsPath := filepath.Join(dir, "juice-shop.amendments.json")

	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "-o", resultsPath,
		"--amendments", amendmentsPath)
	require.NoError(t, err)
	results, err := os.ReadFile(resultsPath)
	require.NoError(t, err)
	assertHDFOutput(t, results)
	written, err := os.ReadFile(amendmentsPath)
	require.NoError(t, err)

	want, err := amend.ExtractOverrides(results, amend.ExtractOptions{})
	require.NoError(t, err, "the written results carry the overrides the amendments were extracted from")
	assert.JSONEq(t, string(want.Output), string(written), "the fetcher calls the one shared extraction")
	assert.Positive(t, want.Extracted)

	pinAmendClock(t, fetchedTimestamp(t, results))
	stdout, _, err := executeCommand("amend", "verify", amendmentsPath, resultsPath)
	require.NoError(t, err)
	assert.Contains(t, stdout, "Chain:            ✓ verified")
}

func TestFetchGitlabVulnerabilitiesCmd_GroupAmendmentsOnePerProject(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	outDir := filepath.Join(t.TempDir(), "hdf")
	amendDir := filepath.Join(t.TempDir(), "amendments")

	var err error
	out := captureStderr(t, func() {
		_, err = runFetchGV(t, "--url", srv.URL, "--group", "security-demo", "--out-dir", outDir,
			"--amendments-dir", amendDir)
	})
	require.Error(t, err, "two of the four recorded projects cannot be fetched")
	assert.Contains(t, out, "security-demo/web-goat: ok (no override in force; no amendments document written)")

	entries, readErr := os.ReadDir(amendDir)
	require.NoError(t, readErr)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Equal(t, []string{"security-demo__juice-shop.amendments.json"}, names,
		"web-goat has no triage, so it gets no amendments document")

	results, err := os.ReadFile(filepath.Join(outDir, "security-demo__juice-shop.hdf.json"))
	require.NoError(t, err)
	written, err := os.ReadFile(filepath.Join(amendDir, names[0]))
	require.NoError(t, err)
	want, err := amend.ExtractOverrides(results, amend.ExtractOptions{})
	require.NoError(t, err)
	assert.JSONEq(t, string(want.Output), string(written))
}

func TestFetchGitlabVulnerabilitiesCmd_ProjectWithNothingToExtractWritesNoAmendments(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	dir := t.TempDir()
	amendmentsPath := filepath.Join(dir, "web-goat.amendments.json")

	var err error
	out := captureStderr(t, func() {
		_, err = runFetchGV(t, "--url", srv.URL, "--project", "security-demo/web-goat",
			"-o", filepath.Join(dir, "web-goat.hdf.json"), "--amendments", amendmentsPath)
	})
	require.NoError(t, err, "a project with no triage is not a failed fetch")
	assert.Contains(t, out, "security-demo/web-goat: no override in force; no amendments document written")
	assert.NoFileExists(t, amendmentsPath)
}

func TestFetchGitlabVulnerabilitiesCmd_AmendmentsFlagValidation(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	base := []string{"--url", "https://gitlab.example.com"}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"amendments with group", []string{"--group", "g", "--out-dir", "d", "--amendments", "a.json"}, "--amendments applies to --project"},
		{"amendments-dir with project", []string{"--project", "g/p", "--amendments-dir", "d"}, "--amendments-dir applies to --group"},
		{"amendments with raw", []string{"--project", "g/p", "--format", "raw", "--amendments", "a.json"}, "needs --format hdf"},
		{"amendments-dir with raw", []string{"--group", "g", "--out-dir", "d", "--format", "raw", "--amendments-dir", "a"}, "needs --format hdf"},
		{"amendments with check", []string{"--project", "g/p", "--check", "--amendments", "a.json"}, "--check writes nothing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runFetchGV(t, append(base, tc.args...)...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestWriteFetchedAmendments_RefusesAnOverrideItCannotCarry(t *testing.T) {
	results := []byte(`{"timestamp": "2026-06-01T00:00:00Z", "baselines": [{"name": "B", "requirements": [{
		"id": "REQ-1", "impact": 0.5, "tags": {}, "descriptions": [{"label": "default", "data": "d"}],
		"results": [{"status": "failed", "codeDesc": "c", "startTime": "2026-05-01T00:00:00Z"}],
		"statusOverrides": [{"type": "attestation", "status": "passed",
			"appliedBy": {"type": "username", "identifier": "sec-reviewer"},
			"appliedAt": "2026-05-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"}]}]}]}`)
	path := filepath.Join(t.TempDir(), "a.json")
	err := writeFetchedAmendments(results, path, "g/p")
	require.ErrorContains(t, err, "failed to extract amendments")
	assert.NoFileExists(t, path)

	err = writeFetchedAmendments(gvExtractable(t), filepath.Join(t.TempDir(), "missing", "a.json"), "g/p")
	require.ErrorContains(t, err, "failed to write amendments")
}

// Fetch extracts through the same rule: an override lapsed unrevoked fails the
// project's amendments, through the error path an unwritable document takes.
func TestWriteFetchedAmendments_RefusesAnExpiredOverride(t *testing.T) {
	results, err := os.ReadFile(triagedWithLapsedDeadlines(t))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "a.json")
	err = writeFetchedAmendments(results, path, "g/p")
	require.ErrorContains(t, err, "failed to extract amendments")
	assert.Contains(t, err.Error(), `requirement "10ec526c-423f-5718-ad4a-4f59e8de00bf"`)
	assert.Contains(t, err.Error(), "(riskAdjustment) expired at 2026-01-01T00:00:00Z")
	assert.NoFileExists(t, path)
}

// gvExtractable is the converted juice-shop fixture, which carries in-force overrides.
func gvExtractable(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(gitlabVulnFixturePath("triaged.hdf.json"))
	require.NoError(t, err)
	return data
}

func TestFetchGitlabVulnerabilitiesCmd_GroupRawStillWritesEnvelopes(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	outDir := filepath.Join(t.TempDir(), "raw")

	var err error
	_ = captureStderr(t, func() {
		_, err = runFetchGV(t, "--url", srv.URL, "--group", "security-demo", "--out-dir", outDir, "--format", "raw")
	})
	require.Error(t, err, "two of the four recorded projects cannot be fetched")
	assert.FileExists(t, filepath.Join(outDir, "security-demo__juice-shop.json"))
}
