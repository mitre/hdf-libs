package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// splunkSampleServer answers a search job and its results with the events of the
// trimmed heimdall2 splunk-query sample, each as a row's _raw value.
func splunkSampleServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	body, err := os.ReadFile(converterFixturePath(t, "splunk-to-hdf", "input/splunk-impact-zero-skips.json"))
	require.NoError(t, err)
	var events []json.RawMessage
	require.NoError(t, json.Unmarshal(body, &events))
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		rows = append(rows, []string{string(e)})
	}
	calls := new(atomic.Int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assert.Equal(t, "Bearer tok", r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/services/search/jobs":
			_, _ = w.Write([]byte(`{"sid":"sid-1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/services/search/v2/jobs/sid-1/results":
			_ = json.NewEncoder(w).Encode(map[string]any{"fields": []map[string]string{{"name": "_raw"}}, "rows": rows})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, calls
}

func runFetchSplunk(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	stderr := captureStderr(t, func() {
		cmd := NewFetchCmd()
		cmd.SetArgs(append([]string{"splunk", "--index", "hdf", "--guid", "PQhDfe2W10YJD6nlsvA2OLz8L326p9"}, args...))
		err = cmd.Execute()
	})
	return stderr, err
}

func TestFetchSplunkCmd_MissingToken(t *testing.T) {
	t.Setenv("SPLUNK_TOKEN", "")
	out := filepath.Join(t.TempDir(), "out.json")
	_, err := runFetchSplunk(t, "--url", "http://127.0.0.1:1", out)
	require.ErrorContains(t, err, "SPLUNK_TOKEN environment variable is not set")
	assert.NoFileExists(t, out)
}

func TestFetchSplunkCmd_InvalidURLIsRefused(t *testing.T) {
	t.Setenv("SPLUNK_TOKEN", "tok")
	_, err := runFetchSplunk(t, "--url", "ftp://splunk.example.com")
	require.ErrorContains(t, err, "failed to initialize Splunk fetcher")
}

func TestFetchSplunkCmd_SearchFailureIsReported(t *testing.T) {
	t.Setenv("SPLUNK_TOKEN", "tok")
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_, err := runFetchSplunk(t, "--url", srv.URL)
	require.ErrorContains(t, err, "failed to fetch Splunk data")
}

// The sample's only component is the scanned host, named for its platform and
// carrying no host identity field, so under --system-id it keeps no id and is
// named in a warning; the document is written with the system UUID recorded.
func TestFetchSplunkCmd_SampleUnderSystemID(t *testing.T) {
	t.Setenv("SPLUNK_TOKEN", "tok")
	srv, calls := splunkSampleServer(t)
	out := filepath.Join(t.TempDir(), "out.json")
	stderr, err := runFetchSplunk(t, "--url", srv.URL, out, "--system-id", cidSystem)
	require.NoError(t, err)
	assert.Equal(t, int32(2), calls.Load(), "one search job, one results page")
	assert.Contains(t, stderr, `Warning: component "centos" (host) has none of its type's identity fields`)

	doc := readFetchedDoc(t, out)
	assert.Equal(t, []any{nil}, componentIDs(doc))
	assert.Equal(t, cidSystem, componentsOf(doc)[0]["externalIds"].(map[string]any)["systemUUID"])
	baseline := doc["baselines"].([]any)[0].(map[string]any)
	assert.Equal(t, "disa_stig-el7", baseline["name"])
	assert.Len(t, baseline["requirements"], 5)
}

// Plain HTTP sends the bearer token in the clear, so the run warns.
func TestFetchSplunkCmd_HTTPURLWarns(t *testing.T) {
	t.Setenv("SPLUNK_TOKEN", "tok")
	srv, _ := splunkSampleServer(t)
	out := filepath.Join(t.TempDir(), "out.json")
	stderr, err := runFetchSplunk(t, "--url", srv.URL, "-o", out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "WARNING: using HTTP; bearer token will be sent in plaintext.")
	assert.FileExists(t, out)
}
