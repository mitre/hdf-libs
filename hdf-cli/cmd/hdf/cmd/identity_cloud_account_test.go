package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v5(cidSystem, "cloudAccount:provider=aws&accountId=123456789123"), computed
// with CPython's uuid.uuid5 for the account of heimdall2's Security Hub sample.
const securityHubAccountUnderSystem = "aa803560-f199-55a2-b3f6-0be80ddf0cbc"

// securityHubServer answers GetFindings with heimdall2's Security Hub sample,
// which is a GetFindings response body as published.
func securityHubServer(t *testing.T) *atomic.Int32 {
	t.Helper()
	calls := new(atomic.Int32)
	body, err := os.ReadFile(converterFixturePath(t, "asff-to-hdf", "input/securityhub_sample.json"))
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/findings" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	awsEndpointEnv(t, srv.URL)
	return calls
}

// awsEndpointEnv points the AWS SDK at url with dummy static credentials, one
// attempt per call, and no shared config from the host.
func awsEndpointEnv(t *testing.T, url string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("AWS_ENDPOINT_URL", url)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(home, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(home, "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
}

// The same AWS account reached two ways: a system made from an exported Security
// Hub report, and the findings fetched live from the Security Hub API. Both get
// the account's componentId from the same --system-id.
func TestSameAccount_SystemFromAReportAndALiveFetchShareTheComponentID(t *testing.T) {
	dir := t.TempDir()
	results := filepath.Join(dir, "securityhub.hdf.json")
	_, _, err := executeCommand("convert", converterFixturePath(t, "asff-to-hdf", "input/securityhub_sample.json"), "-o", results)
	require.NoError(t, err)
	sys, _ := runToDoc(t, "system", "create", results, "--system-id", cidSystem)

	calls := securityHubServer(t)
	fetched := filepath.Join(dir, "fetched.hdf.json")
	_, _, err = executeCommand("fetch", "aws-securityhub", "--region", "us-east-1", "--system-id", cidSystem, "-o", fetched)
	require.NoError(t, err)
	assert.Equal(t, int32(1), calls.Load(), "the fetch read the findings from the test server")
	doc := readFetchedDoc(t, fetched)

	for name, d := range map[string]map[string]any{"system": sys, "fetch": doc} {
		c := onlyComponent(t, d)
		assert.Equal(t, securityHubAccountUnderSystem, c["componentId"], name)
		assert.Equal(t, "aws", c["provider"], name)
		assert.Equal(t, "123456789123", c["accountId"], name)
		assert.Equal(t, cidSystem, c["externalIds"].(map[string]any)["systemUUID"], name)
	}
}
