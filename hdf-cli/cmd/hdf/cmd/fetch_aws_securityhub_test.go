package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFetchAWSSecurityHubCmd_Registered(t *testing.T) {
	root := NewRootCmd()
	fetch, _, err := root.Find([]string{"fetch", "aws-securityhub"})
	require.NoError(t, err)
	assert.Equal(t, "aws-securityhub", fetch.Name())
}

func TestFetchAWSSecurityHubCmd_RequiresRegion(t *testing.T) {
	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"aws-securityhub"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "region")
}

func TestFetchAWSSecurityHubCmd_InvalidRegion(t *testing.T) {
	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"aws-securityhub", "--region", "EVIL.attacker.com"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid region")
}

func TestFetchAWSSecurityHubCmd_InvalidFormat(t *testing.T) {
	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"aws-securityhub", "--region", "us-east-1", "--format", "bogus"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "format")
}

// TestFetchAWSSecurityHubCmd_CheckFlagWired confirms the --check flag is
// declared on the command. We don't execute the underlying call here
// because that would require AWS credentials; the flag-wired test is
// enough to catch a regression where the flag is renamed or removed.
func TestFetchAWSSecurityHubCmd_CheckFlagWired(t *testing.T) {
	root := NewRootCmd()
	fetch, _, err := root.Find([]string{"fetch", "aws-securityhub"})
	require.NoError(t, err)

	flag := fetch.Flags().Lookup("check")
	require.NotNil(t, flag, "--check flag must be declared on hdf fetch aws-securityhub")
	assert.Equal(t, "false", flag.DefValue, "--check should default to false")
}

func TestFetchAWSSecurityHubCmd_FilterJSONMissingFile(t *testing.T) {
	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"aws-securityhub", "--region", "us-east-1", "--filter-json", "/no/such/filter.json"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--filter-json")
}

func TestFetchAWSSecurityHubCmd_FilterJSONInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "filter.json")
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"aws-securityhub", "--region", "us-east-1", "--filter-json", path})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid --filter-json")
}

// --format raw writes the GetFindings envelope as fetched: all 18 findings of
// heimdall2's sample.
func TestFetchAWSSecurityHubCmd_RawFormatWritesTheFindings(t *testing.T) {
	calls := securityHubServer(t)
	out := filepath.Join(t.TempDir(), "raw.json")
	_, _, err := executeCommand("fetch", "aws-securityhub", "--region", "us-east-1", "--format", "raw", out)
	require.NoError(t, err)
	assert.Equal(t, int32(1), calls.Load())
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var envelope struct{ Findings []json.RawMessage }
	require.NoError(t, json.Unmarshal(data, &envelope))
	assert.Len(t, envelope.Findings, 18)
}

func TestFetchAWSSecurityHubCmd_FailuresAreReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"denied"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	awsEndpointEnv(t, srv.URL)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--check"}, "aws-securityhub credential verification failed"},
		{[]string{"--format", "raw"}, "failed to fetch AWS Security Hub data"},
		{nil, "failed to fetch AWS Security Hub data"},
	} {
		out := filepath.Join(t.TempDir(), "out.json")
		_, _, err := executeCommand(append([]string{"fetch", "aws-securityhub", "--region", "us-east-1", out}, tc.args...)...)
		require.ErrorContains(t, err, tc.want, tc.args)
		assert.NoFileExists(t, out)
	}
}
