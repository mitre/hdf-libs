package cmd

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected ids were computed with CPython's uuid.uuid5 from
// repository:url=<webUrl> for the two projects of the recorded security-demo
// group that fetch successfully.
var (
	gvUnderSystem = map[string]string{
		"security-demo__juice-shop.hdf.json": "6dd9f1c9-e09a-5c65-bb27-d23d9ae2bbb6",
		"security-demo__web-goat.hdf.json":   "821ce653-e2d1-5b24-9c9e-370c90ed5bf5",
	}
	gvUnderIssuer = map[string]string{
		"security-demo__juice-shop.hdf.json": "d96344db-bc6c-56ce-aebf-47d0803ab648",
		"security-demo__web-goat.hdf.json":   "d9574ac5-6412-587b-9e2e-e486f83181fd",
	}
	gvSalted = map[string]string{
		"security-demo__juice-shop.hdf.json": "e3c8b4b9-68b7-530a-b56d-030bf84c8010",
		"security-demo__web-goat.hdf.json":   "ba3235bf-cac2-5d26-a77d-c02dd14fafa0",
	}
)

func readFetchedDoc(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, validateHDFDocument(data))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc
}

// fetchGroupIDs runs a group fetch with flags and returns each written file's
// componentIds. Two of the four recorded projects cannot be fetched, so the run
// itself reports an error; only the per-file ids are under test.
func fetchGroupIDs(t *testing.T, flags ...string) map[string]string {
	t.Helper()
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	outDir := filepath.Join(t.TempDir(), "hdf")
	captureStderr(t, func() {
		_, _ = runFetchGV(t, append([]string{"--url", srv.URL, "--group", "security-demo", "--out-dir", outDir}, flags...)...)
	})
	got := map[string]string{}
	for name := range gvUnderSystem {
		ids := componentIDs(readFetchedDoc(t, filepath.Join(outDir, name)))
		require.Len(t, ids, 1, name)
		got[name], _ = ids[0].(string)
	}
	return got
}

func TestFetch_EverySourceTakesTheIDFlags(t *testing.T) {
	fetch := NewFetchCmd()
	for _, sub := range fetch.Commands() {
		for _, name := range []string{"system-id", "component-id", "uuid-issuer", "uuid-v4"} {
			assert.NotNil(t, sub.InheritedFlags().Lookup(name), "fetch %s --%s", sub.Name(), name)
		}
	}
}

func TestFetch_SystemIDSeedsTheProjectComponent(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out.json")
	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "-o", out,
		"--system-id", "URN:UUID:919108F7-52D1-4320-9BAC-F847DB4148A8")
	require.NoError(t, err)
	doc := readFetchedDoc(t, out)
	assert.Equal(t, []any{gvUnderSystem["security-demo__juice-shop.hdf.json"]}, componentIDs(doc))
	assert.Equal(t, cidSystem, componentsOf(doc)[0]["externalIds"].(map[string]any)["systemUUID"])
}

func TestFetch_ComponentIDOnTheOneProjectComponentIsStoredVerbatim(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := gvServer(t)
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out.json")
	_, err := runFetchGV(t, "--url", srv.URL, "--project", "security-demo/juice-shop", "-o", out, "--component-id", cidSupplied)
	require.NoError(t, err)
	assert.Equal(t, []any{cidSupplied}, componentIDs(readFetchedDoc(t, out)))
}

// Each project file's repository is keyed by its own URL, so one --system-id
// gives every project of the group its own deterministic id.
func TestFetch_GroupSystemIDKeysEachProjectByItsRepoURL(t *testing.T) {
	assert.Equal(t, gvUnderSystem, fetchGroupIDs(t, "--system-id", cidSystem))
}

func TestFetch_GroupUUIDIssuerKeysEachProjectByItsRepoURL(t *testing.T) {
	assert.Equal(t, gvUnderIssuer, fetchGroupIDs(t, "--uuid-issuer", "emass.usaf.gov"))
}

// A group run writes several components, so --component-id salts each one
// rather than stamping the same id on every project.
func TestFetch_GroupComponentIDSaltsEveryProject(t *testing.T) {
	assert.Equal(t, gvSalted, fetchGroupIDs(t, "--component-id", cidSupplied))
}

func TestFetch_GroupComponentIDRefusalsComeBeforeFetching(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	for _, tc := range []struct {
		with []string
		want string
	}{
		{[]string{"--system-id", cidSystem}, "--component-id names one component, but --group writes one document per project"},
		{[]string{"--uuid-issuer", "emass.usaf.gov"}, "--component-id names one component, but --group writes one document per project"},
		{[]string{"--uuid-v4"}, "--component-id would salt each project's componentIds, but --uuid-v4 asks for random ones"},
	} {
		outDir := filepath.Join(t.TempDir(), "hdf")
		args := append([]string{"--url", "http://127.0.0.1:1", "--group", "security-demo", "--out-dir", outDir,
			"--component-id", cidSupplied}, tc.with...)
		_, err := runFetchGV(t, args...)
		require.ErrorContains(t, err, tc.want, tc.with[0])
		assert.NoDirExists(t, outDir)
	}
}

func TestFetch_IDFlagsApplyToHDFOutputOnly(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	for _, flag := range [][]string{{"--system-id", cidSystem}, {"--component-id", cidSupplied}, {"--uuid-issuer", "emass.usaf.gov"}, {"--uuid-v4"}} {
		out := filepath.Join(t.TempDir(), "raw.json")
		_, err := runFetchGV(t, append([]string{"--url", "http://127.0.0.1:1", "--project", "security-demo/juice-shop", "--format", "raw", "-o", out}, flag...)...)
		require.ErrorContains(t, err, flag[0]+" applies to --format hdf only", flag[0])
		assert.NoFileExists(t, out)
	}
}

func TestFetch_InvalidSystemIDIsRefusedBeforeFetching(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	_, err := runFetchGV(t, "--url", "http://127.0.0.1:1", "--project", "security-demo/juice-shop", "--system-id", "not-a-uuid")
	require.ErrorContains(t, err, "invalid --system-id")
}

// Two components with one identity would get one id, so the write is refused.
func TestWriteFetchedHDF_RefusedAssignmentWritesNothing(t *testing.T) {
	doc := []byte(`{"components":[{"name":"a","type":"host","fqdn":"web01.example.gov"},` +
		`{"name":"b","type":"host","fqdn":"WEB01.example.gov"}]}`)
	out := filepath.Join(t.TempDir(), "out.json")
	err := writeFetchedHDF(NewFetchCmd(), doc, out, hdfdoc.IDOptions{SystemID: cidSystem})
	require.ErrorContains(t, err, `components "a" and "b" have the same identity`)
	assert.NoFileExists(t, out)
}

// gitlab-to-hdf names a SAST report's target after its scanner, a repository with
// no url, so it has none of its type's identity fields: it keeps no id and is
// named in a warning, while the validated document is still written with the
// system UUID recorded.
func TestFetch_ComponentWithoutIdentityIsWarnedAndWritten(t *testing.T) {
	t.Setenv("GITLAB_TOKEN", "tok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, minimalGitLabReportJSON)
	}))
	defer srv.Close()
	out := filepath.Join(t.TempDir(), "out.json")
	cmd := NewFetchCmd()
	cmd.SetArgs([]string{"gitlab", "--url", srv.URL, "--project", "my-project", "--job", "semgrep-sast", "-o", out, "--system-id", cidSystem})
	var err error
	stderr := captureStderr(t, func() { err = cmd.Execute() })
	require.NoError(t, err)
	assert.Contains(t, stderr, `Warning: component "Semgrep" (repository) has none of its type's identity fields`)
	doc := readFetchedDoc(t, out)
	assert.Equal(t, []any{nil}, componentIDs(doc))
	assert.Equal(t, cidSystem, componentsOf(doc)[0]["externalIds"].(map[string]any)["systemUUID"])
}

// Every source writes HDF through the schema check, so each one needs the flag
// that skips it.
func TestFetch_EverySourceTakesNoValidate(t *testing.T) {
	for _, sub := range NewFetchCmd().Commands() {
		assert.NotNil(t, sub.Flags().Lookup(noValidateFlag), "fetch %s --%s", sub.Name(), noValidateFlag)
	}
}
