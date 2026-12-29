package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitlabExportInput is a results document with two baselines, each holding one
// failed requirement at a file, the shape the GitLab exporters write findings for.
const gitlabExportInput = `{
  "generator": {"name": "test", "version": "1.0.0"},
  "tool": {"name": "Semgrep", "version": "1.174.0"},
  "baselines": [
    {"name": "site-a", "requirements": [{
      "id": "RULE-A", "impact": 0.7, "tags": {},
      "descriptions": [{"label": "default", "data": "A"}],
      "sourceLocation": {"ref": "src/a.py", "line": 3},
      "affectedPackages": [{"purl": "pkg:pypi/django@1.11"}],
      "results": [{"status": "failed", "codeDesc": "a", "startTime": "2024-03-01T10:00:00Z"}]
    }]},
    {"name": "site-b", "requirements": [{
      "id": "RULE-B", "impact": 0.3, "tags": {},
      "descriptions": [{"label": "default", "data": "B"}],
      "sourceLocation": {"ref": "src/b.py", "line": 9},
      "affectedPackages": [{"purl": "pkg:pypi/flask@0.12"}],
      "results": [{"status": "failed", "codeDesc": "b", "startTime": "2024-03-01T10:00:00Z"}]
    }]}
  ]
}`

// runGitLabExport runs `hdf convert` through cobra and returns the parsed report.
func runGitLabExport(t *testing.T, args ...string) (map[string]any, error) {
	t.Helper()
	return runGitLabExportOf(t, []byte(gitlabExportInput), args...)
}

func runGitLabExportOf(t *testing.T, input []byte, args ...string) (map[string]any, error) {
	t.Helper()
	dir := t.TempDir()
	inputPath := filepath.Join(dir, "input.json")
	outputPath := filepath.Join(dir, "out.json")
	require.NoError(t, os.WriteFile(inputPath, input, 0o600))

	cmd := NewRootCmd()
	cmd.SetArgs(append([]string{"convert", "--from", "hdf", inputPath, "-o", outputPath}, args...))
	runErr := cmd.Execute()
	// A partial exit still writes the report, so a test can read it as well.
	if code, _ := ExitStatus(runErr); runErr != nil && code != exitPartial {
		return nil, runErr
	}
	written, err := os.ReadFile(filepath.Clean(outputPath))
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(written, &report))
	return report, runErr
}

// requirePartial expects the exit an empty GitLab report ends with.
func requirePartial(t *testing.T, err error) {
	t.Helper()
	code, _ := ExitStatus(err)
	require.Equal(t, exitPartial, code, "%v", err)
}

func TestHdfToGitLabSASTConverter_IsRegistered(t *testing.T) {
	converter, err := GetConverter("hdf", "gitlab-sast")
	require.NoError(t, err)
	assert.Equal(t, "HDF Results to GitLab SAST", converter.Name())
	_, ok := converter.(OutputVersionSetter)
	assert.True(t, ok, "--to gitlab-sast@<version> reaches it")
	_, ok = converter.(BaselineSetter)
	assert.True(t, ok, "--baseline reaches it")
}

func TestHdfToGitLabSASTConverter_ConvertCommand(t *testing.T) {
	report, err := runGitLabExport(t, "--to", "gitlab-sast")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"], "a bare target writes the default version")
	assert.Len(t, report["vulnerabilities"], 2, "every baseline by default")
	scan := report["scan"].(map[string]any)
	assert.Equal(t, "sast", scan["type"])
	assert.Equal(t, "Semgrep", scan["scanner"].(map[string]any)["name"])
}

func TestHdfToGitLabSASTConverter_VersionAndBaselineDoNotCarryOver(t *testing.T) {
	report, err := runGitLabExport(t, "--to", "gitlab-sast@15.2.5", "--baseline", "site-b")
	require.NoError(t, err)
	assert.Equal(t, "15.2.5", report["version"])
	vulns := report["vulnerabilities"].([]any)
	require.Len(t, vulns, 1)
	assert.Equal(t, "RULE-B", vulns[0].(map[string]any)["name"])

	// The registry holds one converter instance; the next run states neither.
	report, err = runGitLabExport(t, "--to", "gitlab-sast")
	require.NoError(t, err)
	assert.Equal(t, "15.0.7", report["version"])
	assert.Len(t, report["vulnerabilities"], 2)
}

func TestHdfToGitLabSASTConverter_RefusesBadChoices(t *testing.T) {
	_, err := runGitLabExport(t, "--to", "gitlab-sast@15.0.6")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `unsupported GitLab report schema version "15.0.6"; supported: 15.0.7, 15.1.4, 15.2.5`)

	_, err = runGitLabExport(t, "--to", "gitlab-sast", "--baseline", "site-c")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `no baseline named "site-c"; the document has: site-a, site-b`)

	_, err = runGitLabExport(t, "--to", "sarif", "--baseline", "site-a")
	require.Error(t, err)
	assert.Equal(t, "--baseline does not apply to --to sarif", err.Error())
}

func TestHdfToGitLabSASTConverter_DetailsOnlyWithTheFlag(t *testing.T) {
	converter, err := GetConverter("hdf", "gitlab-sast")
	require.NoError(t, err)
	_, ok := converter.(HDFDetailsSetter)
	assert.True(t, ok, "--gitlab-hdf-details reaches it")

	report, err := runGitLabExport(t, "--to", "gitlab-sast", "--gitlab-hdf-details")
	require.NoError(t, err)
	for _, v := range report["vulnerabilities"].([]any) {
		assert.Contains(t, v.(map[string]any), "details", "each requirement's first finding")
	}

	// The registry holds one converter instance; the next run does not ask.
	report, err = runGitLabExport(t, "--to", "gitlab-sast")
	require.NoError(t, err)
	for _, v := range report["vulnerabilities"].([]any) {
		assert.NotContains(t, v.(map[string]any), "details")
	}

	_, err = runGitLabExport(t, "--to", "sarif", "--gitlab-hdf-details")
	require.Error(t, err)
	assert.Equal(t, "--gitlab-hdf-details does not apply to --to sarif", err.Error())
}

// HDF from another tool goes to a GitLab report and back through the CLI, whose
// fidelity check must count the requirements the reader restores from
// details["hdf"] (21), not the findings that carry them (73).
func TestHdfToGitLabSASTConverter_RoundTripThroughTheCLI(t *testing.T) {
	dir := t.TempDir()
	input := "../../../../hdf-converters/converters/sarif-to-hdf/fixtures/expected/sarif_input.sarif.hdf.json"
	report := filepath.Join(dir, "gl-sast-report.json")
	back := filepath.Join(dir, "back.hdf.json")

	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", "--to", "gitlab-sast", "--gitlab-hdf-details", input, "-o", report})
	require.NoError(t, cmd.Execute())
	cmd = NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "gitlab", report, "-o", back})
	require.NoError(t, cmd.Execute())

	written, err := os.ReadFile(filepath.Clean(back))
	require.NoError(t, err)
	var doc struct {
		Baselines []struct {
			Requirements []json.RawMessage `json:"requirements"`
		} `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(written, &doc))
	require.Len(t, doc.Baselines, 1)
	assert.Len(t, doc.Baselines[0].Requirements, 21)
}

// ADR-0027 §2: --project-root, else $CI_PROJECT_DIR, turns the runner's file
// URIs (OSV-Scanner through SARIF; the case reported on #685) into repository paths.
func TestHdfToGitLabSASTConverter_ProjectRoot(t *testing.T) {
	const checkout = "/home/runner/work/hdf-libs/hdf-libs"
	input := "../../../../hdf-converters/converters/sarif-to-hdf/fixtures/expected/osv-scanner-2.5.1.sarif.hdf.json"
	run := func(args ...string) ([]string, error) {
		out := filepath.Join(t.TempDir(), "gl-sast-report.json")
		cmd := NewRootCmd()
		cmd.SetArgs(append([]string{"convert", "--from", "hdf", input, "-o", out}, args...))
		if err := cmd.Execute(); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(filepath.Clean(out))
		require.NoError(t, err)
		var report map[string]any
		require.NoError(t, json.Unmarshal(raw, &report))
		var files []string
		for _, v := range report["vulnerabilities"].([]any) {
			files = append(files, v.(map[string]any)["location"].(map[string]any)["file"].(string))
		}
		return files, nil
	}
	t.Setenv("CI_PROJECT_DIR", "")

	byFlag, err := run("--to", "gitlab-sast", "--project-root", checkout)
	require.NoError(t, err)
	assert.Equal(t, []string{"pnpm-lock.yaml", "pnpm-lock.yaml", "pnpm-lock.yaml", "pnpm-lock.yaml", "pnpm-lock.yaml"}, byFlag)

	t.Setenv("CI_PROJECT_DIR", checkout)
	byEnv, err := run("--to", "gitlab-sast")
	require.NoError(t, err)
	assert.Equal(t, byFlag, byEnv, "the CI job's checkout is the default")
	cmd := NewRootCmd()
	cmd.SetArgs([]string{"convert", "--from", "hdf", input, "--to", "csv", "-o", filepath.Join(t.TempDir(), "out.csv")})
	require.NoError(t, cmd.Execute(), "a root from the environment is no mistake for another target")

	t.Setenv("CI_PROJECT_DIR", "")
	noRoot, err := run("--to", "gitlab-sast")
	require.NoError(t, err)
	require.Len(t, noRoot, 5)
	assert.Equal(t, "home/runner/work/hdf-libs/hdf-libs/pnpm-lock.yaml", noRoot[0])

	_, err = run("--to", "sarif", "--project-root", checkout)
	require.Error(t, err)
	assert.Equal(t, "--project-root does not apply to --to sarif", err.Error())
}
