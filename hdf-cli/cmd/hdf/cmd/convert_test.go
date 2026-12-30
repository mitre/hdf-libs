package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFormatVersion(t *testing.T) {
	tests := []struct {
		input       string
		wantFormat  string
		wantVersion string
	}{
		{"sarif", "sarif", ""},
		// Still parsed, though the SARIF converter refuses 2.0: splitting the
		// specifier and deciding whether the version is supported are separate steps.
		{"sarif@2.0", "sarif", "2.0"},
		{"hdf@1", "hdf", "1"},
		{"hdf@2", "hdf", "2"},
		{"@sec", "@sec", ""},      // single @ at start — no split (idx <= 0)
		{"@sec@v1", "@sec", "v1"}, // split on last @
		{"", "", ""},              // empty string
		{"cyclonedx@1.5", "cyclonedx", "1.5"},
		{"format@", "format", ""}, // trailing @ with empty version
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			format, version := parseFormatVersion(tt.input)
			assert.Equal(t, tt.wantFormat, format, "format mismatch")
			assert.Equal(t, tt.wantVersion, version, "version mismatch")
		})
	}
}

func TestConvertCommand_ArgValidation(t *testing.T) {
	// Note: Cobra's Args validation errors are returned but not printed
	// when SilenceErrors is true, so we only check wantErr, not wantErrMsg
	runCLITests(t, []cliTest{
		{name: "no args", args: []string{"convert"}, wantErr: true},
		{name: "too many positional args", args: []string{"convert", "file1.json", "file2.json"}, wantErr: true},
	})
}

func TestConvertCommand_UnsupportedFormats(t *testing.T) {
	fixture := legacyhdfFixturePath(t, "input/minimal.json")

	runCLITests(t, []cliTest{
		{name: "unknown source format", args: []string{"convert", "--from", "unknown", "--to", "hdf", fixture}, wantErr: true},
		{name: "unknown dest format", args: []string{"convert", "--from", "legacyhdf", "--to", "unknown", fixture}, wantErr: true},
		{name: "both unknown", args: []string{"convert", "--from", "foo", "--to", "bar", fixture}, wantErr: true},
	})
}

func TestConvertCommand_FileNotFound(t *testing.T) {
	runCLITests(t, []cliTest{
		{name: "nonexistent file", args: []string{"convert", "--from", "legacyhdf", "--to", "hdf", "nonexistent.json"}, wantErr: true, wantErrMsg: "not found"},
	})
}

func TestConvertCommand_BasicConversion(t *testing.T) {
	fixture := legacyhdfFixturePath(t, "input/minimal.json")

	stdout, stderr, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", fixture)
	if err != nil {
		t.Errorf("convert command failed: %v (stderr: %s)", err, stderr)
		return
	}

	// Verify output is valid JSON with v2.0 structure
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Errorf("output is not valid JSON: %v", err)
		return
	}

	if _, ok := result["baselines"]; !ok {
		t.Error("output missing 'baselines' field")
	}
	if _, ok := result["components"]; !ok {
		t.Error("output missing 'targets' field")
	}
}

func TestConvertCommand_CaseInsensitive(t *testing.T) {
	fixture := legacyhdfFixturePath(t, "input/minimal.json")

	tests := []struct {
		name   string
		source string
		dest   string
	}{
		{"lowercase", "legacyhdf", "hdf"},
		{"uppercase", "LEGACYHDF", "HDF"},
		{"mixed case", "LegacyHDF", "HDF"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, _, err := executeCommand("convert", "--from", tt.source, "--to", tt.dest, fixture)
			if err != nil {
				t.Errorf("convert %s to %s failed: %v", tt.source, tt.dest, err)
				return
			}

			var result map[string]interface{}
			if err := json.Unmarshal([]byte(stdout), &result); err != nil {
				t.Errorf("output is not valid JSON: %v", err)
			}
		})
	}
}

func TestConvertCommand_OutputToFile(t *testing.T) {
	fixture := legacyhdfFixturePath(t, "input/minimal.json")
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "output.json")

	_, stderr, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", fixture, "-o", outputPath)
	if err != nil {
		t.Errorf("convert command failed: %v (stderr: %s)", err, stderr)
		return
	}

	// Verify output file exists
	if _, err := os.Stat(outputPath); os.IsNotExist(err) {
		t.Error("output file was not created")
		return
	}

	// Verify output file is valid JSON
	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Errorf("failed to read output file: %v", err)
		return
	}

	var result map[string]interface{}
	if err := json.Unmarshal(data, &result); err != nil {
		t.Errorf("output file is not valid JSON: %v", err)
	}
}

func TestConvertCommand_InvalidInput(t *testing.T) {
	// Create a temp file with invalid content
	tmpDir := t.TempDir()
	invalidFile := filepath.Join(tmpDir, "invalid.json")
	if err := os.WriteFile(invalidFile, []byte("not valid json"), 0o600); err != nil {
		t.Fatalf("failed to create invalid file: %v", err)
	}

	_, _, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", invalidFile)
	if err == nil {
		t.Error("expected error for invalid input, got nil")
	}
}

func TestConvertCommand_Help(t *testing.T) {
	stdout, _, _ := executeCommand("convert", "--help")

	// Should show usage examples
	if !strings.Contains(stdout, "legacyhdf") {
		t.Error("help should mention legacyhdf format")
	}
	if !strings.Contains(stdout, "to") {
		t.Error("help should mention 'to' keyword")
	}
}

func TestConvertCommand_ListsConverters(t *testing.T) {
	stdout, _, _ := executeCommand("convert", "--help")

	// Should list available conversions
	if !strings.Contains(strings.ToLower(stdout), "legacyhdf") {
		t.Error("help should list legacyhdf converter")
	}
}

func TestConvertCommand_ErrorMessages(t *testing.T) {
	// These tests exercise the three switch cases in buildConverterNotFoundError:
	//   case len(sourceDestinations) > 0: source format is known, dest is unknown
	//   case len(destSources) > 0:        dest format is known, source is unknown
	//   default:                           neither format is recognized
	//
	// The error is emitted to stderr via executeCommand's "Error: %v" wrapper.
	fixture := legacyhdfFixturePath(t, "input/minimal.json")

	tests := []struct {
		name       string
		src        string
		dst        string
		wantErrMsg string
	}{
		{
			name:       "known source unknown dest (sourceDestinations>0 branch)",
			src:        "legacyhdf",
			dst:        "unknown",
			wantErrMsg: "legacyhdf",
		},
		{
			name:       "unknown source known dest (destSources>0 branch)",
			src:        "unknown",
			dst:        "hdf",
			wantErrMsg: "hdf",
		},
		{
			name:       "both unknown (default branch)",
			src:        "foo",
			dst:        "bar",
			wantErrMsg: "foo",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, err := executeCommand("convert", "--from", tt.src, "--to", tt.dst, fixture)
			if err == nil {
				t.Fatalf("expected error for %s->%s, got nil", tt.src, tt.dst)
			}
			if !strings.Contains(stderr, tt.wantErrMsg) {
				t.Errorf("stderr = %q, expected to contain %q", stderr, tt.wantErrMsg)
			}
		})
	}
}

func TestConvertCommand_OverwriteProtection(t *testing.T) {
	fixture := legacyhdfFixturePath(t, "input/minimal.json")

	t.Run("same input and output path returns error", func(t *testing.T) {
		_, stderr, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", fixture, "-o", fixture)
		require.Error(t, err, "expected error when output path matches input path")
		assert.Contains(t, stderr, "would overwrite input file")
		assert.Contains(t, stderr, "--force")
	})

	t.Run("relative vs absolute same path returns error", func(t *testing.T) {
		// Create a temp file that we can reference both ways
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "input.json")
		data, err := os.ReadFile(fixture)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(tmpFile, data, 0o600))

		// Use the absolute path as input and construct a relative-looking equivalent
		// by using the same absolute path (filepath.Abs normalizes both)
		_, _, err = executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", tmpFile, "-o", tmpFile)
		require.Error(t, err, "expected error when output path resolves to same file as input")
	})

	t.Run("force flag allows same path", func(t *testing.T) {
		tmpDir := t.TempDir()
		tmpFile := filepath.Join(tmpDir, "input.json")
		data, err := os.ReadFile(fixture)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(tmpFile, data, 0o600))

		_, _, err = executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", "--force", tmpFile, "-o", tmpFile)
		require.NoError(t, err, "expected --force to allow overwriting input file")
	})

	t.Run("different paths work normally", func(t *testing.T) {
		tmpDir := t.TempDir()
		outputPath := filepath.Join(tmpDir, "output.json")

		_, _, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", fixture, "-o", outputPath)
		require.NoError(t, err, "expected different paths to work normally")

		// Verify output was written
		_, err = os.Stat(outputPath)
		require.NoError(t, err, "output file should exist")
	})

	t.Run("stdout output skips overwrite check", func(t *testing.T) {
		// No output path (stdout) should not trigger overwrite check
		_, _, err := executeCommand("convert", "--from", "legacyhdf", "--to", "hdf", fixture)
		require.NoError(t, err, "stdout output should not trigger overwrite check")
	})
}

// TestConvertCommand_AlreadyHDF covers the UX for native-HDF input (a baselines[]
// document). Auto-detection fingerprints these as the HDF passthrough; the convert
// routing must not attempt an hdf→hdf no-op or dump the converter registry.
func TestConvertCommand_AlreadyHDF(t *testing.T) {
	fixture := converterFixturePath(t, "hdf-to-xccdf", "input/minimal.json")

	t.Run("no --to prints export guidance, not a registry dump", func(t *testing.T) {
		_, stderr, err := executeCommand("convert", fixture)
		require.Error(t, err, "expected guidance error for already-HDF input with no --to")
		assert.Contains(t, stderr, "already HDF", "should tell the user the input is already HDF")
		assert.Contains(t, stderr, "--to", "should point the user at --to")
		// Should list real export targets, not the full ingest registry.
		assert.Contains(t, stderr, "xccdf")
		assert.Contains(t, stderr, "csv")
		// Must NOT spill the "convert to hdf" ingest list or the stale passthrough id.
		assert.NotContains(t, stderr, "Formats that can convert to")
		assert.NotContains(t, stderr, "hdf-v2-passthrough")
		assert.NotContains(t, stderr, "hdf-passthrough")
	})

	t.Run("explicit --to export resolves auto-detected hdf source", func(t *testing.T) {
		stdout, stderr, err := executeCommand("convert", fixture, "--to", "xccdf")
		require.NoErrorf(t, err, "auto-detected HDF → xccdf should succeed (stderr: %s)", stderr)
		assert.Contains(t, stdout, "<?xml", "xccdf export should produce XML")
		// Detection banner uses the corrected label, not the stale "HDF v2".
		assert.Contains(t, stderr, "Detected: HDF ")
		assert.NotContains(t, stderr, "HDF v2")
	})

	t.Run("explicit --to hdf still allows passthrough", func(t *testing.T) {
		stdout, stderr, err := executeCommand("convert", fixture, "--to", "hdf")
		require.NoErrorf(t, err, "explicit hdf→hdf passthrough should succeed (stderr: %s)", stderr)
		var result map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &result))
		assert.Contains(t, result, "baselines")
	})
}

func TestCheckOutputOverwritesInput(t *testing.T) {
	t.Run("same absolute paths", func(t *testing.T) {
		err := checkOutputOverwritesInput("/tmp/test.json", "/tmp/test.json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite input file")
	})

	t.Run("different paths", func(t *testing.T) {
		err := checkOutputOverwritesInput("/tmp/input.json", "/tmp/output.json")
		require.NoError(t, err)
	})

	t.Run("paths that normalize to same file", func(t *testing.T) {
		// /tmp/foo/../test.json normalizes to /tmp/test.json
		err := checkOutputOverwritesInput("/tmp/test.json", "/tmp/foo/../test.json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "would overwrite input file")
	})
}

// On conversion, a componentless output is a legitimate result — a source that
// names no target yields no component — so an unapplied --component-id warns and
// the conversion still succeeds. `hdf label set` refuses the same case, because
// there the document is the thing the user pointed at.
func TestConvertComponentID_NoComponentsWarnsAndStillWrites(t *testing.T) {
	const componentID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	input := converterFixturePath(t, "gosec-to-hdf", "input/real.json")
	out := filepath.Join(t.TempDir(), "out.json")

	_, stderr, err := executeCommand("convert", "--from", "gosec", input, "-o", out, "--component-id", componentID)
	require.NoError(t, err, "a converter that produces no component must not fail the conversion")
	assert.Contains(t, stderr, "no components")
	assert.Contains(t, stderr, "--component-id")

	data, readErr := os.ReadFile(out)
	require.NoError(t, readErr)
	assert.NotContains(t, string(data), componentID, "nothing was stamped, and the output must not pretend otherwise")
	assert.NotContains(t, string(data), `"components"`)
}

func TestConvertCommand_HDFOnlyFlagsRejectedForOtherTargets(t *testing.T) {
	input := converterFixturePath(t, "hdf-to-html", "input/rich.json")
	second := converterFixturePath(t, "hdf-to-html", "input/finding-detail.json")
	const componentID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	flagCases := []struct {
		flag string
		args []string
	}{
		{"labels", []string{"--labels", "env=prod"}},
		{"component-id", []string{"--component-id", componentID}},
	}

	t.Run("single input", func(t *testing.T) {
		for _, tc := range flagCases {
			t.Run(tc.flag, func(t *testing.T) {
				out := filepath.Join(t.TempDir(), "report.html")
				_, _, err := executeCommand(append([]string{"convert", input, "--to", "html", "-o", out}, tc.args...)...)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--"+tc.flag+" applies to --to hdf only, not --to html")
				assert.NoFileExists(t, out)
			})
		}
	})

	t.Run("combined report", func(t *testing.T) {
		for _, tc := range flagCases {
			t.Run(tc.flag, func(t *testing.T) {
				out := filepath.Join(t.TempDir(), "report.html")
				_, _, err := executeCommand(append([]string{"convert", input, second, "--to", "html", "-o", out}, tc.args...)...)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--"+tc.flag+" applies to --to hdf only, not --to html")
				assert.NoFileExists(t, out)
			})
		}
	})

	t.Run("one report per input", func(t *testing.T) {
		outDir := filepath.Join(t.TempDir(), "reports") + string(filepath.Separator)
		_, _, err := executeCommand("convert", input, second, "--to", "html", "-o", outDir, "--labels", "env=prod")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--labels applies to --to hdf only, not --to html")
		assert.NoDirExists(t, outDir, "the flag is refused before any file is converted")
	})

	t.Run("an HDF target still takes them", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out.json")
		_, _, err := executeCommand("convert", input, "--to", "hdf", "-o", out,
			"--labels", "env=prod", "--component-id", componentID)
		require.NoError(t, err)
		data, readErr := os.ReadFile(out)
		require.NoError(t, readErr)
		assert.Contains(t, string(data), `"env": "prod"`)
		assert.Contains(t, string(data), componentID)
	})
}

// testSystemYAML is a system file the loader validates against the hdf-system
// schema on every load, so each test applies a document the schema admits. The
// emass and aws ids are unquoted on purpose: YAML would read them as numbers.
const testSystemYAML = `name: Enterprise Portal Production
labels:
  system: Portal
  environment: production
externalIds:
  emass: 1234
  aws: 012345670123
components:
  - name: Engineering workstations
    type: host
    componentId: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    targetSelector:
      labels.rbacGroupName: Engineering
    labels:
      tier: workstation
      provider: aws
      environment: production-eng
      healthStatus: degraded
    externalIds:
      cmdb: CI-0042
      mde: system-mde
  - name: DatabaseTier
    type: database
    componentId: 11111111-2222-3333-4444-555555555555
`

const (
	systemFlagArg       = "--system"
	engineeringID       = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	mdeWorkstation      = "workstation01.corp.contoso.com"
	mdeSource           = "msft-defender-endpoint"
	unmatchedMDEWarning = `Warning: results component "server02.corp.contoso.com": matches no system component, ` +
		`so only the system's root values apply`
)

func writeSystemFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc
}

func namedComponent(t *testing.T, components any, name string) map[string]any {
	t.Helper()
	list, ok := components.([]any)
	require.True(t, ok, "components is not an array")
	for _, raw := range list {
		if comp, ok := raw.(map[string]any); ok && comp["name"] == name {
			return comp
		}
	}
	t.Fatalf("no component named %q", name)
	return nil
}

// field returns holder[key] as an object, failing the test rather than panicking.
func field(t *testing.T, holder any, key string) map[string]any {
	t.Helper()
	object, ok := holder.(map[string]any)
	require.True(t, ok, "not an object holding %s", key)
	value, ok := object[key].(map[string]any)
	require.True(t, ok, "%s is not an object", key)
	return value
}

// carriedComponent returns the first component a v2 document carries.
func carriedComponent(t *testing.T, passthrough map[string]any) map[string]any {
	t.Helper()
	list, ok := passthrough["hdf_components"].([]any)
	require.True(t, ok && len(list) > 0, "no carried components")
	comp, ok := list[0].(map[string]any)
	require.True(t, ok)
	return comp
}

func convertMDE(t *testing.T, extra ...string) (map[string]any, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.json")
	args := append([]string{"convert", "--from", mdeSource,
		converterFixturePath(t, "msft-defender-endpoint-to-hdf", "input/sample.json"), "-o", out}, extra...)
	_, stderr, err := executeCommand(args...)
	require.NoError(t, err, stderr)
	return readJSONMap(t, out), stderr
}

var systemRootLabels = map[string]any{"system": "Portal", "environment": "production"}
var systemRootExternalIDs = map[string]any{"emass": "1234", "aws": "012345670123"}

func TestConvert_SystemFileRootValuesOnResultsWithNoComponents(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	system := writeSystemFile(t, "system.yml", testSystemYAML)
	out := filepath.Join(t.TempDir(), "out.json")

	_, stderr, err := executeCommand("convert", "--from", "semgrep",
		converterFixturePath(t, "semgrep-to-hdf", "input/real.json"), systemFlagArg, system, "-o", out)
	require.NoError(t, err, stderr)

	doc := readJSONMap(t, out)
	assert.Equal(t, systemRootLabels, doc["labels"])
	assert.Equal(t, systemRootExternalIDs, doc["externalIds"], "an unquoted YAML id keeps its source text")
	assert.NotContains(t, doc, "components")
	assert.NotContains(t, stderr, "Warning: results")
}

func TestConvert_SystemFileMatchedComponentGetsValuesUnmatchedAreWarned(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	doc, stderr := convertMDE(t, systemFlagArg, writeSystemFile(t, "system.yaml", testSystemYAML))

	matched := namedComponent(t, doc["components"], mdeWorkstation)
	assert.Equal(t, map[string]any{
		"healthStatus": "active", "onboardingStatus": "onboarded", "provider": "azure",
		"rbacGroupName": "Engineering", "tier": "workstation", "environment": "production-eng",
	}, matched["labels"])
	assert.Equal(t, map[string]any{"mde": "222e6dd8c833c8a052ea231ec1b19adaf497b625", "cmdb": "CI-0042"},
		matched["externalIds"])

	unmatched := namedComponent(t, doc["components"], "server02.corp.contoso.com")
	assert.Equal(t, map[string]any{"mde": "333e6dd8c833c8a052ea231ec1b19adaf497b625"}, unmatched["externalIds"])
	assert.NotContains(t, unmatched["labels"], "tier")
	assert.Contains(t, stderr, unmatchedMDEWarning)
	assert.Equal(t, systemRootLabels, doc["labels"])
}

func TestConvert_SystemFilePrecedence(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	doc, stderr := convertMDE(t, systemFlagArg, writeSystemFile(t, "system.yml", testSystemYAML),
		"--labels", "provider=gcp,environment=staging")

	t.Run("--labels over the scanner", func(t *testing.T) {
		assert.Contains(t, stderr, `Warning: results component "workstation01.corp.contoso.com": `+
			`label "provider" takes the --labels value "gcp" over the scanner's "azure"`)
		assert.Equal(t, "gcp", field(t, namedComponent(t, doc["components"], "laptop03.corp.contoso.com"), "labels")["provider"])
	})
	t.Run("--labels over the system file", func(t *testing.T) {
		assert.Contains(t, stderr, `Warning: results component "workstation01.corp.contoso.com": `+
			`label "environment" keeps the --labels value "staging" over the system file's "production-eng"`)
		assert.Contains(t, stderr, `Warning: results component "workstation01.corp.contoso.com": `+
			`label "provider" keeps the --labels value "gcp" over the system file's "aws"`)
	})
	t.Run("the scanner over the system file", func(t *testing.T) {
		assert.Contains(t, stderr, `Warning: results component "workstation01.corp.contoso.com": `+
			`label "healthStatus" keeps the document's value "active" over the system file's "degraded"`)
		assert.Contains(t, stderr, `Warning: results component "workstation01.corp.contoso.com": `+
			`external ID "mde" keeps the document's value "222e6dd8c833c8a052ea231ec1b19adaf497b625" over the system file's "system-mde"`)
	})

	labels := field(t, namedComponent(t, doc["components"], mdeWorkstation), "labels")
	assert.Equal(t, map[string]any{
		"healthStatus": "active", "onboardingStatus": "onboarded", "provider": "gcp",
		"rbacGroupName": "Engineering", "tier": "workstation", "environment": "staging",
	}, labels)
}

func TestConvert_SystemFileFromEnvironment(t *testing.T) {
	fromEnv := writeSystemFile(t, "env.yml", testSystemYAML)
	fromFlag := writeSystemFile(t, "flag.yml", strings.Replace(testSystemYAML, "system: Portal", "system: Flagged", 1))
	semgrep := converterFixturePath(t, "semgrep-to-hdf", "input/real.json")
	convertSemgrep := func(t *testing.T, extra ...string) map[string]any {
		t.Helper()
		out := filepath.Join(t.TempDir(), "out.json")
		_, stderr, err := executeCommand(append([]string{"convert", "--from", "semgrep", semgrep, "-o", out}, extra...)...)
		require.NoError(t, err, stderr)
		return readJSONMap(t, out)
	}

	t.Run("applies when --system is not given", func(t *testing.T) {
		t.Setenv(systemFileEnv, fromEnv)
		assert.Equal(t, systemRootLabels, convertSemgrep(t)["labels"])
	})
	t.Run("--system wins when given", func(t *testing.T) {
		t.Setenv(systemFileEnv, fromEnv)
		assert.Equal(t, "Flagged", field(t, convertSemgrep(t, systemFlagArg, fromFlag), "labels")["system"])
	})
	t.Run("an empty --system turns it off", func(t *testing.T) {
		t.Setenv(systemFileEnv, fromEnv)
		assert.NotContains(t, convertSemgrep(t, systemFlagArg, ""), "labels")
	})
	t.Run("an invalid file is an error naming it and its source", func(t *testing.T) {
		bad := writeSystemFile(t, "bad.yml", "name: no components\n")
		t.Setenv(systemFileEnv, bad)
		out := filepath.Join(t.TempDir(), "out.json")
		_, _, err := executeCommand("convert", "--from", "semgrep", semgrep, "-o", out)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "$HDF_SYSTEM_FILE: "+bad+": not a valid hdf-system document")
		assert.NoFileExists(t, out)

		_, _, err = executeCommand("convert", "--from", "semgrep", semgrep, "-o", out, systemFlagArg, bad)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--system: "+bad+": not a valid hdf-system document")
	})
}

func TestConvert_SystemFileOnlyForHDFTargets(t *testing.T) {
	input := converterFixturePath(t, "hdf-to-html", "input/rich.json")
	t.Run("--system is refused for another target", func(t *testing.T) {
		t.Setenv(systemFileEnv, "")
		out := filepath.Join(t.TempDir(), "report.html")
		_, _, err := executeCommand("convert", input, "--to", "html", "-o", out,
			systemFlagArg, writeSystemFile(t, "system.yml", testSystemYAML))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--system applies to --to hdf only, not --to html")
		assert.NoFileExists(t, out)
	})
	t.Run("$HDF_SYSTEM_FILE is not read for another target", func(t *testing.T) {
		t.Setenv(systemFileEnv, filepath.Join(t.TempDir(), "missing.yml"))
		out := filepath.Join(t.TempDir(), "report.html")
		_, stderr, err := executeCommand("convert", input, "--to", "html", "-o", out)
		require.NoError(t, err, stderr)
		assert.FileExists(t, out)
	})
}

func TestConvert_SystemFileOnABaselineIsWarnedNotApplied(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	out := filepath.Join(t.TempDir(), "baseline.json")
	_, stderr, err := executeCommand("convert", "--from", "xccdf-benchmark",
		converterFixturePath(t, "xccdf-results-to-hdf", "input/benchmark-minimal-1.1.xml"), "-o", out,
		systemFlagArg, writeSystemFile(t, "system.yml", testSystemYAML))
	require.NoError(t, err, stderr)
	assert.Contains(t, stderr, "Warning: the system file was not applied: document is not an hdf-results document")
	assert.NotContains(t, readJSONMap(t, out), "labels")
}

// On --to hdf@2 the components live in passthrough.hdf_components, so --labels,
// --component-id and the system file must be applied before the version step.
func TestConvert_LabelsComponentIDAndSystemApplyOnHDF2(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	out := filepath.Join(t.TempDir(), "v2.json")
	_, stderr, err := executeCommand("convert", "--from", "grype",
		converterFixturePath(t, "grype-to-hdf", "input/debian-12.json"), "--to", "hdf@2", "-o", out,
		"--labels", "env=prod", "--component-id", engineeringID,
		systemFlagArg, writeSystemFile(t, "system.yml", testSystemYAML))
	require.NoError(t, err, stderr)
	assert.NotContains(t, stderr, "--component-id was not applied")

	passthrough := field(t, readJSONMap(t, out), "passthrough")
	carried := carriedComponent(t, passthrough)
	assert.Equal(t, engineeringID, carried["componentId"])
	assert.Equal(t, map[string]any{
		"architecture": "amd64", "env": "prod", "tier": "workstation", "provider": "aws",
		"environment": "production-eng", "healthStatus": "degraded",
	}, carried["labels"], "matched by the componentId --component-id set")
	assert.Equal(t, map[string]any{"cmdb": "CI-0042", "mde": "system-mde"}, carried["externalIds"])

	root := field(t, passthrough, "hdf_root")
	assert.Equal(t, systemRootLabels, root["labels"])
	assert.Equal(t, systemRootExternalIDs, root["externalIds"])
}

func TestConvert_LabelsAndComponentIDApplyOnHDF2(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	out := filepath.Join(t.TempDir(), "v2.json")
	_, stderr, err := executeCommand("convert", "--from", "grype",
		converterFixturePath(t, "grype-to-hdf", "input/debian-12.json"), "--to", "hdf@2", "-o", out,
		"--labels", "env=prod", "--component-id", engineeringID)
	require.NoError(t, err, stderr)

	passthrough := field(t, readJSONMap(t, out), "passthrough")
	carried := carriedComponent(t, passthrough)
	assert.Equal(t, engineeringID, carried["componentId"])
	assert.Equal(t, map[string]any{"architecture": "amd64", "env": "prod"}, carried["labels"])
	assert.NotContains(t, passthrough, "hdf_root", "no system file, no root values")
}

// An hdf@2 input converted to hdf@2 with --labels goes up to v3, takes the label,
// and comes back down, rather than passing through untouched.
func TestConvert_LabelsOnHDF2ToHDF2(t *testing.T) {
	t.Setenv(systemFileEnv, "")
	v2 := filepath.Join(t.TempDir(), "v2.json")
	_, stderr, err := executeCommand("convert", "--from", "grype",
		converterFixturePath(t, "grype-to-hdf", "input/debian-12.json"), "--to", "hdf@2", "-o", v2)
	require.NoError(t, err, stderr)

	out := filepath.Join(t.TempDir(), "again.json")
	_, stderr, err = executeCommand("convert", "--from", "hdf@2", v2, "--to", "hdf@2", "-o", out, "--labels", "env=prod")
	require.NoError(t, err, stderr)
	carried := carriedComponent(t, field(t, readJSONMap(t, out), "passthrough"))
	assert.Equal(t, map[string]any{"architecture": "amd64", "env": "prod"}, carried["labels"])
}

func TestApplyConvertValues_RefusesADocumentItCannotWriteOn(t *testing.T) {
	_, err := applyConvertValues([]byte(`{"components": 1}`), map[string]string{"env": "prod"}, "", nil)
	require.EqualError(t, err, "failed to apply labels: components field is not an array")

	_, err = applyConvertValues([]byte(`{"components": [1]}`), nil, engineeringID, nil)
	require.EqualError(t, err, "failed to apply component-id: component at index 0 is not an object")

	_, err = applySystemFile([]byte(`{"baselines": [], "labels": "x"}`), &hdfdoc.System{
		Labels: map[string]string{"env": "prod"},
	}, hdfdoc.Caller{})
	require.EqualError(t, err, "failed to apply the system file: results root: labels is not an object")
}

func TestConvertCommand_HelpDescribesTheSystemFile(t *testing.T) {
	stdout, _, err := executeCommand("convert", "--help")
	require.NoError(t, err)
	for _, want := range []string{
		"--system <file> (default $HDF_SYSTEM_FILE) writes an hdf-system file's labels",
		"hdf convert --from semgrep semgrep.json --system system.yml -o results.json",
	} {
		assert.Contains(t, stdout, want)
	}
}
