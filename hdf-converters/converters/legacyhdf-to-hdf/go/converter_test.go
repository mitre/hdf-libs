package legacyhdf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countProfileControls counts control OBJECTS under every profiles[].controls[]
// array in raw v1 HDF, walking generic JSON independent of the converter's
// typed structs. It deliberately skips groups[].controls[] (those hold bare
// control-ID strings, not control objects, and would double-count), so on a
// single-profile document the result equals the emission unit: one requirement
// per source control. Overlay documents flatten/dedupe on conversion, so this
// raw count only anchors single-profile fixtures.
func countProfileControls(t *testing.T, input []byte) int {
	t.Helper()
	var doc struct {
		Profiles []struct {
			Controls []map[string]interface{} `json:"controls"`
		} `json:"profiles"`
	}
	require.NoError(t, json.Unmarshal(input, &doc), "count profile controls: invalid JSON")
	n := 0
	for i := range doc.Profiles {
		n += len(doc.Profiles[i].Controls)
	}
	return n
}

// getFixturesDir returns the path to the fixtures directory
func getFixturesDir() string {
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "..", "fixtures")
}

// getOutputDir returns the path to the test output directory
func getOutputDir() string {
	_, filename, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(filename), "..", "..", "..", "test-output", "differential", "go", "legacyhdf")
}

// sharedOrLocalInputPath resolves a fixture name to an on-disk path. Fixtures
// migrated to @mitre/hdf-fixtures (per bead hdf-libs-e95o) get materialized to
// a per-test temp file from their embedded bytes; others fall through to the
// converter's local fixtures dir. Keeps the existing `os.ReadFile(inputPath)`
// pattern at call sites working unchanged.
func sharedOrLocalInputPath(t *testing.T, name string) string {
	t.Helper()
	var data []byte
	switch name {
	case "ubi9-scan.json":
		data = fixtures.Inspec.Ubi9Scan
	case "container-scan.json":
		data = fixtures.Inspec.ContainerScan
	case "three-layer-overlay.json":
		data = fixtures.Inspec.ThreeLayerOverlay
	case "wrapper.json":
		data = fixtures.Inspec.Wrapper
	default:
		return filepath.Join(getFixturesDir(), "input", name)
	}
	tmpFile := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(tmpFile, data, 0644))
	return tmpFile
}

// sharedLegacyInput supplies input bytes for the golden fixtures whose source
// lives in @mitre/hdf-fixtures; local fixtures (minimal.json) fall through to
// fixtures/input/ via the (nil,false) return.
func sharedLegacyInput(inputName string) ([]byte, bool) {
	switch inputName {
	case "ubi9-scan.json":
		return fixtures.Inspec.Ubi9Scan, true
	case "container-scan.json":
		return fixtures.Inspec.ContainerScan, true
	case "three-layer-overlay.json":
		return fixtures.Inspec.ThreeLayerOverlay, true
	case "wrapper.json":
		return fixtures.Inspec.Wrapper, true
	default:
		return nil, false
	}
}

// TestSnapshots asserts the converter reproduces every fixtures/expected/
// golden under the shared TS↔Go snapshot harness. startTime is input-derived
// (v1 carries start_time) and deterministic, so nothing is masked beyond the
// always-masked document timestamp.
func TestSnapshots(t *testing.T) {
	shared.RunSnapshotTestsWithInput(t, "legacyhdf-to-hdf", func(input []byte) (interface{}, error) {
		var v1 LegacyHDFResults
		if err := json.Unmarshal(input, &v1); err != nil {
			return nil, err
		}
		return ConvertLegacyHDF(&v1, "1.0.0"), nil
	}, sharedLegacyInput)
}

func TestConvertV1ToV2_Minimal(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "minimal.json")

	// Load input
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err, "Failed to read input file")

	var v1 LegacyHDFResults
	err = json.Unmarshal(inputData, &v1)
	require.NoError(t, err, "Failed to unmarshal input")

	// Convert
	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	// Write output for differential testing
	outputDir := getOutputDir()
	err = os.MkdirAll(outputDir, 0755)
	require.NoError(t, err, "Failed to create output directory")

	outputData, err := json.MarshalIndent(v2, "", "  ")
	require.NoError(t, err, "Failed to marshal output")

	err = os.WriteFile(filepath.Join(outputDir, "minimal.json"), outputData, 0644)
	require.NoError(t, err, "Failed to write output file")

	// Basic structural checks
	require.NotNil(t, v2.Baselines)
	require.NotNil(t, v2.Components)
	assert.Len(t, v2.Components, 1)
	assert.Equal(t, hdf.Host, v2.Components[0].Type)
}

func TestConvertV1ToV2_Tool(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "minimal.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	err = json.Unmarshal(inputData, &v1)
	require.NoError(t, err)

	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	require.NotNil(t, v2.Tool)
	require.NotNil(t, v2.Tool.Name)
	assert.Equal(t, "Heimdall Data Format v1", *v2.Tool.Name)
	assert.Nil(t, v2.Tool.Version)
	assert.Nil(t, v2.Tool.Format)
}

// v1WithResultTimes builds a minimal v1 document whose controls carry the given
// result start_times, for exercising document-metadata derivation.
func v1WithResultTimes(version string, startTimes ...string) *LegacyHDFResults {
	results := make([]LegacyResult, len(startTimes))
	for i, st := range startTimes {
		s := st
		results[i] = LegacyResult{Status: "passed", StartTime: &s}
	}
	return &LegacyHDFResults{
		Version:  version,
		Platform: LegacyPlatform{Name: "test-system"},
		Profiles: []LegacyProfile{{
			Name:     "p",
			Controls: []LegacyControl{{ID: "c-1", Impact: hdfutil.Ptr(0.5), Results: results}},
		}},
		Statistics: LegacyStatistics{},
	}
}

func TestConvertV1ToV2_SetsDocumentTimestampFromResults(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3",
		"2024-03-01T10:00:00Z",
		"2024-03-01T10:05:30Z", // latest
		"2024-03-01T09:58:00Z",
	)

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Timestamp, "top-level timestamp must be derived from results")
	assert.Equal(t, "2024-03-01T10:05:30Z", v2.Timestamp.UTC().Format(time.RFC3339),
		"timestamp is the latest (last-observed) result start_time")
}

func TestConvertV1ToV2_TimestampNormalizesOffsetToUTC(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3", "2024-03-01T10:05:30-05:00")

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Timestamp)
	assert.Equal(t, "2024-03-01T15:05:30Z", v2.Timestamp.UTC().Format(time.RFC3339),
		"canonical form is trimmed UTC")
}

func TestConvertV1ToV2_PrefersExplicitTimestamp(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3", "2024-03-01T10:05:30Z")
	explicit := "2020-01-02T03:04:05Z"
	v1.Timestamp = &explicit

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Timestamp)
	assert.Equal(t, "2020-01-02T03:04:05Z", v2.Timestamp.UTC().Format(time.RFC3339),
		"an explicit source timestamp wins over the derived one")
}

func TestConvertV1ToV2_NoTimestampWhenSourceHasNoTimes(t *testing.T) {
	v1 := &LegacyHDFResults{
		Version:    "5.22.3",
		Platform:   LegacyPlatform{Name: "test-system"},
		Profiles:   []LegacyProfile{{Name: "p", Controls: []LegacyControl{{ID: "c-1", Impact: hdfutil.Ptr(0.0)}}}},
		Statistics: LegacyStatistics{},
	}

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	assert.Nil(t, v2.Timestamp, "no result times and no explicit timestamp → nil (never wall clock)")
}

func TestConvertV1ToV2_IgnoresTimelessResults(t *testing.T) {
	timed := "2024-06-01T00:00:00Z"
	v1 := &LegacyHDFResults{
		Version:  "5.22.3",
		Platform: LegacyPlatform{Name: "test-system"},
		Profiles: []LegacyProfile{{
			Name: "p",
			Controls: []LegacyControl{
				{ID: "c-1", Impact: hdfutil.Ptr(0.5), Results: []LegacyResult{{Status: "passed"}}},
				{ID: "c-2", Impact: hdfutil.Ptr(0.5), Results: []LegacyResult{{Status: "passed", StartTime: &timed}}},
			},
		}},
		Statistics: LegacyStatistics{},
	}

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Timestamp)
	assert.Equal(t, "2024-06-01T00:00:00Z", v2.Timestamp.UTC().Format(time.RFC3339),
		"a result without start_time is not an observation; the latest real time wins")
}

func TestConvertV1ToV2_SetsGenerator(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3", "2024-03-01T10:00:00Z")

	v2 := ConvertLegacyHDF(v1, "3.4.5")

	require.NotNil(t, v2.Generator)
	assert.Equal(t, "legacyhdf-to-hdf", v2.Generator.Name)
	assert.Equal(t, "3.4.5", v2.Generator.Version)
}

func TestConvertV1ToV2_PreservesInputGenerator(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3", "2024-03-01T10:00:00Z")
	v1.Generator = &hdf.Generator{Name: "inspec", Version: "4.18.0"}

	v2 := ConvertLegacyHDF(v1, "3.4.5")

	require.NotNil(t, v2.Generator)
	assert.Equal(t, "inspec", v2.Generator.Name, "an input generator is preserved")
	assert.Equal(t, "4.18.0", v2.Generator.Version)
}

func TestConvertV1ToV2_ToolInSpecFromRealVersion(t *testing.T) {
	v1 := v1WithResultTimes("5.22.3", "2024-03-01T10:00:00Z")

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Tool)
	require.NotNil(t, v2.Tool.Name)
	assert.Equal(t, "InSpec", *v2.Tool.Name)
	require.NotNil(t, v2.Tool.Version)
	assert.Equal(t, "5.22.3", *v2.Tool.Version)
	require.NotNil(t, v2.Tool.Format)
	assert.Equal(t, "exec-json", *v2.Tool.Format)
}

func TestConvertV1ToV2_ToolKeepsLegacyLabelForNonInSpecVersion(t *testing.T) {
	// major < 2 is a legacy HDF v1 format marker, not a modern InSpec release.
	v1 := v1WithResultTimes("1.37.6", "2024-03-01T10:00:00Z")

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	require.NotNil(t, v2.Tool)
	require.NotNil(t, v2.Tool.Name)
	assert.Equal(t, "Heimdall Data Format v1", *v2.Tool.Name)
	assert.Nil(t, v2.Tool.Version)
	assert.Nil(t, v2.Tool.Format)
}

func TestConvertV1ToV2_ContainerScan(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "container-scan.json")

	// Load input
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err, "Failed to read input file")

	var v1 LegacyHDFResults
	err = json.Unmarshal(inputData, &v1)
	require.NoError(t, err, "Failed to unmarshal input")

	// Convert
	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	// Write output for differential testing
	outputDir := getOutputDir()
	err = os.MkdirAll(outputDir, 0755)
	require.NoError(t, err, "Failed to create output directory")

	outputData, err := json.MarshalIndent(v2, "", "  ")
	require.NoError(t, err, "Failed to marshal output")

	err = os.WriteFile(filepath.Join(outputDir, "container-scan.json"), outputData, 0644)
	require.NoError(t, err, "Failed to write output file")

	// Basic structural checks
	require.NotNil(t, v2.Baselines)
	require.NotNil(t, v2.Components)
}

func TestConvertV1ToV2_Wrapper(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "wrapper.json")

	// Load input
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err, "Failed to read input file")

	var v1 LegacyHDFResults
	err = json.Unmarshal(inputData, &v1)
	require.NoError(t, err, "Failed to unmarshal input")

	// Convert
	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	// Write output for differential testing
	outputDir := getOutputDir()
	err = os.MkdirAll(outputDir, 0755)
	require.NoError(t, err, "Failed to create output directory")

	outputData, err := json.MarshalIndent(v2, "", "  ")
	require.NoError(t, err, "Failed to marshal output")

	err = os.WriteFile(filepath.Join(outputDir, "wrapper.json"), outputData, 0644)
	require.NoError(t, err, "Failed to write output file")

	// Basic structural checks
	require.NotNil(t, v2.Baselines)
	require.NotNil(t, v2.Components)
}

func TestIsHDFV1(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{
			name:     "valid v1.0",
			input:    `{"version": "1.0.0", "profiles": [], "platform": {"name": "test"}}`,
			expected: true,
		},
		{
			name:     "missing version",
			input:    `{"profiles": [], "platform": {"name": "test"}}`,
			expected: false,
		},
		{
			name:     "missing profiles",
			input:    `{"version": "1.0.0", "platform": {"name": "test"}}`,
			expected: false,
		},
		{
			name:     "missing platform",
			input:    `{"version": "1.0.0", "profiles": []}`,
			expected: false,
		},
		{
			name:     "version not string",
			input:    `{"version": 1, "profiles": [], "platform": {"name": "test"}}`,
			expected: false,
		},
		{
			name:     "profiles not array",
			input:    `{"version": "1.0.0", "profiles": {}, "platform": {"name": "test"}}`,
			expected: false,
		},
		{
			name:     "platform not object",
			input:    `{"version": "1.0.0", "profiles": [], "platform": "test"}`,
			expected: false,
		},
		{
			name:     "invalid json",
			input:    `not json`,
			expected: false,
		},
		{
			name:     "v2.0 format (has baselines instead of profiles)",
			input:    `{"baselines": [], "statistics": {}}`,
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := IsLegacyHDF([]byte(tc.input))
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestNormalizeStatus(t *testing.T) {
	tests := []struct {
		input    string
		expected hdf.ResultStatus
	}{
		{"passed", hdf.Passed},
		{"failed", hdf.Failed},
		{"error", hdf.Error},
		{"not_applicable", hdf.NotApplicable},
		{"not_reviewed", hdf.NotReviewed},
		{"skipped", hdf.NotReviewed},
		{"unknown_status", hdf.NotReviewed}, // unmapped statuses default to notReviewed
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := normalizeStatus(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestIsHDFV1FromMap(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]interface{}
		expected bool
	}{
		{
			name: "valid v1.0",
			input: map[string]interface{}{
				"version":  "1.0.0",
				"profiles": []interface{}{},
				"platform": map[string]interface{}{"name": "test"},
			},
			expected: true,
		},
		{
			name: "missing version",
			input: map[string]interface{}{
				"profiles": []interface{}{},
				"platform": map[string]interface{}{"name": "test"},
			},
			expected: false,
		},
		{
			name: "missing profiles",
			input: map[string]interface{}{
				"version":  "1.0.0",
				"platform": map[string]interface{}{"name": "test"},
			},
			expected: false,
		},
		{
			name: "missing platform",
			input: map[string]interface{}{
				"version":  "1.0.0",
				"profiles": []interface{}{},
			},
			expected: false,
		},
		{
			name: "version not string",
			input: map[string]interface{}{
				"version":  1,
				"profiles": []interface{}{},
				"platform": map[string]interface{}{"name": "test"},
			},
			expected: false,
		},
		{
			name: "profiles not array",
			input: map[string]interface{}{
				"version":  "1.0.0",
				"profiles": map[string]interface{}{},
				"platform": map[string]interface{}{"name": "test"},
			},
			expected: false,
		},
		{
			name: "platform not object",
			input: map[string]interface{}{
				"version":  "1.0.0",
				"profiles": []interface{}{},
				"platform": "test",
			},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := IsLegacyHDFFromMap(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestConvertV1ToV2_WithNilProfiles(t *testing.T) {
	v1 := &LegacyHDFResults{
		Version: "1.0.0",
		Platform: LegacyPlatform{
			Name: "test-system",
		},
		Profiles:   nil,
		Statistics: LegacyStatistics{},
	}

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	// Should handle nil profiles
	require.NotNil(t, v2.Baselines)
	assert.Len(t, v2.Baselines, 0)

	// Should have targets
	require.Len(t, v2.Components, 1)
	assert.Equal(t, hdf.Host, v2.Components[0].Type)
	assert.Equal(t, "test-system", v2.Components[0].Name)
}

func TestConvertResult_AllOptionalFields(t *testing.T) {
	codeDesc := "Test code description"
	runTime := 1.5
	startTime := "2024-01-01T00:00:00Z"
	message := "Test message"
	exception := "Test exception"
	backtrace := []string{"line1", "line2"}
	resourceClass := "File"
	resourceID := LegacyResourceID("res-123")

	v1 := LegacyResult{
		Status:        "passed",
		CodeDesc:      &codeDesc,
		RunTime:       &runTime,
		StartTime:     &startTime,
		Message:       &message,
		Exception:     &exception,
		Backtrace:     backtrace,
		ResourceClass: &resourceClass,
		ResourceID:    &resourceID,
	}

	v2 := convertResult(v1)

	assert.Equal(t, hdf.Passed, v2.Status)
	assert.Equal(t, codeDesc, v2.CodeDesc)
	require.NotNil(t, v2.RunTime)
	assert.Equal(t, runTime, *v2.RunTime)
	require.NotNil(t, v2.Message)
	assert.Equal(t, message, *v2.Message)
	require.NotNil(t, v2.Exception)
	assert.Equal(t, exception, *v2.Exception)
	assert.NotNil(t, v2.Backtrace)
	require.NotNil(t, v2.Resource)
	assert.Equal(t, resourceClass, *v2.Resource)
	require.NotNil(t, v2.ResourceID)
	assert.Equal(t, string(resourceID), *v2.ResourceID)
}

func TestConvertDependency_AllFields(t *testing.T) {
	name := "dep-name"
	url := "https://example.com"
	path := "/path/to/dep"
	git := "git@github.com:example/repo.git"
	branch := "main"
	supermarket := "supermarket-id"
	compliance := "compliance-id"
	status := "loaded"

	v1 := LegacyDependency{
		Name:        &name,
		URL:         &url,
		Path:        &path,
		Git:         &git,
		Branch:      &branch,
		Supermarket: &supermarket,
		Compliance:  &compliance,
		Status:      &status,
	}

	v2 := convertDependency(v1)

	require.NotNil(t, v2.Name)
	assert.Equal(t, name, *v2.Name)
	require.NotNil(t, v2.URL)
	assert.Equal(t, url, *v2.URL)
	require.NotNil(t, v2.Path)
	assert.Equal(t, path, *v2.Path)
	// The scp-style remote this fixture carries is not a valid uri-reference, so
	// it is rewritten to the ssh:// form the schema and both validators accept.
	require.NotNil(t, v2.Git)
	assert.Equal(t, "ssh://git@github.com/example/repo.git", *v2.Git)
	require.NotNil(t, v2.Branch)
	assert.Equal(t, branch, *v2.Branch)
	require.NotNil(t, v2.Supermarket)
	assert.Equal(t, supermarket, *v2.Supermarket)
	require.NotNil(t, v2.Compliance)
	assert.Equal(t, compliance, *v2.Compliance)
	require.NotNil(t, v2.Status)
	assert.Equal(t, status, *v2.Status)
}

func TestConvertGroup_WithTitle(t *testing.T) {
	title := "Test Group Title"
	v1 := LegacyGroup{
		ID:       "group-1",
		Title:    &title,
		Controls: []string{"ctrl-1", "ctrl-2"},
	}

	v2 := convertGroup(v1)

	assert.Equal(t, "group-1", v2.ID)
	require.NotNil(t, v2.Title)
	assert.Equal(t, title, *v2.Title)
	assert.Equal(t, []string{"ctrl-1", "ctrl-2"}, v2.Requirements)
}

func TestConvertProfile_AllOptionalFields(t *testing.T) {
	version := "1.0.0"
	title := "Test Profile"
	maintainer := "Test Author"
	summary := "Test summary"
	license := "Apache-2.0"
	copyright := "2024"
	copyrightEmail := "test@example.com"
	sha256 := "abc123def456"
	parentProfile := "parent-profile"
	status := "loaded"
	statusMessage := "Loaded successfully"
	groupTitle := "Group Title"

	v1 := LegacyProfile{
		Name:           "test-profile",
		Version:        &version,
		Title:          &title,
		Maintainer:     &maintainer,
		Summary:        &summary,
		License:        &license,
		Copyright:      &copyright,
		CopyrightEmail: &copyrightEmail,
		Groups: []LegacyGroup{
			{ID: "group-1", Title: &groupTitle, Controls: []string{"ctrl-1"}},
		},
		Controls: []LegacyControl{
			{ID: "ctrl-1", Impact: hdfutil.Ptr(0.5)},
		},
		SHA256:        &sha256,
		Depends:       []LegacyDependency{{Name: &maintainer}},
		ParentProfile: &parentProfile,
		Status:        &status,
		StatusMessage: &statusMessage,
	}

	v2 := convertProfile(v1)

	assert.Equal(t, "test-profile", v2.Name)
	require.NotNil(t, v2.Version)
	assert.Equal(t, version, *v2.Version)
	require.NotNil(t, v2.Title)
	assert.Equal(t, title, *v2.Title)
	require.NotNil(t, v2.Maintainer)
	assert.Equal(t, maintainer, *v2.Maintainer)
	require.NotNil(t, v2.Summary)
	assert.Equal(t, summary, *v2.Summary)
	require.NotNil(t, v2.License)
	assert.Equal(t, license, *v2.License)
	require.NotNil(t, v2.Copyright)
	assert.Equal(t, copyright, *v2.Copyright)
	require.NotNil(t, v2.CopyrightEmail)
	assert.Equal(t, copyrightEmail, *v2.CopyrightEmail)
	assert.Equal(t, hdf.Sha256, *v2.Integrity.Algorithm)
	assert.Equal(t, sha256, *v2.Integrity.Checksum)
	require.NotNil(t, v2.ParentBaseline)
	assert.Equal(t, parentProfile, *v2.ParentBaseline)
	require.NotNil(t, v2.Status)
	assert.Equal(t, status, *v2.Status)
	require.NotNil(t, v2.StatusMessage)
	assert.Equal(t, statusMessage, *v2.StatusMessage)
	require.Len(t, v2.Groups, 1)
	require.Len(t, v2.Requirements, 1)
	require.Len(t, v2.Depends, 1)
}

// ── Overlay flattening integration tests ──────────────────

func TestConvertV1ToV2_DeepOverlayFlatten(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "three-layer-overlay.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(inputData, &v1))
	require.Len(t, v1.Profiles, 3, "fixture should have 3 profiles before conversion")

	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	t.Run("flattens 3 profiles into 1 baseline", func(t *testing.T) {
		assert.Len(t, v2.Baselines, 1)
	})

	t.Run("produces 247 deduplicated requirements", func(t *testing.T) {
		assert.Len(t, v2.Baselines[0].Requirements, 247)
	})

	t.Run("every requirement has results from base profile", func(t *testing.T) {
		withResults := 0
		for _, r := range v2.Baselines[0].Requirements {
			if len(r.Results) > 0 {
				withResults++
			}
		}
		assert.Equal(t, 247, withResults)
	})

	t.Run("parentBaseline cleared on output", func(t *testing.T) {
		assert.Nil(t, v2.Baselines[0].ParentBaseline)
	})

	t.Run("uses top overlay name as baseline name", func(t *testing.T) {
		assert.Contains(t, v2.Baselines[0].Name, "second-layer")
	})
}

func TestConvertV1ToV2_WideWrapperFlatten(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "wrapper.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(inputData, &v1))
	require.Len(t, v1.Profiles, 4, "fixture should have 4 profiles before conversion")

	v2 := ConvertLegacyHDF(&v1, "1.0.0")

	t.Run("flattens 4 profiles into 1 baseline", func(t *testing.T) {
		assert.Len(t, v2.Baselines, 1)
	})

	t.Run("produces 534 aggregated requirements", func(t *testing.T) {
		assert.Len(t, v2.Baselines[0].Requirements, 534)
	})

	t.Run("uses wrapper name as baseline name", func(t *testing.T) {
		assert.Equal(t, "wrapper", v2.Baselines[0].Name)
	})
}

func TestConvertV1ToV2_PassthroughNoOverlays(t *testing.T) {
	v1 := &LegacyHDFResults{
		Version:  "1.0.0",
		Platform: LegacyPlatform{Name: "test"},
		Profiles: []LegacyProfile{{
			Name: "simple-profile",
			Controls: []LegacyControl{{
				ID:      "V-1",
				Impact:  hdfutil.Ptr(0.5),
				Results: []LegacyResult{{Status: "passed"}},
			}},
		}},
	}

	v2 := ConvertLegacyHDF(v1, "1.0.0")

	t.Run("single profile passes through as single baseline", func(t *testing.T) {
		assert.Len(t, v2.Baselines, 1)
		assert.Equal(t, "simple-profile", v2.Baselines[0].Name)
		assert.Len(t, v2.Baselines[0].Requirements, 1)
	})
}

func TestConvertV1ToV2_ImpactZeroNotApplicable(t *testing.T) {
	t.Run("sets effectiveStatus to notApplicable when impact is 0 and no explicit status", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{
					{ID: "V-1", Impact: hdfutil.Ptr(0.0), Results: []LegacyResult{{Status: "skipped"}}},
					{ID: "V-2", Impact: hdfutil.Ptr(0.7), Results: []LegacyResult{{Status: "passed"}}},
				},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		reqs := v2.Baselines[0].Requirements

		require.NotNil(t, reqs[0].EffectiveStatus)
		assert.Equal(t, hdf.NotApplicable, *reqs[0].EffectiveStatus)
		require.NotNil(t, reqs[1].EffectiveStatus)
		assert.Equal(t, hdf.Passed, *reqs[1].EffectiveStatus) // derived from results
	})

	t.Run("a passing result at impact 0 reports passed, not notApplicable", func(t *testing.T) {
		// Write-path guarantee: the emitted effectiveStatus equals the ladder's
		// answer. A passing result outranks the synthesized notApplicable in
		// worst-wins, so the scope translation cannot bury evidence that the
		// check ran.
		passed := "passed"
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{
					{ID: "V-1", Impact: hdfutil.Ptr(0.0), Status: &passed, Results: []LegacyResult{{Status: "passed"}}},
				},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.Passed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("classifies 27 impact-0 controls as notApplicable in Three_Layer fixture", func(t *testing.T) {
		inputPath := sharedOrLocalInputPath(t, "three-layer-overlay.json")
		inputData, err := os.ReadFile(inputPath)
		require.NoError(t, err)

		var v1 LegacyHDFResults
		require.NoError(t, json.Unmarshal(inputData, &v1))

		v2 := ConvertLegacyHDF(&v1, "1.0.0")
		reqs := v2.Baselines[0].Requirements

		notApplicable := 0
		for _, r := range reqs {
			if r.EffectiveStatus != nil && *r.EffectiveStatus == hdf.NotApplicable {
				assert.Equal(t, 0.0, r.Impact)
				notApplicable++
			}
		}
		assert.Equal(t, 27, notApplicable)
	})
}

func TestConvertV1ToV2_AlwaysComputeEffectiveStatus(t *testing.T) {
	t.Run("passed when all results passed", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name:     "test",
				Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.7), Results: []LegacyResult{{Status: "passed"}}}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.Passed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("failed when any result failed", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name:     "test",
				Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.7), Results: []LegacyResult{{Status: "passed"}, {Status: "failed"}}}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.Failed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("passed when mixed passed and skipped", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name:     "test",
				Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.7), Results: []LegacyResult{{Status: "skipped"}, {Status: "passed"}}}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.Passed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("notReviewed when all results skipped", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name:     "test",
				Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.5), Results: []LegacyResult{{Status: "skipped"}}}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.NotReviewed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("notReviewed when no results", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name:     "test",
				Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.5), Results: []LegacyResult{}}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].EffectiveStatus)
		assert.Equal(t, hdf.NotReviewed, *v2.Baselines[0].Requirements[0].EffectiveStatus)
	})

	t.Run("every control has effectiveStatus in Three_Layer fixture", func(t *testing.T) {
		inputPath := sharedOrLocalInputPath(t, "three-layer-overlay.json")
		inputData, err := os.ReadFile(inputPath)
		require.NoError(t, err)
		var v1 LegacyHDFResults
		require.NoError(t, json.Unmarshal(inputData, &v1))
		v2 := ConvertLegacyHDF(&v1, "1.0.0")

		for _, r := range v2.Baselines[0].Requirements {
			assert.NotNilf(t, r.EffectiveStatus, "control %s missing effectiveStatus", r.ID)
		}
	})

	t.Run("Three_Layer counts: 73 passed, 138 failed, 27 NA, 9 NR", func(t *testing.T) {
		inputPath := sharedOrLocalInputPath(t, "three-layer-overlay.json")
		inputData, err := os.ReadFile(inputPath)
		require.NoError(t, err)
		var v1 LegacyHDFResults
		require.NoError(t, json.Unmarshal(inputData, &v1))
		v2 := ConvertLegacyHDF(&v1, "1.0.0")

		counts := map[hdf.ResultStatus]int{}
		for _, r := range v2.Baselines[0].Requirements {
			if r.EffectiveStatus != nil {
				counts[*r.EffectiveStatus]++
			}
		}
		assert.Equal(t, 73, counts[hdf.Passed])
		assert.Equal(t, 138, counts[hdf.Failed])
		assert.Equal(t, 27, counts[hdf.NotApplicable])
		assert.Equal(t, 9, counts[hdf.NotReviewed])
		assert.Equal(t, 0, counts[hdf.Error])
	})
}

// ── Severity from tags.severity ──────────────────

func TestSeverityFromTagsSeverity(t *testing.T) {
	t.Run("populates severity from tags.severity for NA controls (impact=0)", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{{
					ID:      "V-1",
					Impact:  hdfutil.Ptr(0.0),
					Tags:    map[string]interface{}{"severity": "medium", "nist": []string{"AC-1"}},
					Results: []LegacyResult{{Status: "skipped"}},
				}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		req := v2.Baselines[0].Requirements[0]
		require.NotNil(t, req.Severity, "severity should be set")
		assert.Equal(t, hdf.SeverityMedium, *req.Severity)
		require.NotNil(t, req.EffectiveStatus)
		assert.Equal(t, hdf.NotApplicable, *req.EffectiveStatus)
	})

	t.Run("populates severity from tags.severity for non-NA controls", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{{
					ID:      "V-1",
					Impact:  hdfutil.Ptr(0.7),
					Tags:    map[string]interface{}{"severity": "high"},
					Results: []LegacyResult{{Status: "passed"}},
				}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].Severity)
		assert.Equal(t, hdf.SeverityHigh, *v2.Baselines[0].Requirements[0].Severity)
	})

	t.Run("falls back to impact-derived severity when tags.severity missing", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{{
					ID:      "V-1",
					Impact:  hdfutil.Ptr(0.7),
					Results: []LegacyResult{{Status: "passed"}},
				}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].Severity)
		assert.Equal(t, hdf.SeverityHigh, *v2.Baselines[0].Requirements[0].Severity)
	})

	t.Run("maps impact values to correct severity levels", func(t *testing.T) {
		cases := []struct {
			impact   float64
			expected hdf.Severity
		}{
			{0.9, hdf.SeverityCritical},
			{0.7, hdf.SeverityHigh},
			{0.5, hdf.SeverityMedium},
			{0.3, hdf.SeverityLow},
		}
		for _, tc := range cases {
			v1 := &LegacyHDFResults{
				Version:  "1.0.0",
				Platform: LegacyPlatform{Name: "test"},
				Profiles: []LegacyProfile{{
					Name:     "test",
					Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(tc.impact), Results: []LegacyResult{}}},
				}},
			}
			v2 := ConvertLegacyHDF(v1, "1.0.0")
			require.NotNilf(t, v2.Baselines[0].Requirements[0].Severity, "impact=%.1f should have severity", tc.impact)
			assert.Equalf(t, tc.expected, *v2.Baselines[0].Requirements[0].Severity, "impact=%.1f", tc.impact)
		}
	})

	t.Run("ignores invalid tags.severity and falls back to impact", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
			Profiles: []LegacyProfile{{
				Name: "test",
				Controls: []LegacyControl{{
					ID:      "V-1",
					Impact:  hdfutil.Ptr(0.7),
					Tags:    map[string]interface{}{"severity": "bogus"},
					Results: []LegacyResult{{Status: "passed"}},
				}},
			}},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.NotNil(t, v2.Baselines[0].Requirements[0].Severity)
		assert.Equal(t, hdf.SeverityHigh, *v2.Baselines[0].Requirements[0].Severity)
	})

	t.Run("ubi9 fixture: NA controls have severity from tags not none", func(t *testing.T) {
		inputPath := sharedOrLocalInputPath(t, "ubi9-scan.json")
		inputData, err := os.ReadFile(inputPath)
		require.NoError(t, err)

		var v1 LegacyHDFResults
		require.NoError(t, json.Unmarshal(inputData, &v1))

		v2 := ConvertLegacyHDF(&v1, "1.0.0")
		reqs := v2.Baselines[0].Requirements

		// Find SV-257779: impact=0, tags.severity=medium
		var sv257779 *hdf.EvaluatedRequirement
		for i := range reqs {
			if reqs[i].ID == "SV-257779" {
				sv257779 = &reqs[i]
				break
			}
		}
		require.NotNil(t, sv257779, "SV-257779 should exist")
		require.NotNil(t, sv257779.EffectiveStatus)
		assert.Equal(t, hdf.NotApplicable, *sv257779.EffectiveStatus)
		require.NotNil(t, sv257779.Severity)
		assert.Equal(t, hdf.SeverityMedium, *sv257779.Severity)
	})
}

func TestParseTime(t *testing.T) {
	// Valid RFC3339
	ts := parseTime("2024-01-01T00:00:00Z")
	assert.False(t, ts.IsZero())
	assert.Equal(t, 2024, ts.Year())

	// Valid RFC3339Nano
	ts2 := parseTime("2024-01-01T00:00:00.123456789Z")
	assert.False(t, ts2.IsZero())

	// Invalid format returns zero time
	ts3 := parseTime("not a timestamp")
	assert.True(t, ts3.IsZero())
}

func TestConvertV1ToV2_ControlType(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "ubi9-scan.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(inputData, &v1))

	v2 := ConvertLegacyHDF(&v1, "1.0.0")
	require.NotEmpty(t, v2.Baselines)

	reqs := v2.Baselines[0].Requirements
	require.NotEmpty(t, reqs)

	var sawDerivation bool
	for _, req := range reqs {
		if req.ControlType != nil {
			sawDerivation = true
			switch *req.ControlType {
			case hdf.Management, hdf.Operational, hdf.Technical, hdf.Policy, hdf.Procedure:
			default:
				t.Errorf("requirement %q has unrecognized controlType %q", req.ID, *req.ControlType)
			}
		}
	}
	assert.True(t, sawDerivation, "at least one requirement should derive controlType")
}

// ── v1 field fidelity (bead hdf-libs-9q8o) ──────────────────

func TestConvertControl_RefsMapped(t *testing.T) {
	t.Run("string-valued ref maps to Reference.Ref.String", func(t *testing.T) {
		v1 := LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5), Refs: []interface{}{
			map[string]interface{}{"ref": "DPMS Target Red Hat Enterprise Linux 9"},
		}}
		v2 := convertControl(v1)
		require.Len(t, v2.Refs, 1)
		require.NotNil(t, v2.Refs[0].Ref)
		require.NotNil(t, v2.Refs[0].Ref.String)
		assert.Equal(t, "DPMS Target Red Hat Enterprise Linux 9", *v2.Refs[0].Ref.String)
	})

	t.Run("bare string element maps to Reference.Ref.String", func(t *testing.T) {
		v1 := LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5), Refs: []interface{}{"NIST SP 800-53"}}
		v2 := convertControl(v1)
		require.Len(t, v2.Refs, 1)
		require.NotNil(t, v2.Refs[0].Ref.String)
		assert.Equal(t, "NIST SP 800-53", *v2.Refs[0].Ref.String)
	})

	t.Run("url and uri are preserved", func(t *testing.T) {
		v1 := LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5), Refs: []interface{}{
			map[string]interface{}{"ref": "doc", "url": "https://example.com", "uri": "urn:x"},
		}}
		v2 := convertControl(v1)
		require.Len(t, v2.Refs, 1)
		require.NotNil(t, v2.Refs[0].URL)
		assert.Equal(t, "https://example.com", *v2.Refs[0].URL)
		require.NotNil(t, v2.Refs[0].URI)
		assert.Equal(t, "urn:x", *v2.Refs[0].URI)
	})

	t.Run("array-of-objects ref maps to Reference.Ref.AnythingMapArray", func(t *testing.T) {
		v1 := LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5), Refs: []interface{}{
			map[string]interface{}{"ref": []interface{}{
				map[string]interface{}{"url": "https://example.com/doc"},
			}},
		}}
		v2 := convertControl(v1)
		require.Len(t, v2.Refs, 1)
		require.NotNil(t, v2.Refs[0].Ref)
		require.Len(t, v2.Refs[0].Ref.AnythingMapArray, 1)
		assert.Equal(t, "https://example.com/doc", v2.Refs[0].Ref.AnythingMapArray[0]["url"])
	})

	t.Run("empty ref array carries no content and is dropped", func(t *testing.T) {
		v1 := LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5), Refs: []interface{}{
			map[string]interface{}{"ref": []interface{}{}},
		}}
		v2 := convertControl(v1)
		assert.Empty(t, v2.Refs)
	})

	t.Run("absent refs yield nil", func(t *testing.T) {
		v2 := convertControl(LegacyControl{ID: "V-1", Impact: hdfutil.Ptr(0.5)})
		assert.Nil(t, v2.Refs)
	})
}

func TestConvertResult_SkipMessageMapsToMessage(t *testing.T) {
	t.Run("skip_message becomes message when message is absent", func(t *testing.T) {
		skip := "Skipped control due to only_if condition"
		v1 := LegacyResult{Status: "skipped", SkipMessage: &skip}
		v2 := convertResult(v1)
		require.NotNil(t, v2.Message)
		assert.Equal(t, skip, *v2.Message)
	})

	t.Run("explicit message is not overridden by skip_message", func(t *testing.T) {
		msg := "real message"
		skip := "skip message"
		v1 := LegacyResult{Status: "failed", Message: &msg, SkipMessage: &skip}
		v2 := convertResult(v1)
		require.NotNil(t, v2.Message)
		assert.Equal(t, msg, *v2.Message)
	})
}

func TestConvertProfile_SupportsMapped(t *testing.T) {
	v1 := LegacyProfile{Name: "p", Supports: []map[string]interface{}{
		{"platform-family": "redhat", "release": "9.*"},
		{"platform-name": "centos", "release": "7.*"},
		{"platform": "os"},
	}}
	v2 := convertProfile(v1)
	require.Len(t, v2.Supports, 3)

	require.NotNil(t, v2.Supports[0].PlatformFamily)
	assert.Equal(t, "redhat", *v2.Supports[0].PlatformFamily)
	require.NotNil(t, v2.Supports[0].Release)
	assert.Equal(t, "9.*", *v2.Supports[0].Release)

	require.NotNil(t, v2.Supports[1].PlatformName)
	assert.Equal(t, "centos", *v2.Supports[1].PlatformName)

	require.NotNil(t, v2.Supports[2].Platform)
	assert.Equal(t, "os", *v2.Supports[2].Platform)
}

func TestConvertProfile_SupportsEmptyOrUnknownDropped(t *testing.T) {
	v1 := LegacyProfile{Name: "p", Supports: []map[string]interface{}{
		{"unknown-key": "x"},
		{},
	}}
	v2 := convertProfile(v1)
	assert.Empty(t, v2.Supports)
}

func TestConvertV1ToV2_UBI9RefsAndSupports(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "ubi9-scan.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)
	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(inputData, &v1))

	v2 := ConvertLegacyHDF(&v1, "1.0.0")
	require.NotEmpty(t, v2.Baselines)

	t.Run("profile supports mapped onto baseline", func(t *testing.T) {
		require.Len(t, v2.Baselines[0].Supports, 1)
		require.NotNil(t, v2.Baselines[0].Supports[0].PlatformFamily)
		assert.Equal(t, "redhat", *v2.Baselines[0].Supports[0].PlatformFamily)
		require.NotNil(t, v2.Baselines[0].Supports[0].Release)
		assert.Equal(t, "9.*", *v2.Baselines[0].Supports[0].Release)
	})

	t.Run("control refs mapped onto requirements (real DPMS ref)", func(t *testing.T) {
		sawDPMS := false
		for _, r := range v2.Baselines[0].Requirements {
			for _, ref := range r.Refs {
				if ref.Ref != nil && ref.Ref.String != nil &&
					*ref.Ref.String == "DPMS Target Red Hat Enterprise Linux 9" {
					sawDPMS = true
				}
			}
		}
		assert.True(t, sawDPMS, "expected at least one requirement carrying the DPMS ref")
	})
}

func TestConvertV1ToV2_PlatformReleaseWithoutTargetID(t *testing.T) {
	t.Run("release present without target_id still populates osName/osVersion", func(t *testing.T) {
		release := "7.9.2009"
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "centos", Release: &release},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.Len(t, v2.Components, 1)
		require.NotNil(t, v2.Components[0].OSName)
		assert.Equal(t, "centos", *v2.Components[0].OSName)
		require.NotNil(t, v2.Components[0].OSVersion)
		assert.Equal(t, "7.9.2009", *v2.Components[0].OSVersion)
	})

	t.Run("neither release nor target_id leaves OS fields unset", func(t *testing.T) {
		v1 := &LegacyHDFResults{
			Version:  "1.0.0",
			Platform: LegacyPlatform{Name: "test"},
		}
		v2 := ConvertLegacyHDF(v1, "1.0.0")
		require.Len(t, v2.Components, 1)
		assert.Nil(t, v2.Components[0].OSName)
		assert.Nil(t, v2.Components[0].OSVersion)
	})
}

func TestConvertV1ToV2_VerificationMethodNotFabricated(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "ubi9-scan.json")
	inputData, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(inputData, &v1))

	v2 := ConvertLegacyHDF(&v1, "1.0.0")
	require.NotEmpty(t, v2.Baselines)
	reqs := v2.Baselines[0].Requirements
	require.NotEmpty(t, reqs)
	// legacyhdf is a passthrough/upgrade converter: v1 HDF predates the
	// verificationMethod field, so the converter must NOT fabricate one.
	for _, req := range reqs {
		assert.Nil(t, req.VerificationMethod,
			"requirement %q: legacyhdf must not invent verificationMethod absent from v1 source", req.ID)
	}
}

// ── Ground-truth anchor (bead: input-derived requirement count) ──────────────
//
// Golden parity proves Go and TS AGREE; it can't prove either is CORRECT. This
// anchors the emitted requirement count to a count derived INDEPENDENTLY from
// the source document. For a single-profile v1 HDF file no overlay flattening
// occurs, so the converter must emit exactly one requirement per source control
// (profiles[0].controls[]). ubi9-scan is single-profile (452 controls), making
// the raw source count an exact ground truth.
func TestConvertV1ToV2_RequirementCountAnchor(t *testing.T) {
	inputPath := sharedOrLocalInputPath(t, "ubi9-scan.json")
	input, err := os.ReadFile(inputPath)
	require.NoError(t, err)

	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(input, &v1))
	require.Len(t, v1.Profiles, 1, "anchor requires a single-profile fixture (no overlay flattening)")

	v2 := ConvertLegacyHDF(&v1, "1.0.0")
	shared.AssertRequirementCount(t, v2, countProfileControls(t, input),
		"ubi9-scan.json: one requirement per profiles[0].controls[] (single profile, no overlay flatten)")
}

// v1Control builds a one-control v1 document for effective-status contract tests.
func v1Control(impact float64, status string, resultStatuses ...string) *LegacyHDFResults {
	results := make([]LegacyResult, len(resultStatuses))
	st := "2026-01-01T00:00:00Z"
	for i, rs := range resultStatuses {
		results[i] = LegacyResult{Status: rs, StartTime: &st}
	}
	ctrl := LegacyControl{ID: "c-1", Impact: hdfutil.Ptr(impact), Results: results}
	if status != "" {
		ctrl.Status = &status
	}
	return &LegacyHDFResults{
		Version:    "1.0.0",
		Platform:   LegacyPlatform{Name: "test-system"},
		Profiles:   []LegacyProfile{{Name: "p", Controls: []LegacyControl{ctrl}}},
		Statistics: LegacyStatistics{},
	}
}

// The emitted effectiveStatus is a write-path guarantee: it must equal what the
// canonical ladder computes from the emitted results — a v1 control-level
// status never bakes through verbatim.
func TestConvertV1ToV2_EffectiveStatusMatchesLadder(t *testing.T) {
	cases := []struct {
		name     string
		v1       *LegacyHDFResults
		expected hdf.ResultStatus
	}{
		{"control-level notApplicable over an errored result yields error",
			v1Control(0, "not_applicable", "error"), hdf.Error},
		{"stale optimistic control-level passed over a failed result yields failed",
			v1Control(0.5, "passed", "failed"), hdf.Failed},
		// A passing result outranks the synthesized notApplicable in worst-wins,
		// so the scope translation cannot bury evidence that the check ran. No
		// InSpec source in hdf-fixtures/inspec/ carries this shape — every
		// impact-0 control there reports no pass or fail at all.
		{"control-level passed at impact 0 yields passed, not notApplicable",
			v1Control(0, "passed", "passed"), hdf.Passed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v2 := ConvertLegacyHDF(tc.v1, "1.0.0")
			req := v2.Baselines[0].Requirements[0]
			require.NotNil(t, req.EffectiveStatus)
			assert.Equal(t, tc.expected, *req.EffectiveStatus)
		})
	}
}

// A control-level error not reflected in any recorded result carries knowledge
// the results array lacks (a crashed tool that only logged its passing
// sub-checks). The converter synthesizes an errored result so ground truth is
// complete, rather than smuggling the knowledge through the stored field.
func TestConvertV1ToV2_SynthesizesErroredResultFromControlStatus(t *testing.T) {
	v2 := ConvertLegacyHDF(v1Control(0.5, "error", "passed", "passed"), "1.0.0")
	req := v2.Baselines[0].Requirements[0]

	require.Len(t, req.Results, 3, "expected a synthesized errored result appended")
	synth := req.Results[2]
	assert.Equal(t, hdf.Error, synth.Status)
	assert.NotEmpty(t, synth.CodeDesc)
	assert.Equal(t, req.Results[0].StartTime, synth.StartTime,
		"synthesized result reuses the earliest recorded result time")

	require.NotNil(t, req.EffectiveStatus)
	assert.Equal(t, hdf.Error, *req.EffectiveStatus)

	// No synthesis when the results already carry the error.
	v2 = ConvertLegacyHDF(v1Control(0.5, "error", "error"), "1.0.0")
	assert.Len(t, v2.Baselines[0].Requirements[0].Results, 1)
}

// InSpec scores a control it considers inapplicable 0 and then reports no pass
// or fail for it. That is a verdict ("reviewed, not applicable"), not missing
// data, so this importer — the only ingest point for InSpec exec JSON — states
// it as an explicit notApplicable result. The canonical ladder no longer reads
// impact, so the claim has to travel in results[] to survive.
func TestConvertV1ToV2_TranslatesInSpecImpactZeroToNotApplicableResult(t *testing.T) {
	t.Run("a skipped impact-0 control gains an explicit notApplicable result", func(t *testing.T) {
		v2 := ConvertLegacyHDF(v1Control(0, "", "skipped"), "1.0.0")
		req := v2.Baselines[0].Requirements[0]

		require.Len(t, req.Results, 2, "expected a synthesized notApplicable result appended")
		synth := req.Results[1]
		assert.Equal(t, hdf.NotApplicable, synth.Status)
		assert.NotEmpty(t, synth.CodeDesc)
		assert.Equal(t, req.Results[0].StartTime, synth.StartTime,
			"synthesized result reuses the earliest recorded result time")

		require.NotNil(t, req.EffectiveStatus)
		assert.Equal(t, hdf.NotApplicable, *req.EffectiveStatus,
			"the roll-up reaches notApplicable through the result, not through the ladder")

		assert.Equal(t, float64(0), req.Impact,
			"impact is a fact about the source data and is not rewritten")
	})

	t.Run("an impact-0 control with no results at all gains one", func(t *testing.T) {
		v2 := ConvertLegacyHDF(v1Control(0, ""), "1.0.0")
		req := v2.Baselines[0].Requirements[0]

		require.Len(t, req.Results, 1)
		assert.Equal(t, hdf.NotApplicable, req.Results[0].Status)
		require.NotNil(t, req.EffectiveStatus)
		assert.Equal(t, hdf.NotApplicable, *req.EffectiveStatus)
	})

	t.Run("no translation above impact 0", func(t *testing.T) {
		v2 := ConvertLegacyHDF(v1Control(0.5, "", "skipped"), "1.0.0")
		req := v2.Baselines[0].Requirements[0]

		require.Len(t, req.Results, 1, "a scored control that was skipped is genuinely not reviewed")
		require.NotNil(t, req.EffectiveStatus)
		assert.Equal(t, hdf.NotReviewed, *req.EffectiveStatus)
	})

	t.Run("no translation when the results establish something", func(t *testing.T) {
		// failed, passed and error all outrank notApplicable in worst-wins, so
		// appending would be inert; not appending keeps results[] honest about
		// what the tool actually reported.
		for _, tc := range []struct {
			result string
			want   hdf.ResultStatus
		}{
			{"failed", hdf.Failed},
			{"passed", hdf.Passed},
			{"error", hdf.Error},
			{"not_applicable", hdf.NotApplicable},
		} {
			v2 := ConvertLegacyHDF(v1Control(0, "", tc.result), "1.0.0")
			req := v2.Baselines[0].Requirements[0]
			assert.Len(t, req.Results, 1, "result %q: no synthesis expected", tc.result)
			require.NotNil(t, req.EffectiveStatus)
			assert.Equal(t, tc.want, *req.EffectiveStatus, "result %q", tc.result)
		}
	})

	t.Run("the error synthesis still wins at impact 0", func(t *testing.T) {
		// A control-level error at impact 0 means the check never ran, so
		// nothing was established about applicability. The errored result is
		// synthesized and outranks any scope claim.
		v2 := ConvertLegacyHDF(v1Control(0, "error", "skipped"), "1.0.0")
		req := v2.Baselines[0].Requirements[0]
		require.NotNil(t, req.EffectiveStatus)
		assert.Equal(t, hdf.Error, *req.EffectiveStatus)
	})
}

// TestUpPinSynthesizesDefaultDescription: the v3 results schema
// requires descriptions (minItems:1, containing a 'default'), so null AND [] are
// both invalid. A control with no descriptions[] must up-pin to a synthesized
// 'default' carrying the control desc — symmetric with the downgrade's
// default→desc mapping — and the result must pass v3 schema validation.
func TestUpPinSynthesizesDefaultDescription(t *testing.T) {
	desc := "control discussion text"
	codeDesc := "ok"
	startTime := "2026-09-11T00:00:00Z"
	v1 := &LegacyHDFResults{
		Version:  "1.0.0",
		Platform: LegacyPlatform{Name: "x"},
		Profiles: []LegacyProfile{{
			Name: "p",
			Controls: []LegacyControl{{
				ID:     "C-1",
				Impact: hdfutil.Ptr(0.5),
				Desc:   &desc, // desc present, but no descriptions[] (SAF shape)
				Tags:   map[string]interface{}{},
				Results: []LegacyResult{{
					Status:    "passed",
					CodeDesc:  &codeDesc,
					StartTime: &startTime,
				}},
			}},
		}},
	}
	v2 := ConvertLegacyHDF(v1, "1.0.0")
	descs := v2.Baselines[0].Requirements[0].Descriptions
	require.GreaterOrEqual(t, len(descs), 1, "descriptions must be non-empty (schema minItems:1)")

	var def *hdf.Description
	for i := range descs {
		if descs[i].Label == "default" {
			def = &descs[i]
		}
	}
	require.NotNil(t, def, "a 'default' description must be present (schema contains-default)")
	assert.Equal(t, desc, def.Data, "default synthesized from the control desc")

	b, err := json.Marshal(v2)
	require.NoError(t, err)
	assert.NotContains(t, string(b), `"descriptions":null`, "up-pin must never emit descriptions:null")
	require.True(t, validators.Validate(b, validators.TypeResults).Valid,
		"a SAF-style v2 control (no descriptions[]) must up-pin to schema-valid v3")
}

// convertLocalFixture reads a fixtures/input/ document and converts it, failing
// the test if the parse itself errors (the object-valued resource_id regression).
func convertLocalFixture(t *testing.T, name string) *hdf.HDFResults {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(getFixturesDir(), "input", name))
	require.NoError(t, err, "read fixture %s", name)
	var v1 LegacyHDFResults
	require.NoError(t, json.Unmarshal(data, &v1),
		"object-valued resource_id must not fail the whole-document parse")
	return ConvertLegacyHDF(&v1, "1.0.0")
}

// canonicalObjectResourceID is the normalized form of the settings hash
// { "minimum_password_length": 12, "require_symbols": true }: sorted keys,
// compact — identical in Go and TS.
const canonicalObjectResourceID = `{"minimum_password_length":12,"require_symbols":true}`

// TestObjectValuedResourceIDParses: a real cinc-auditor exec-json
// result whose resource_id is a settings hash (out-of-spec per inspecjs, which
// types it string|null) must not fail the whole document. The object is
// normalized to its canonical JSON string (both v2 and v3 schemas type the
// field as string).
func TestObjectValuedResourceIDParses(t *testing.T) {
	v2 := convertLocalFixture(t, "object-resource-id.json")
	require.Len(t, v2.Baselines, 1)
	require.Len(t, v2.Baselines[0].Requirements, 1)
	res := v2.Baselines[0].Requirements[0].Results
	require.Len(t, res, 1)
	require.NotNil(t, res[0].ResourceID)
	assert.Equal(t, canonicalObjectResourceID, *res[0].ResourceID,
		"object resource_id normalized to canonical JSON string")
}

// TestMixedResourceIDConvertsAllResults asserts a document mixing string- and
// object-valued resource_id converts every result (zero dropped), string ones
// unchanged and object ones normalized.
func TestMixedResourceIDConvertsAllResults(t *testing.T) {
	v2 := convertLocalFixture(t, "mixed-resource-id.json")
	require.Len(t, v2.Baselines, 1)
	require.Len(t, v2.Baselines[0].Requirements, 2, "both controls convert; zero dropped")

	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range v2.Baselines[0].Requirements {
		byID[r.ID] = r
	}

	strReq, ok := byID["C-string"]
	require.True(t, ok)
	require.Len(t, strReq.Results, 1)
	require.NotNil(t, strReq.Results[0].ResourceID)
	assert.Equal(t, "/etc/passwd", *strReq.Results[0].ResourceID,
		"string resource_id unchanged")

	objReq, ok := byID["C-object"]
	require.True(t, ok)
	require.Len(t, objReq.Results, 1)
	require.NotNil(t, objReq.Results[0].ResourceID)
	assert.Equal(t, canonicalObjectResourceID, *objReq.Results[0].ResourceID,
		"object resource_id normalized to canonical JSON string")
}

// --- Source absence must not become a wrong value, nor an invalid document ---
//
// These inputs are AUTHORED, not captured: no published InSpec exec JSON omits
// `impact` or `tags`, so the shapes cannot be sourced. Recorded in
// fixtures/provenance.txt per the owner's ruling.

// A tagless control must still carry a tags object. tags is in
// Evaluated_Requirement.required, so both null and an absent key are invalid —
// the converter used to pass the nil map straight through and emit tags: null,
// so `hdf convert --from legacyhdf` rejected its own output.
func TestConvertLegacyHDF_TaglessControlIsSchemaValid(t *testing.T) {
	doc := []byte(`{"platform":{"name":"centos","release":"7"},"version":"4.16.0","statistics":{},
"profiles":[{"name":"p","sha256":"abc","controls":[
  {"id":"V-1","title":"tagless","impact":0.5,
   "results":[{"status":"passed","code_desc":"c","start_time":"2026-01-02T03:04:05Z"}]}]}]}`)

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	req := out.Baselines[0].Requirements[0]
	require.NotNil(t, req.Tags, "tags is schema-required, so it cannot be nil")
	assert.Empty(t, req.Tags, "an absent source tags map becomes an empty object, not a guess")

	raw, err := json.Marshal(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `"tags":null`, "a nil map must not reach output")
	v := validators.Validate(raw, validators.TypeResults)
	assert.Truef(t, v.Valid, "tagless output must validate: %s", v.Error())
}

// An ABSENT impact is unknown severity, not zero. It resolves to the repo's
// unknown-severity default and must NOT take the InSpec score-0 translation —
// the author never declared the control inapplicable, the field simply was not
// there. Compare TestConvertLegacyHDF_ExplicitImpactZeroStillTranslates.
func TestConvertLegacyHDF_AbsentImpactIsUnknownNotZero(t *testing.T) {
	doc := []byte(`{"platform":{"name":"centos","release":"7"},"version":"4.16.0","statistics":{},
"profiles":[{"name":"p","sha256":"abc","controls":[
  {"id":"V-1","title":"no impact key","tags":{},
   "results":[{"status":"skipped","code_desc":"c","skip_message":"s","start_time":"2026-01-02T03:04:05Z"}]}]}]}`)

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	req := out.Baselines[0].Requirements[0]
	assert.InDelta(t, 0.5, req.Impact, 0.0001,
		"an absent impact is unknown severity, which is 0.5, not 0")

	statuses := make([]hdf.ResultStatus, 0, len(req.Results))
	for _, r := range req.Results {
		statuses = append(statuses, r.Status)
	}
	assert.NotContains(t, statuses, hdf.NotApplicable,
		"nothing declared this control inapplicable, so no notApplicable is synthesized")

	raw, err := json.Marshal(out)
	require.NoError(t, err)
	v := validators.Validate(raw, validators.TypeResults)
	assert.Truef(t, v.Valid, "absent-impact output must validate: %s", v.Error())
}

// The counterpart: an EXPLICIT impact of 0 is the profile author's declaration
// and keeps translating, exactly as before. This is what distinguishes the two
// cases, and it is why the source field has to be a pointer.
func TestConvertLegacyHDF_ExplicitImpactZeroStillTranslates(t *testing.T) {
	doc := []byte(`{"platform":{"name":"centos","release":"7"},"version":"4.16.0","statistics":{},
"profiles":[{"name":"p","sha256":"abc","controls":[
  {"id":"V-1","title":"declared inapplicable","impact":0,"tags":{},
   "results":[{"status":"skipped","code_desc":"c","skip_message":"s","start_time":"2026-01-02T03:04:05Z"}]}]}]}`)

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	req := out.Baselines[0].Requirements[0]
	assert.Zero(t, req.Impact, "an explicit 0 is carried as the source wrote it")

	statuses := make([]hdf.ResultStatus, 0, len(req.Results))
	for _, r := range req.Results {
		statuses = append(statuses, r.Status)
	}
	assert.Contains(t, statuses, hdf.NotApplicable,
		"the author's score-0 declaration still becomes an explicit notApplicable result")
}

// The score-0 translation reads the SOURCE pointer, not the resolved impact, so
// it can never fire for an absent field. Those two formulations happen to agree
// today only because the unknown default is non-zero — a mutation to
// `impact == 0` survives the suite for exactly that reason. Pin the invariant
// the equivalence rests on, so setting the default to 0 fails here loudly
// instead of silently re-coupling absence to the translation.
func TestUnknownSeverityImpactIsNotZero(t *testing.T) {
	assert.NotZero(t, hdfutil.UnknownSeverityImpact,
		"an unknown severity must not collide with the author's explicit 0, "+
			"which is what triggers the notApplicable translation")
}

// A control with no results at all must still produce a valid document.
// results is schema-required AND carries minItems:1, so neither null nor []
// is acceptable — the only honest filling is a result saying nothing was
// established. This was the third required field with the same source-absence
// defect, after tags and impact.
func TestConvertLegacyHDF_ResultlessControlIsSchemaValid(t *testing.T) {
	doc := []byte(`{"platform":{"name":"centos","release":"7"},"version":"4.16.0","statistics":{},
"profiles":[{"name":"p","sha256":"abc","controls":[
  {"id":"V-1","title":"no results key","impact":0.5,"tags":{}}]}]}`)

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	req := out.Baselines[0].Requirements[0]
	require.Len(t, req.Results, 1, "exactly one synthesized result, since minItems is 1")
	assert.Equal(t, hdf.NotReviewed, req.Results[0].Status,
		"nothing was established, which is notReviewed — not a pass and not a scope claim")
	assert.Contains(t, req.Results[0].CodeDesc, "no results for this control",
		"must match the TS peer's assertion, so a wording change cannot pass one side only")

	raw, err := json.Marshal(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `"results":null`)
	v := validators.Validate(raw, validators.TypeResults)
	assert.Truef(t, v.Valid, "resultless output must validate: %s", v.Error())
}

// A defaulted impact must carry the shared unrated marker so it cannot pass for a
// genuine medium; the source's own tags.severity decides whether it was rated.
// An explicit impact, 0 included, is the author's rating and is never marked.
func TestConvertLegacyHDF_AbsentImpactMarksUnrated(t *testing.T) {
	cases := []struct {
		name    string
		control string
		impact  float64
		unrated bool
	}{
		{"absent impact, empty tags", `"tags":{}`, 0.5, true},
		{"absent impact, no tags key", `"title":"t"`, 0.5, true},
		{"absent impact, unrated token", `"tags":{"severity":"unknown"}`, 0.5, true},
		{"absent impact, non-string severity", `"tags":{"severity":3}`, 0.5, true},
		{"absent impact, rated severity", `"tags":{"severity":"high"}`, 0.5, false},
		{"explicit 0", `"impact":0,"tags":{}`, 0, false},
		{"explicit 0.5", `"impact":0.5,"tags":{}`, 0.5, false},
		{"explicit 0.5, unrated token", `"impact":0.5,"tags":{"severity":"unknown"}`, 0.5, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte(`{"platform":{"name":"centos","release":"7"},"version":"4.16.0",
"statistics":{},"profiles":[{"name":"p","sha256":"abc","controls":[{"id":"V-1",` + tc.control + `,
"results":[{"status":"passed","code_desc":"c","start_time":"2026-01-02T03:04:05Z"}]}]}]}`)
			v1, err := ParseLegacyHDF(doc)
			require.NoError(t, err)
			out := ConvertLegacyHDF(v1, "1.0.0")

			req := out.Baselines[0].Requirements[0]
			assert.InDelta(t, tc.impact, req.Impact, 0.0001)
			if tc.unrated {
				assert.Equal(t, "unrated", req.Tags["severity_rating"])
			} else {
				assert.NotContains(t, req.Tags, "severity_rating")
			}

			raw, err := json.Marshal(out)
			require.NoError(t, err)
			v := validators.Validate(raw, validators.TypeResults)
			assert.Truef(t, v.Valid, "output must validate: %s", v.Error())
		})
	}
}

// ── InSpec input types and options.default ────────────────────────────────

// inputTypeCase is one row of the table the TypeScript peer also reads, so the
// two implementations are asserted against ONE definition rather than two
// literals that can drift apart. Want is nil when the type has no counterpart
// in HDF's Input_Type and must therefore be omitted.
type inputTypeCase struct {
	Name string  `json:"name"`
	Type string  `json:"type"`
	Want *string `json:"want"`
}

// inputValueCase is the other half of the shared table: how the input value is
// sourced from options.value / options.default. Present is false when no value
// key may be emitted at all.
type inputValueCase struct {
	Name    string                 `json:"name"`
	Options map[string]interface{} `json:"options"`
	Present bool                   `json:"present"`
	Value   interface{}            `json:"value"`
}

func loadInputTable(t *testing.T) (types []inputTypeCase, values []inputValueCase) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "inspec-input-type-cases.json"))
	require.NoError(t, err)

	var table struct {
		Cases      []inputTypeCase  `json:"cases"`
		ValueCases []inputValueCase `json:"valueCases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases, "an empty table would pass vacuously")
	require.NotEmpty(t, table.ValueCases, "an empty table would pass vacuously")
	return table.Cases, table.ValueCases
}

func loadInputTypeCases(t *testing.T) []inputTypeCase {
	t.Helper()
	types, _ := loadInputTable(t)
	return types
}

// legacyDocWithOptions builds a legacy document whose single attribute carries
// the given options object, so assertions run through the real conversion path.
func legacyDocWithOptions(t *testing.T, options map[string]interface{}) *hdf.HDFResults {
	t.Helper()
	attr := map[string]interface{}{"name": "max_age", "options": options}
	doc := map[string]interface{}{
		"version":    "4.16.0",
		"platform":   map[string]interface{}{"name": "centos", "release": "7"},
		"statistics": map[string]interface{}{"duration": 0.1},
		"profiles": []interface{}{map[string]interface{}{
			"name": "p", "sha256": "abc", "supports": []interface{}{}, "groups": []interface{}{},
			"attributes": []interface{}{attr},
			"controls": []interface{}{map[string]interface{}{
				"id": "V-1", "title": "t", "impact": 0.5, "tags": map[string]interface{}{},
				"refs": []interface{}{}, "source_location": map[string]interface{}{"ref": "c.rb", "line": 1},
				"results": []interface{}{map[string]interface{}{
					"status": "passed", "code_desc": "c", "start_time": "2026-01-02T03:04:05Z",
				}},
			}},
		}},
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	legacy := validators.ValidateLegacyV2(raw)
	require.Truef(t, legacy.Valid, "the input must be a document the legacy schema accepts: %s", legacy.Error())
	v1, err := ParseLegacyHDF(raw)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	body, err := json.Marshal(out)
	require.NoError(t, err)
	v := validators.Validate(body, validators.TypeResults)
	require.Truef(t, v.Valid, "converted output must validate: %s", v.Error())
	return out
}

func firstInput(t *testing.T, out *hdf.HDFResults) hdf.Input {
	t.Helper()
	require.Len(t, out.Baselines, 1)
	require.Len(t, out.Baselines[0].Inputs, 1)
	return out.Baselines[0].Inputs[0]
}

func TestConvertAttributes_InputTypeMatchesSharedTable(t *testing.T) {
	for _, c := range loadInputTypeCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			in := firstInput(t, legacyDocWithOptions(t, map[string]interface{}{"type": c.Type, "value": "v"}))
			if c.Want == nil {
				assert.Nil(t, in.Type, "type %q has no Input_Type counterpart, so it must be omitted", c.Type)
				return
			}
			require.NotNil(t, in.Type, "type %q should have mapped to %q", c.Type, *c.Want)
			assert.Equal(t, *c.Want, string(*in.Type))
		})
	}
}

// The value-sourcing rules are implemented twice, so they are asserted against
// the same shared table the TypeScript suite reads.
func TestConvertAttributes_ValueSourcingMatchesSharedTable(t *testing.T) {
	_, cases := loadInputTable(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			options := map[string]interface{}{"type": "String"}
			for k, v := range c.Options {
				options[k] = v
			}
			in := firstInput(t, legacyDocWithOptions(t, options))
			if !c.Present {
				assert.Nil(t, in.Value, "no value key may be emitted")
				return
			}
			assert.Equal(t, c.Value, in.Value)
		})
	}
}

// ── A legacy null is absence, not a value (TypeScript parity) ─────────────

// Go omits these by construction (*string / *float64 + omitempty) and so is the
// reference the TypeScript converter was corrected against. This pins the
// behaviour so Go cannot regress into copying a null through.
func TestConvertLegacyHDF_LegacyNullsAreOmitted(t *testing.T) {
	doc := []byte(`{"version":"4.16.0","platform":{"name":"centos","release":"7"},
"statistics":{"duration":null},
"profiles":[{"name":"p","sha256":"abc","supports":[],"attributes":[],
  "version":null,"title":null,"maintainer":null,"summary":null,"license":null,
  "copyright":null,"copyright_email":null,"status":null,"status_message":null,
  "skip_message":null,"parent_profile":null,"depends":null,
  "groups":[{"id":"g-1","title":null,"controls":["V-1"]}],
  "controls":[{"id":"V-1","title":"t","impact":0.5,"tags":{},"refs":[],
    "source_location":{"ref":"c.rb","line":1},
    "results":[{"status":"passed","code_desc":"c","start_time":"2026-01-02T03:04:05Z"}]}]}]}`)

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	b := out.Baselines[0]
	assert.Nil(t, b.Version)
	assert.Nil(t, b.Title)
	assert.Nil(t, b.Maintainer)
	assert.Nil(t, b.Summary)
	assert.Nil(t, b.License)
	assert.Nil(t, b.Copyright)
	assert.Nil(t, b.CopyrightEmail)
	assert.Nil(t, b.Status)
	assert.Nil(t, b.StatusMessage)
	assert.Nil(t, b.ParentBaseline)
	require.Len(t, b.Groups, 1)
	assert.Nil(t, b.Groups[0].Title)
	require.NotNil(t, out.Statistics)
	assert.Nil(t, out.Statistics.Duration)

	raw, err := json.Marshal(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `:null`, "no null may reach a field the results schema types as non-nullable")
	v := validators.Validate(raw, validators.TypeResults)
	assert.Truef(t, v.Valid, "all-null legacy input must convert to valid output: %s", v.Error())
}

// Covers the remaining option branches alongside the skip paths: an attribute
// with no usable name contributes nothing, and a nil options object yields a
// bare name.
func TestConvertAttributes_OptionBranchesAndSkips(t *testing.T) {
	attrs := []map[string]interface{}{
		{"name": "", "options": map[string]interface{}{"type": "String"}},
		{"options": map[string]interface{}{"type": "String"}},
		{"name": "bare"},
		{"name": "full", "options": map[string]interface{}{
			"type": "string", "value": "v",
			"description": "what it controls", "sensitive": true, "required": true,
		}},
		{"name": "wrongly typed options", "options": map[string]interface{}{
			"description": 1, "sensitive": "yes", "required": "no", "type": 7,
		}},
	}

	got := convertAttributes(attrs)
	require.Len(t, got, 3, "the nameless and name-less attributes are skipped")

	assert.Equal(t, "bare", got[0].Name)
	assert.Nil(t, got[0].Type)
	assert.Nil(t, got[0].Value)
	assert.Nil(t, got[0].Description)

	full := got[1]
	assert.Equal(t, "full", full.Name)
	require.NotNil(t, full.Type)
	assert.Equal(t, "String", string(*full.Type))
	assert.Equal(t, "v", full.Value)
	require.NotNil(t, full.Description)
	assert.Equal(t, "what it controls", *full.Description)
	require.NotNil(t, full.Sensitive)
	assert.True(t, *full.Sensitive)
	require.NotNil(t, full.Required)
	assert.True(t, *full.Required)

	// A non-string/non-bool option is not coerced; it is left off.
	mistyped := got[2]
	assert.Nil(t, mistyped.Description)
	assert.Nil(t, mistyped.Sensitive)
	assert.Nil(t, mistyped.Required)
	assert.Nil(t, mistyped.Type)
}

// The TypeScript peer derives this surface from the legacy schema; Go gets it
// free from typed pointers, so this pins that immunity rather than fixing a
// defect. If someone ever retypes a legacy field as a non-pointer, this fails.
func TestConvertLegacyHDF_NullsAcrossTheWholeLegacySurface(t *testing.T) {
	doc := []byte(`{"version":"4.16.0","platform":{"name":"centos","release":"7","target_id":null},
"statistics":{"duration":null,"controls":null},
"profiles":[{"name":"p","sha256":"abc","attributes":[],
  "title":null,"maintainer":null,"copyright":null,"copyright_email":null,
  "parent_profile":null,"license":null,"summary":null,"description":null,
  "inspec_version":null,"status":null,"status_message":null,"skip_message":null,"version":null,
  "supports":[{"platform":null,"platform-family":null,"platform-name":null,"release":null}],
  "depends":[{"name":null,"url":null,"branch":null,"path":null,"status_message":null,
              "status":null,"git":null,"supermarket":null,"compliance":null}],
  "groups":[{"id":"g-1","title":null,"controls":["V-1"]}],
  "controls":[{"id":"V-1","impact":0.5,"tags":{},"refs":[],
    "source_location":{"ref":null,"line":null},
    "title":null,"desc":null,"descriptions":null,"code":null,
    "waiver_data":null,"attestation_data":null,
    "results":[{"status":"passed","code_desc":"c","start_time":"2026-01-02T03:04:05Z",
      "run_time":null,"resource":null,"message":null,"skip_message":null,
      "exception":null,"resource_id":null,"backtrace":null}]}]}]}`)

	legacy := validators.ValidateLegacyV2(doc)
	require.Truef(t, legacy.Valid, "the input must be legacy-valid: %s", legacy.Error())

	v1, err := ParseLegacyHDF(doc)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "1.0.0")

	raw, err := json.Marshal(out)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `:null`, "no null may reach a non-nullable results field")
	v := validators.Validate(raw, validators.TypeResults)
	assert.Truef(t, v.Valid, "an all-null legacy document must convert to valid output: %s", v.Error())
}

// The generated Go types expose no enumerable Input_Type list, so this map is
// written out by hand. The shared table carries the enum's membership and the
// TypeScript peer asserts the generated enum still matches it, so a new member
// fails there, and updating the table fails here until this map handles it.
func TestInputTypeMapCoversTheDeclaredEnum(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "inspec-input-type-cases.json"))
	require.NoError(t, err)
	var table struct {
		HDFInputTypes []string `json:"hdfInputTypes"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.HDFInputTypes, "an empty list would pass vacuously")

	want := make([]string, 0, len(table.HDFInputTypes))
	for _, member := range table.HDFInputTypes {
		want = append(want, strings.ToLower(member))
	}
	got := make([]string, 0, len(inputTypeByLowercase))
	for key, mapped := range inputTypeByLowercase {
		got = append(got, key)
		assert.Equal(t, strings.ToLower(string(mapped)), key,
			"the map key must be its value lowercased, or normalization misses a spelling")
	}
	sort.Strings(want)
	sort.Strings(got)
	assert.Equal(t, want, got, "every declared Input_Type member needs a lowercase lookup entry")
}

// Twin of the TypeScript 'the legacy profile status explanation folds into one
// declared slot' block. Legacy carries status_message and skip_message, which
// overlap, while the closed baseline declares only statusMessage; this read
// status_message and dropped skip_message outright. The table is shared so the
// precedence cannot drift between the two languages.
func TestConvertProfile_StatusExplanationMatchesSharedTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "legacy-profile-status-cases.json"))
	require.NoError(t, err)

	var table struct {
		Cases []struct {
			Name    string          `json:"name"`
			Profile json.RawMessage `json:"profile"`
			Want    *string         `json:"want"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases, "an empty table would pass vacuously")

	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			// Unmarshalled into the real legacy type, so an explicit null and an
			// absent key both arrive as a nil pointer, which is what absence is.
			var v1 LegacyProfile
			require.NoError(t, json.Unmarshal(tc.Profile, &v1))
			v1.Name = "p"
			v1.SHA256 = hdfutil.Ptr("abc")
			v1.Controls = []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.5)}}

			v2 := convertProfile(v1)

			if tc.Want == nil {
				assert.Nil(t, v2.StatusMessage)
				return
			}
			require.NotNil(t, v2.StatusMessage)
			assert.Equal(t, *tc.Want, *v2.StatusMessage)
		})
	}
}

// Twin of the TypeScript 'a legacy dependency converts to the declared closed
// shape' block. HDF's Dependency is a closed 1:1 mirror of the nine fields
// legacy exec-json declares, while legacy sets additionalProperties: true. This
// side dropped status_message, which HDF does declare, because the legacy type
// carried no field for it.
func TestConvertDependency_MatchesSharedTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "legacy-profile-status-cases.json"))
	require.NoError(t, err)

	var table struct {
		DependencyCases struct {
			Cases []struct {
				Name       string          `json:"name"`
				Dependency json.RawMessage `json:"dependency"`
				Want       map[string]any  `json:"want"`
			} `json:"cases"`
		} `json:"dependencyCases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.DependencyCases.Cases, "an empty table would pass vacuously")

	for _, tc := range table.DependencyCases.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			var v1 LegacyDependency
			require.NoError(t, json.Unmarshal(tc.Dependency, &v1))

			got, err := json.Marshal(convertDependency(v1))
			require.NoError(t, err)
			want, err := json.Marshal(tc.Want)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), string(got))
		})
	}
}

// Twin of the TypeScript 'a legacy dependency location becomes a usable
// uri-reference' block. HDF declares git and url as uri-reference while legacy
// declares plain strings and InSpec accepts a local path, so a Windows path is
// not expressible as-is; the shared table decides what each value becomes so
// the two languages cannot rewrite it differently.
func TestConvertDependency_LocationMatchesSharedTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "legacy-dependency-location-cases.json"))
	require.NoError(t, err)

	var table struct {
		Cases []struct {
			Name  string `json:"name"`
			Field string `json:"field"`
			In    string `json:"in"`
			Want  string `json:"want"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases, "an empty table would pass vacuously")

	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			v1 := LegacyDependency{Name: hdfutil.Ptr("dep")}
			switch tc.Field {
			case "git":
				v1.Git = hdfutil.Ptr(tc.In)
			case "url":
				v1.URL = hdfutil.Ptr(tc.In)
			default:
				t.Fatalf("the table names an unsupported field %q", tc.Field)
			}

			v2 := convertDependency(v1)
			var got *string
			if tc.Field == "git" {
				got = v2.Git
			} else {
				got = v2.URL
			}
			require.NotNilf(t, got, "%s must be carried", tc.Field)
			assert.Equal(t, tc.Want, *got)

			// Format assertion is optional in JSON Schema 2020-12 and this side
			// validates with santhosh-tekuri while TypeScript uses Ajv, so the
			// normalized value is checked against the real validator here too
			// rather than assumed to satisfy the same uri-reference.
			doc := LegacyHDFResults{
				Version:    "1.0.0",
				Platform:   LegacyPlatform{Name: "centos", Release: hdfutil.Ptr("7")},
				Statistics: LegacyStatistics{Duration: hdfutil.Ptr(0.1)},
				Profiles: []LegacyProfile{{
					Name:     "p",
					SHA256:   hdfutil.Ptr("abc"),
					Depends:  []LegacyDependency{v1},
					Controls: []LegacyControl{{ID: "V-1", Impact: hdfutil.Ptr(0.5)}},
				}},
			}
			raw, err := json.Marshal(ConvertLegacyHDF(&doc, "1.0.0"))
			require.NoError(t, err)
			v := validators.Validate(raw, validators.TypeResults)
			assert.Truef(t, v.Valid, "normalized %s=%q must validate: %s", tc.Field, tc.Want, v.Error())
		})
	}
}

func TestRootCarrier_CarriesOnlyNonEmptyRootValues(t *testing.T) {
	ref := "systems/payroll.hdf-system.json"
	assert.Nil(t, RootCarrier(&hdf.HDFResults{}))
	assert.Nil(t, RootCarrier(&hdf.HDFResults{Labels: map[string]string{}, ExternalIDS: map[string]string{}}))
	assert.Equal(t, &LegacyRoot{SystemRef: &ref}, RootCarrier(&hdf.HDFResults{SystemRef: &ref}))
	assert.Equal(t,
		&LegacyRoot{Labels: map[string]string{"environment": "production"}, ExternalIDs: map[string]string{"emass": "1234"}},
		RootCarrier(&hdf.HDFResults{Labels: map[string]string{"environment": "production"}, ExternalIDS: map[string]string{"emass": "1234"}}))
}

// The carrier is consumed on the up-pin: its values return to the root and the
// key never reaches extensions.passthrough.
func TestConvertLegacyHDF_RestoresRootCarrier(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "fixtures", "input", "minimal.json"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(input, &doc))
	doc["passthrough"] = map[string]any{
		"hdf_root": map[string]any{
			"labels":      map[string]any{"environment": "production"},
			"externalIds": map[string]any{"emass": "1234"},
			"systemRef":   "systems/payroll.hdf-system.json",
		},
		"pipeline": "nightly",
	}
	withRoot, err := json.Marshal(doc)
	require.NoError(t, err)

	v1, err := ParseLegacyHDF(withRoot)
	require.NoError(t, err)
	out := ConvertLegacyHDF(v1, "")
	assert.Equal(t, map[string]string{"environment": "production"}, out.Labels)
	assert.Equal(t, map[string]string{"emass": "1234"}, out.ExternalIDS)
	require.NotNil(t, out.SystemRef)
	assert.Equal(t, "systems/payroll.hdf-system.json", *out.SystemRef)
	require.NotNil(t, out.Extensions)
	assert.Equal(t, map[string]interface{}{"pipeline": "nightly"}, out.Extensions.Passthrough)

	again, err := json.Marshal(v1.Passthrough)
	require.NoError(t, err)
	assert.JSONEq(t,
		`{"hdf_root":{"labels":{"environment":"production"},"externalIds":{"emass":"1234"},"systemRef":"systems/payroll.hdf-system.json"},"pipeline":"nightly"}`,
		string(again))
}

func TestLegacyPassthrough_MalformedRootNamesTheCarrier(t *testing.T) {
	var p LegacyPassthrough
	err := json.Unmarshal([]byte(`{"hdf_root":{"planRef":"plans/q1.json"}}`), &p)
	require.Error(t, err)
	assert.Equal(t, `passthrough.hdf_root is malformed: json: unknown field "planRef"`, err.Error())
	assert.Nil(t, p.HDFRoot)
}
