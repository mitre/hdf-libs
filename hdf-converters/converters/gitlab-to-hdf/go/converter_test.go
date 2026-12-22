package gitlab_to_hdf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testVersion = "test-0.1.0"

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "fixtures", name))
	require.NoError(t, err)
	return data
}

func TestConverterContract(t *testing.T) {
	shared.RunConverterContractTests(t, shared.ConverterContractSpec{
		ConverterName:  "gitlab-to-hdf",
		ConvertFn:      func(input []byte) (interface{}, error) { return ConvertGitlabToHDF(input, testVersion) },
		MinimalFixture: "minimal-dast.json",
	})
}

func TestConvertGitlabToHDF_EmptyVulnerabilities(t *testing.T) {
	input := loadFixture(t, "input/empty.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)
	require.Len(t, result.Baselines[0].Requirements, 1)

	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "gitlab-no-findings", req.ID)
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Passed, req.Results[0].Status)
	assert.Contains(t, req.Results[0].CodeDesc, "GitLab")
	assert.Contains(t, req.Results[0].CodeDesc, "Semgrep")
	assert.Contains(t, req.Results[0].CodeDesc, "zero findings")
}

func TestConvertGitlabToHDF_MinimalSAST_Generator(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	assert.Equal(t, "gitlab-to-hdf", result.Generator.Name)
	assert.Equal(t, testVersion, result.Generator.Version)
}

func TestConvertGitlabToHDF_MinimalSAST_Baseline(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)

	baseline := result.Baselines[0]
	assert.Equal(t, "GitLab Security Scan", baseline.Name)
	assert.Equal(t, "GitLab SAST Security Scan", *baseline.Title)
	assert.Equal(t, "Scanner: Semgrep v1.34.0", *baseline.Summary)
}

func TestConvertGitlabToHDF_MinimalSAST_Requirement(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines[0].Requirements, 1)

	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "a1b2c3d4-e5f6-7890-abcd-ef1234567890", req.ID)
	assert.Equal(t, "SQL Injection", *req.Title)
	assert.InDelta(t, 0.9, req.Impact, 0.001)
}

func TestConvertGitlabToHDF_MinimalSAST_Result(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := result.Baselines[0].Requirements[0]
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Failed, req.Results[0].Status)
	assert.Equal(t, "File: src/db/queries.py | Line: 42 | Class: UserRepository | Method: find_by_name", req.Results[0].CodeDesc)
}

func TestConvertGitlabToHDF_MinimalSAST_Descriptions(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := result.Baselines[0].Requirements[0]
	require.Len(t, req.Descriptions, 2)
	assert.Equal(t, "default", req.Descriptions[0].Label)
	assert.Contains(t, req.Descriptions[0].Data, "SQL query without sanitization")
	assert.Equal(t, "check", req.Descriptions[1].Label)
	assert.Contains(t, req.Descriptions[1].Data, "parameterized queries")
}

func TestConvertGitlabToHDF_MinimalSAST_Tags(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := result.Baselines[0].Requirements[0]
	nist := req.Tags["nist"]
	assert.NotNil(t, nist)

	// CWE tag should contain "89"
	cweTag := req.Tags["cwe"]
	assert.NotNil(t, cweTag)
	cweSlice, ok := cweTag.([]interface{})
	require.True(t, ok)
	assert.Contains(t, cweSlice, "89")
}

func TestConvertGitlabToHDF_MinimalSAST_Checksum(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	checksum := result.Baselines[0].ResultsChecksum
	require.NotNil(t, checksum)
	assert.Equal(t, hdf.Sha256, checksum.Algorithm)
	assert.Len(t, checksum.Value, 64)
}

func TestConvertGitlabToHDF_MinimalSAST_Tool(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Equal(t, "Semgrep", *result.Tool.Name)
	assert.Nil(t, result.Tool.Format, "serialization structures are not formats (kpvj)")
	assert.Equal(t, "1.34.0", *result.Tool.Version)
}

func TestConvertGitlabToHDF_MinimalSAST_Timestamp(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	assert.NotNil(t, result.Timestamp)
}

func TestConvertGitlabToHDF_MinimalSAST_Target(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Components, 1)
	assert.Equal(t, hdf.Repository, result.Components[0].Type)
}

func TestConvertGitlabToHDF_MinimalDAST_Baseline(t *testing.T) {
	input := loadFixture(t, "input/minimal-dast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Baselines, 1)
	assert.Equal(t, "GitLab DAST Security Scan", *result.Baselines[0].Title)
}

func TestConvertGitlabToHDF_MinimalDAST_CodeDesc(t *testing.T) {
	input := loadFixture(t, "input/minimal-dast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "URL: https://app.example.com/search | Method: GET | Param: q", req.Results[0].CodeDesc)
}

func TestConvertGitlabToHDF_MinimalDAST_Impact(t *testing.T) {
	input := loadFixture(t, "input/minimal-dast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	assert.InDelta(t, 0.7, result.Baselines[0].Requirements[0].Impact, 0.001)
}

func TestConvertGitlabToHDF_MinimalDAST_Target(t *testing.T) {
	input := loadFixture(t, "input/minimal-dast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Components, 1)
	assert.Equal(t, hdf.Application, result.Components[0].Type)
}

func TestConvertGitlabToHDF_MultiVuln_Count(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Len(t, result.Baselines[0].Requirements, 3)
}

func TestConvertGitlabToHDF_MultiVuln_SeverityMapping(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	for _, req := range reqs {
		switch req.ID {
		case "11111111-1111-1111-1111-111111111111":
			assert.InDelta(t, 0.9, req.Impact, 0.001, "Critical should map to 0.9")
		case "22222222-2222-2222-2222-222222222222":
			assert.InDelta(t, 0.5, req.Impact, 0.001, "Medium should map to 0.5")
		case "33333333-3333-3333-3333-333333333333":
			assert.InDelta(t, 0.0, req.Impact, 0.001, "Info should map to 0.0")
		}
	}
}

func TestConvertGitlabToHDF_MultiVuln_Identifiers(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	for _, req := range reqs {
		if req.ID == "11111111-1111-1111-1111-111111111111" {
			cweTag := req.Tags["cwe"]
			require.NotNil(t, cweTag)
			cweSlice, ok := cweTag.([]interface{})
			require.True(t, ok)
			assert.Contains(t, cweSlice, "78")

			cveTag := req.Tags["cve"]
			require.NotNil(t, cveTag)
			cveSlice, ok := cveTag.([]interface{})
			require.True(t, ok)
			assert.Contains(t, cveSlice, "CVE-2024-1234")
		}
	}
}

func TestConvertGitlabToHDF_MultiVuln_DefaultNIST(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	// Third vulnerability carries only a semgrep_id identifier, no CWE, so it gets the default NIST
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "33333333-3333-3333-3333-333333333333" {
			nist := req.Tags["nist"]
			require.NotNil(t, nist)
			nistSlice, ok := nist.([]interface{})
			require.True(t, ok)
			assert.Contains(t, nistSlice, "SA-11")
			assert.Contains(t, nistSlice, "RA-5")
		}
	}
}

func TestConvertGitlabToHDF_MultiVuln_CodeDesc(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		switch req.ID {
		case "11111111-1111-1111-1111-111111111111":
			assert.Equal(t, "File: src/utils/exec.py | Line: 15-18", req.Results[0].CodeDesc)
		case "22222222-2222-2222-2222-222222222222":
			assert.Equal(t, "File: src/api/handler.py | Line: 100-105 | Class: RequestHandler | Method: process", req.Results[0].CodeDesc)
		}
	}
}

func TestConvertGitlabToHDF_Serializable(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	output, err := json.MarshalIndent(result, "", "  ")
	require.NoError(t, err)
	assert.NotEmpty(t, output)

	// Verify it round-trips
	var parsed hdf.HDFResults
	err = json.Unmarshal(output, &parsed)
	require.NoError(t, err)
	assert.Equal(t, "gitlab-to-hdf", parsed.Generator.Name)
}

func Test_severityToImpact(t *testing.T) {
	tests := []struct {
		severity string
		expected float64
	}{
		{"Critical", 0.9},
		{"High", 0.7},
		{"Medium", 0.5},
		{"Low", 0.3},
		{"Info", 0.0},
		{"Unknown", 0.5},
		{"", 0.5},
		{"critical", 0.9},
		{"HIGH", 0.7},
	}
	for _, tc := range tests {
		t.Run(tc.severity, func(t *testing.T) {
			assert.InDelta(t, tc.expected, severityToImpact(tc.severity), 0.001)
		})
	}
}

func Test_scanTypeLabel(t *testing.T) {
	assert.Equal(t, "SAST", scanTypeLabel("sast"))
	assert.Equal(t, "DAST", scanTypeLabel("dast"))
	assert.Equal(t, "Dependency Scanning", scanTypeLabel("dependency_scanning"))
	assert.Equal(t, "Container Scanning", scanTypeLabel("container_scanning"))
	assert.Equal(t, "Secret Detection", scanTypeLabel("secret_detection"))
	assert.Equal(t, "CUSTOM", scanTypeLabel("custom"))
}

func TestSnapshots(t *testing.T) {
	shared.RunSnapshotTests(t, "gitlab-to-hdf", func(input []byte) (interface{}, error) {
		return ConvertGitlabToHDF(input, "1.0.0")
	})
}

// Ground-truth anchor: the converter emits one requirement per top-level
// vulnerabilities[] entry. The source count is derived independently of the
// converter's parser (shared/go/anchor.go), so a silent under-extraction fails
// even when Go/TS golden parity agrees.
func TestConvertGitlabToHDF_VulnerabilitiesAnchor(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	shared.AssertRequirementCount(t, result, shared.CountJSONItemsUnderKey(t, input, "vulnerabilities"),
		"multi-vuln.json: one requirement per vulnerabilities[]")
}

func TestConvertGitlabToHDF_ControlType(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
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

func TestConvertGitlabToHDF_VerificationMethod(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines)

	for _, baseline := range result.Baselines {
		for _, req := range baseline.Requirements {
			require.NotNil(t, req.VerificationMethod, "every requirement must have verificationMethod set")
			assert.Equal(t, hdf.VerificationMethodEnumAutomated, *req.VerificationMethod,
				"requirement %q should be marked automated", req.ID)
		}
	}
}

// GitLab carries no literal source snippet, so requirement.code holds the whole
// vulnerability object serialized as indented JSON. Pin that it is set on every
// requirement and round-trips byte-structurally back to the source vulnerability
// object across all scan-type fixtures (Heimdall CODE-tab fidelity). This also
// proves the many dropped fields (links, identifiers[].url, remediation linkage,
// location detail) survive into code.
func TestConvertGitlabToHDF_RequirementCode(t *testing.T) {
	for _, name := range []string{"minimal-dast.json", "minimal-sast.json", "multi-vuln.json"} {
		t.Run(name, func(t *testing.T) {
			input := loadFixture(t, "input/"+name)
			result, err := ConvertGitlabToHDF(input, testVersion)
			require.NoError(t, err)

			var raw struct {
				Vulnerabilities []json.RawMessage `json:"vulnerabilities"`
			}
			require.NoError(t, json.Unmarshal(input, &raw))

			reqs := result.Baselines[0].Requirements
			require.Len(t, reqs, len(raw.Vulnerabilities))

			for i, req := range reqs {
				require.NotNilf(t, req.Code, "requirement %d: Code is nil; Heimdall CODE tab would be empty", i)

				var got, want interface{}
				require.NoErrorf(t, json.Unmarshal([]byte(*req.Code), &got), "requirement %d: Code is not valid JSON", i)
				require.NoError(t, json.Unmarshal(raw.Vulnerabilities[i], &want))
				assert.Equalf(t, want, got, "requirement %d: Code does not round-trip to source vulnerability object", i)

				// url fields that the typed struct/tags path drops must survive into code.
				assert.Contains(t, *req.Code, "\n", "requirement %d: Code should be indented JSON", i)
			}
		})
	}
}

// buildVulnCode has three branches: populated raw (indented JSON), empty raw,
// and malformed raw (json.Indent error). The last two are defensive and
// unreachable via the normal parse path, so exercise them directly.
func TestBuildVulnCode_Branches(t *testing.T) {
	// Populated raw: indented JSON that round-trips to the source object.
	source := []byte(`{"id":"x","severity":"High","links":[{"url":"https://example.com"}]}`)
	var vuln GitLabVulnerability
	require.NoError(t, json.Unmarshal(source, &vuln))
	code := buildVulnCode(vuln)
	assert.Contains(t, code, "\n  ", "expected indented JSON")
	var got, want interface{}
	require.NoError(t, json.Unmarshal([]byte(code), &got))
	require.NoError(t, json.Unmarshal(source, &want))
	assert.Equal(t, want, got)

	// Empty raw: defensive fallback.
	assert.Equal(t, "{}", buildVulnCode(GitLabVulnerability{}))

	// Malformed raw: json.Indent error fallback.
	assert.Equal(t, "{}", buildVulnCode(GitLabVulnerability{raw: json.RawMessage("{not json")}))
}

// UnmarshalJSON captures the raw bytes and delegates typed decoding; a type
// mismatch in the vulnerability propagates the decode error (exercised via the
// report-level parse, which surfaces as an invalid-JSON conversion failure).
func TestGitLabVulnerability_UnmarshalJSON_Error(t *testing.T) {
	var vuln GitLabVulnerability
	// id is typed string; a numeric id forces the inner json.Unmarshal to error.
	assert.Error(t, vuln.UnmarshalJSON([]byte(`{"id": 12345}`)))

	_, err := ConvertGitlabToHDF([]byte(`{"vulnerabilities":[{"id": 12345}]}`), testVersion)
	assert.Error(t, err)
}

// A SAST finding carries location.file + start_line, which promote into the
// structured requirement.sourceLocation{ref,line} field (distinct from the
// codeDesc freetext). Pins the exact ref/line for the known SAST vuln.
func TestConvertGitlabToHDF_SourceLocation_SAST(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := reqByID(t, result, "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	require.NotNil(t, req.SourceLocation, "SAST finding with location.file must emit sourceLocation")
	require.NotNil(t, req.SourceLocation.Ref)
	assert.Equal(t, "src/db/queries.py", *req.SourceLocation.Ref)
	require.NotNil(t, req.SourceLocation.Line)
	assert.InDelta(t, 42.0, *req.SourceLocation.Line, 0.001)
}

// A DAST finding carries no location.file (only hostname/path), so
// sourceLocation is omitted entirely.
func TestConvertGitlabToHDF_SourceLocation_DAST_Absent(t *testing.T) {
	input := loadFixture(t, "input/minimal-dast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := result.Baselines[0].Requirements[0]
	assert.Nil(t, req.SourceLocation, "DAST finding with no location.file must omit sourceLocation")
}

// end_line is used only when start_line is absent.
func TestBuildSourceLocation_Branches(t *testing.T) {
	assert.Nil(t, buildSourceLocation(nil))
	assert.Nil(t, buildSourceLocation(&GitLabLocation{Hostname: "https://example.com"}), "no file → nil")

	start := 7
	end := 12
	withStart := buildSourceLocation(&GitLabLocation{File: "a.py", StartLine: &start, EndLine: &end})
	require.NotNil(t, withStart.Line)
	assert.InDelta(t, 7.0, *withStart.Line, 0.001, "start_line preferred over end_line")

	endOnly := buildSourceLocation(&GitLabLocation{File: "b.py", EndLine: &end})
	require.NotNil(t, endOnly.Line)
	assert.InDelta(t, 12.0, *endOnly.Line, 0.001, "end_line fallback when start_line absent")

	noLine := buildSourceLocation(&GitLabLocation{File: "c.py"})
	require.NotNil(t, noLine.Ref)
	assert.Equal(t, "c.py", *noLine.Ref)
	assert.Nil(t, noLine.Line, "Ref only when no line present")
}

func reqByID(t *testing.T, result *hdf.HDFResults, id string) hdf.EvaluatedRequirement {
	t.Helper()
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == id {
			return req
		}
	}
	t.Fatalf("requirement %q not found", id)
	return hdf.EvaluatedRequirement{}
}

// links[].url and identifiers[].url both flow into refs[] (one Reference.URL
// each). minimal-sast carries a link URL plus a CWE identifier URL.
func TestConvertGitlabToHDF_Refs_LinksAndIdentifiers(t *testing.T) {
	input := loadFixture(t, "input/minimal-sast.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := reqByID(t, result, "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	require.Len(t, req.Refs, 2)
	require.NotNil(t, req.Refs[0].URL)
	require.NotNil(t, req.Refs[1].URL)
	assert.Equal(t, "https://owasp.org/www-community/attacks/SQL_Injection", *req.Refs[0].URL)
	assert.Equal(t, "https://cwe.mitre.org/data/definitions/89.html", *req.Refs[1].URL)
}

// A vuln with empty links[] and identifiers that carry no url emits no refs[].
func TestConvertGitlabToHDF_Refs_AbsentNotEmitted(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := reqByID(t, result, "33333333-3333-3333-3333-333333333333")
	assert.Nil(t, req.Refs)
}

// The report schema requires at least one identifier, so the committed fixtures
// all carry one; the converter must still tolerate a report that breaks that
// rule, and the empty case is the one that used to live in multi-vuln.json.
func TestConvertGitlabToHDF_EmptyIdentifiersTolerated(t *testing.T) {
	input := []byte(`{
	  "version": "15.1.0",
	  "scan": {"type": "sast", "status": "success", "start_time": "2024-01-01T00:00:00", "end_time": "2024-01-01T00:01:00",
	    "scanner": {"id": "semgrep", "name": "Semgrep", "version": "1.34.0", "vendor": {"name": "Semgrep"}},
	    "analyzer": {"id": "semgrep", "name": "Semgrep", "version": "1.0.0", "vendor": {"name": "GitLab"}}},
	  "vulnerabilities": [{
	    "id": "44444444-4444-4444-4444-444444444444", "name": "No identifiers", "severity": "Low",
	    "identifiers": [], "links": [], "location": {"file": "a.py", "start_line": 1, "end_line": 1}
	  }]
	}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := reqByID(t, result, "44444444-4444-4444-4444-444444444444")
	assert.Nil(t, req.Refs)
	nist, ok := req.Tags["nist"].([]interface{})
	require.True(t, ok)
	assert.Contains(t, nist, "SA-11")
	assert.Contains(t, nist, "RA-5")
}

// A URL present in both links[] and identifiers[] appears in refs[] only once.
func TestConvertGitlabToHDF_Refs_Dedup(t *testing.T) {
	input := []byte(`{
	  "scan": {"type": "sast", "scanner": {"name": "Semgrep"}},
	  "vulnerabilities": [{
	    "id": "dup-1",
	    "name": "Dup",
	    "severity": "High",
	    "links": [{"url": "https://example.com/shared"}],
	    "identifiers": [
	      {"type": "cwe", "name": "CWE-79", "value": "79", "url": "https://example.com/shared"},
	      {"type": "cve", "name": "CVE-2024-9", "value": "CVE-2024-9", "url": "https://example.com/other"}
	    ]
	  }]
	}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	req := reqByID(t, result, "dup-1")
	require.Len(t, req.Refs, 2)
	assert.Equal(t, "https://example.com/shared", *req.Refs[0].URL)
	assert.Equal(t, "https://example.com/other", *req.Refs[1].URL)
}

// A top-level remediation whose fixes[].id matches a vuln attaches its summary
// as a "remediation" description on that requirement only.
func TestConvertGitlabToHDF_RemediationDescription(t *testing.T) {
	input := loadFixture(t, "input/multi-vuln.json")
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	fixed := reqByID(t, result, "11111111-1111-1111-1111-111111111111")
	var found bool
	for _, d := range fixed.Descriptions {
		if d.Label == "remediation" {
			found = true
			assert.Equal(t, "Upgrade exec library to version 2.0", d.Data)
		}
	}
	assert.True(t, found, "expected a remediation description on the matched vuln")

	unfixed := reqByID(t, result, "22222222-2222-2222-2222-222222222222")
	for _, d := range unfixed.Descriptions {
		assert.NotEqual(t, "remediation", d.Label, "unmatched vuln must carry no remediation description")
	}
}

func TestConvertGitlabToHDF_UnratedSeverityMarker(t *testing.T) {
	// "Unknown" and absent severities are unrated → severity_rating: unrated;
	// rated tiers (High, Info) must not carry the marker.
	input := []byte(`{
		"version": "15.1.0",
		"scan": {
			"scanner": {"id": "semgrep", "name": "Semgrep", "version": "1.34.0"},
			"start_time": "2024-01-15T10:00:00",
			"end_time": "2024-01-15T10:01:30",
			"status": "success",
			"type": "sast"
		},
		"vulnerabilities": [
			{"id": "vuln-unknown", "name": "Unknown severity", "severity": "Unknown"},
			{"id": "vuln-absent", "name": "Absent severity"},
			{"id": "vuln-high", "name": "High severity", "severity": "High"},
			{"id": "vuln-info", "name": "Info severity", "severity": "Info"}
		]
	}`)
	result, err := ConvertGitlabToHDF(input, testVersion)
	require.NoError(t, err)

	for _, id := range []string{"vuln-unknown", "vuln-absent"} {
		req := reqByID(t, result, id)
		assert.Equal(t, shared.UnratedSeverityValue, req.Tags[shared.UnratedSeverityTag],
			"%s: unrated severity must carry severity_rating: unrated", id)
	}
	for _, id := range []string{"vuln-high", "vuln-info"} {
		req := reqByID(t, result, id)
		_, has := req.Tags[shared.UnratedSeverityTag]
		assert.False(t, has, "%s: rated severity must not carry the severity_rating tag", id)
	}
}

func TestBuildRefs_SchemeLessURLGoesToRef(t *testing.T) {
	const nvd = "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
	const redhat = "access.redhat.com/downloads/content/package-browser"
	source := []byte(`{"id":"x","severity":"High","links":[{"url":"` + redhat + `"},{"url":""}],` +
		`"identifiers":[{"type":"cve","name":"CVE-2021-44228","value":"CVE-2021-44228","url":"` + nvd + `"},` +
		`{"type":"cve","name":"dup","value":"dup","url":"` + redhat + `"}]}`)
	var vuln GitLabVulnerability
	require.NoError(t, json.Unmarshal(source, &vuln))
	refs := buildRefs(vuln)
	require.Len(t, refs, 2)
	require.NotNil(t, refs[0].Ref)
	assert.Equal(t, redhat, *refs[0].Ref.String)
	assert.Nil(t, refs[0].URL)
	require.NotNil(t, refs[1].URL)
	assert.Equal(t, nvd, *refs[1].URL)
}
