package checkov

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testVersion = "test-0.1.0"

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "fixtures", name))
	require.NoError(t, err, "failed to read fixture %s", name)
	return data
}

// ---- Contract tests ----

func TestConverterContract(t *testing.T) {
	shared.RunConverterContractTests(t, shared.ConverterContractSpec{
		ConverterName:  "checkov-to-hdf",
		ConvertFn:      func(input []byte) (interface{}, error) { return ConvertCheckovToHDF(input, testVersion) },
		MinimalFixture: "minimal.json",
	})
}

// ---- ControlType derivation ----

func TestConvertCheckovToHDF_ControlType(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	require.NotEmpty(t, reqs)

	// Every fixture check is in the mapping dataset, so each derives a
	// controlType from its real controls rather than the omitted fallback.
	for _, req := range reqs {
		require.NotNil(t, req.ControlType, "requirement %q should derive a controlType", req.ID)
		switch *req.ControlType {
		case hdf.Management, hdf.Operational, hdf.Technical, hdf.Policy, hdf.Procedure:
		default:
			t.Errorf("requirement %q has unrecognized controlType %q", req.ID, *req.ControlType)
		}
	}
}

// ---- Generator and tool metadata ----

func TestConvertCheckovToHDF_Generator(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Equal(t, "checkov-to-hdf", result.Generator.Name)
	assert.Equal(t, testVersion, result.Generator.Version)
}

func TestConvertCheckovToHDF_Tool(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	require.NotNil(t, result.Tool)
	require.NotNil(t, result.Tool.Name)
	assert.Equal(t, "Checkov", *result.Tool.Name)
	require.NotNil(t, result.Tool.Version)
	assert.Equal(t, "3.2.524", *result.Tool.Version)
	assert.Nil(t, result.Tool.Format, "scan scope is not a format; check_type lives in requirement tags (kpvj)")
}

// ---- Baseline structure ----

func TestConvertCheckovToHDF_BaselineCount(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Baselines, 1)
}

func TestConvertCheckovToHDF_BaselineName(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Equal(t, "Checkov Scan", result.Baselines[0].Name)
}

func TestConvertCheckovToHDF_Checksum(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	require.NotNil(t, result.Baselines[0].ResultsChecksum)
	assert.Equal(t, hdf.Sha256, result.Baselines[0].ResultsChecksum.Algorithm)
	assert.NotEmpty(t, result.Baselines[0].ResultsChecksum.Value)
}

// ---- Grouping by check_id ----

func TestConvertCheckovToHDF_GroupsByCheckID(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	// minimal.json has CKV_TF_2 (2 passed), CKV_TF_1 (3 failed),
	// CKV2_AWS_6 (1 skipped), CKV_AWS_18 (1 skipped) → 4 unique check_ids
	reqs := result.Baselines[0].Requirements
	assert.Len(t, reqs, 4)
}

func TestConvertCheckovToHDF_MultipleResultsPerRequirement(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	var ckvTF1 *hdf.EvaluatedRequirement
	for i := range reqs {
		if reqs[i].ID == "CKV_TF_1" {
			ckvTF1 = &reqs[i]
			break
		}
	}
	require.NotNil(t, ckvTF1, "expected requirement CKV_TF_1")
	assert.Len(t, ckvTF1.Results, 3, "CKV_TF_1 should have 3 results (one per resource)")
}

// ---- Requirement fields ----

func TestConvertCheckovToHDF_RequirementID(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	ids := make(map[string]bool)
	for _, req := range result.Baselines[0].Requirements {
		ids[req.ID] = true
	}
	assert.True(t, ids["CKV_TF_1"], "expected requirement ID CKV_TF_1")
	assert.True(t, ids["CKV_TF_2"], "expected requirement ID CKV_TF_2")
	assert.True(t, ids["CKV2_AWS_6"], "expected requirement ID CKV2_AWS_6")
	assert.True(t, ids["CKV_AWS_18"], "expected requirement ID CKV_AWS_18")
}

func TestConvertCheckovToHDF_RequirementTitle(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			require.NotNil(t, req.Title)
			assert.Equal(t, "Ensure Terraform module sources use a commit hash", *req.Title)
		}
	}
}

// ---- Status mapping ----

func TestConvertCheckovToHDF_StatusPassed(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_2" {
			for _, r := range req.Results {
				assert.Equal(t, hdf.Passed, r.Status)
			}
		}
	}
}

func TestConvertCheckovToHDF_StatusFailed(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			for _, r := range req.Results {
				assert.Equal(t, hdf.Failed, r.Status)
			}
		}
	}
}

func TestConvertCheckovToHDF_StatusSkipped(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV2_AWS_6" {
			for _, r := range req.Results {
				assert.Equal(t, hdf.NotReviewed, r.Status)
			}
		}
	}
}

// ---- Skip message ----

func TestConvertCheckovToHDF_SkipMessage(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV2_AWS_6" {
			r := req.Results[0]
			require.NotNil(t, r.Message)
			assert.Contains(t, *r.Message, "Skipping public access block for demo")
		}
	}
}

// ---- CodeDesc ----

func TestConvertCheckovToHDF_CodeDesc(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			r := req.Results[0]
			assert.Contains(t, r.CodeDesc, "vpc")
		}
	}
}

// ---- Code (CODE-tab: requirement.code from code_block) ----

func TestConvertCheckovToHDF_Code(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	var ckvTF1 *hdf.EvaluatedRequirement
	for i := range result.Baselines[0].Requirements {
		if result.Baselines[0].Requirements[i].ID == "CKV_TF_1" {
			ckvTF1 = &result.Baselines[0].Requirements[i]
		}
	}
	require.NotNil(t, ckvTF1, "expected requirement CKV_TF_1")
	require.NotNil(t, ckvTF1.Code, "requirement.code must carry the code_block source snippet")

	expected := strings.Join([]string{
		`26 module "vpc" {`,
		`27   source  = "terraform-aws-modules/vpc/aws"`,
		`28   version = "5.8.1"`,
		"29 ",
		`30   name = "education-vpc"`,
	}, "\n")
	assert.Equal(t, expected, *ckvTF1.Code)
}

func TestConvertCheckovToHDF_CodeNilWhenNoCodeBlock(t *testing.T) {
	// code_block is null in this inline fixture → requirement.code must be omitted.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_TEST_1",
				"check_name": "Test check",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	assert.Nil(t, result.Baselines[0].Requirements[0].Code, "code must be nil when code_block is null")
}

func TestConvertCheckovToHDF_CodeBlockDefensive(t *testing.T) {
	// Malformed/empty code_block entries: non-array and short entries are skipped,
	// a non-string source renders as an empty line, no-newline source is kept verbatim,
	// and an empty array yields no code. Mirrors the TS renderer for Go/TS parity.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_EDGE_1",
				"check_name": "Mixed code_block",
				"check_result": {"result": "FAILED"},
				"severity": "LOW",
				"file_path": "/main.tf",
				"file_line_range": [26, 30],
				"resource": "edge",
				"guideline": null,
				"code_block": [[26, "valid line\n"], "not-an-array", [27], [28, 123], [29, "no-eol"]],
				"check_class": "test"
			}, {
				"check_id": "CKV_EDGE_2",
				"check_name": "Empty code_block",
				"check_result": {"result": "FAILED"},
				"severity": "LOW",
				"file_path": "/main.tf",
				"file_line_range": [1, 1],
				"resource": "edge2",
				"guideline": null,
				"code_block": [],
				"check_class": "test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 2, "skipped": 0, "parsing_errors": 0, "resource_count": 2, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	byID := map[string]*string{}
	for i := range result.Baselines[0].Requirements {
		r := result.Baselines[0].Requirements[i]
		byID[r.ID] = r.Code
	}
	require.NotNil(t, byID["CKV_EDGE_1"], "mixed code_block must still yield code from valid entries")
	assert.Equal(t, "26 valid line\n28 \n29 no-eol", *byID["CKV_EDGE_1"])
	assert.Nil(t, byID["CKV_EDGE_2"], "empty code_block array must yield no code")
}

// ---- Impact ----

func TestConvertCheckovToHDF_ImpactDefault(t *testing.T) {
	// No severity in open-source checkov → default 0.5
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			assert.InDelta(t, 0.5, req.Impact, 0.001)
		}
	}
}

func TestConvertCheckovToHDF_ImpactFromSeverity(t *testing.T) {
	// Inline fixture with severity set
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_TEST_1",
				"check_name": "Test check with critical severity",
				"check_result": {"result": "FAILED"},
				"severity": "CRITICAL",
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}, {
				"check_id": "CKV_TEST_2",
				"check_name": "Test check with low severity",
				"check_result": {"result": "FAILED"},
				"severity": "LOW",
				"file_path": "/main.tf",
				"file_line_range": [6, 10],
				"resource": "aws_s3_bucket.test2",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 2, "skipped": 0, "parsing_errors": 0, "resource_count": 2, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TEST_1" {
			assert.InDelta(t, 0.9, req.Impact, 0.001, "CRITICAL should map to 0.9")
		}
		if req.ID == "CKV_TEST_2" {
			assert.InDelta(t, 0.3, req.Impact, 0.001, "LOW should map to 0.3")
		}
	}
}

func TestConvertCheckovToHDF_UnratedSeverityMarker(t *testing.T) {
	// severity: null (open-source checkov) → severity_rating: unrated; a rated
	// severity must not carry the marker.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_UNRATED_1",
				"check_name": "Check without severity",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}, {
				"check_id": "CKV_RATED_1",
				"check_name": "Check with severity",
				"check_result": {"result": "FAILED"},
				"severity": "HIGH",
				"file_path": "/main.tf",
				"file_line_range": [6, 10],
				"resource": "aws_s3_bucket.test2",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 2, "skipped": 0, "parsing_errors": 0, "resource_count": 2, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	byID := map[string]map[string]interface{}{}
	for _, req := range result.Baselines[0].Requirements {
		byID[req.ID] = req.Tags
	}
	require.Contains(t, byID, "CKV_UNRATED_1")
	require.Contains(t, byID, "CKV_RATED_1")
	assert.Equal(t, "unrated", byID["CKV_UNRATED_1"]["severity_rating"], "null severity must carry severity_rating: unrated")
	_, has := byID["CKV_RATED_1"]["severity_rating"]
	assert.False(t, has, "rated severity must not carry the severity_rating tag")
}

// ---- Descriptions ----

func TestConvertCheckovToHDF_DescriptionDefault(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			defaultDesc := findDescription(req.Descriptions, "default")
			require.NotNil(t, defaultDesc, "expected a 'default' description")
			assert.Contains(t, defaultDesc.Data, "Ensure Terraform module sources use a commit hash")
		}
	}
}

func TestConvertCheckovToHDF_DescriptionCheck(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "CKV_TF_1" {
			checkDesc := findDescription(req.Descriptions, "check")
			require.NotNil(t, checkDesc, "expected a 'check' description")
			assert.Contains(t, checkDesc.Data, "prismacloud.io")
		}
	}
}

func findDescription(descs []hdf.Description, label string) *hdf.Description {
	for i := range descs {
		if descs[i].Label == label {
			return &descs[i]
		}
	}
	return nil
}

// ---- NIST tags ----

func TestConvertCheckovToHDF_MappedCheckTags(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	req := checkovRequirement(t, result, "CKV_AWS_18")
	assert.Equal(t, []string{"AU-2", "AU-12"}, req.Tags["nist"])
	assert.Equal(t, []string{"CCI-000130", "CCI-000169"}, req.Tags["cci"])
	assert.NotNil(t, req.ControlType, "a mapped check derives its controlType from its real controls")
}

func TestConvertCheckovToHDF_UnmappedCheckFallsBack(t *testing.T) {
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_SYNTHETIC_UNMAPPED_1",
				"check_name": "Synthetic check absent from the mapping dataset",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "checkov.terraform.checks.resource.Test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.506"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	req := checkovRequirement(t, result, "CKV_SYNTHETIC_UNMAPPED_1")
	assert.Equal(t, []string{"SA-11", "RA-5"}, req.Tags["nist"])
	assert.Equal(t, []string{"CCI-001643", "CCI-003173"}, req.Tags["cci"])
	assert.Nil(t, req.ControlType, "the static fallback bundle must not derive a controlType")
	assert.Equal(t, "unrated", req.Tags["severity_rating"])
}

func checkovRequirement(t *testing.T, result *hdf.HDFResults, id string) hdf.EvaluatedRequirement {
	t.Helper()
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == id {
			return req
		}
	}
	t.Fatalf("requirement %s not found", id)
	return hdf.EvaluatedRequirement{}
}

// ---- Multi-framework ----

func TestConvertCheckovToHDF_MultiFramework(t *testing.T) {
	input := loadFixture(t, "input/multi-framework.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	// Multi-framework merges all checks into one baseline
	require.Len(t, result.Baselines, 1)
	assert.Equal(t, "Checkov Scan", result.Baselines[0].Name)

	// Should have checks from both terraform and dockerfile
	reqs := result.Baselines[0].Requirements
	ids := make(map[string]bool)
	for _, req := range reqs {
		ids[req.ID] = true
	}
	// From terraform
	assert.True(t, ids["CKV_TF_1"], "expected terraform check CKV_TF_1")
	// From dockerfile
	assert.True(t, ids["CKV_DOCKER_7"], "expected dockerfile check CKV_DOCKER_7")
}

// countDistinctCheckIDs parses raw checkov JSON generically — deliberately NOT
// the converter's structs — and returns the number of distinct check_id values
// across every framework's passed/failed/skipped checks. The converter groups
// checks by check_id (one requirement per group), so the distinct count, not the
// raw check count, is the ground truth.
func countDistinctCheckIDs(t *testing.T, input []byte) int {
	t.Helper()
	type check struct {
		CheckID string `json:"check_id"`
	}
	type report struct {
		Results struct {
			Passed  []check `json:"passed_checks"`
			Failed  []check `json:"failed_checks"`
			Skipped []check `json:"skipped_checks"`
		} `json:"results"`
	}
	trimmed := input
	var reports []report
	if len(trimmed) > 0 && trimmed[0] == '[' {
		require.NoError(t, json.Unmarshal(trimmed, &reports), "failed to parse checkov array for anchor count")
	} else {
		var single report
		require.NoError(t, json.Unmarshal(trimmed, &single), "failed to parse checkov object for anchor count")
		reports = []report{single}
	}

	distinct := make(map[string]struct{})
	for _, r := range reports {
		for _, c := range r.Results.Passed {
			distinct[c.CheckID] = struct{}{}
		}
		for _, c := range r.Results.Failed {
			distinct[c.CheckID] = struct{}{}
		}
		for _, c := range r.Results.Skipped {
			distinct[c.CheckID] = struct{}{}
		}
	}
	return len(distinct)
}

// Ground-truth anchor: one requirement per distinct check_id (checks sharing a
// check_id are grouped). Counted independently of the converter so a silent
// under-extraction fails even when Go and TS goldens agree.
func TestConvertCheckovToHDF_EachResultCarriesItsResourcesLocation(t *testing.T) {
	result, err := ConvertCheckovToHDF(loadFixture(t, "input/multi-framework.json"), testVersion)
	require.NoError(t, err)
	var tf1 *hdf.EvaluatedRequirement
	for i := range result.Baselines[0].Requirements {
		if result.Baselines[0].Requirements[i].ID == "CKV_TF_1" {
			tf1 = &result.Baselines[0].Requirements[i]
		}
	}
	require.NotNil(t, tf1)
	require.Len(t, tf1.Results, 2)
	for i, want := range []float64{26, 51} {
		loc := tf1.Results[i].SourceLocation
		require.NotNil(t, loc, "result %d", i)
		assert.Equal(t, "/main.tf", *loc.Ref)
		require.NotNil(t, loc.Line)
		assert.InDelta(t, want, *loc.Line, 0, "the start of the resource's line range")
	}
}

func TestCheckToResult_SourceLocationFollowsFilePathAndRange(t *testing.T) {
	noRange := checkToResult(CheckovCheck{FilePath: "/Dockerfile"}, time.Time{})
	require.NotNil(t, noRange.SourceLocation)
	assert.Equal(t, "/Dockerfile", *noRange.SourceLocation.Ref)
	assert.Nil(t, noRange.SourceLocation.Line, "no line range, no line")

	assert.Nil(t, checkToResult(CheckovCheck{FileLineRange: []int{3, 4}}, time.Time{}).SourceLocation,
		"no file, no location, as for the requirement")
}

func TestConvertCheckovToHDF_DistinctCheckIDAnchor(t *testing.T) {
	input := loadFixture(t, "input/multi-framework.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	shared.AssertRequirementCount(t, result, countDistinctCheckIDs(t, input),
		"multi-framework.json: one requirement per distinct check_id")
}

func TestConvertCheckovToHDF_CheckTypeTags(t *testing.T) {
	input := loadFixture(t, "input/multi-framework.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	// Scan scope moved out of tool.format: each requirement is tagged with
	// the check_type of the report(s) it came from.
	assert.Nil(t, result.Tool.Format)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, b := range result.Baselines {
		for _, r := range b.Requirements {
			byID[r.ID] = r
		}
	}
	require.Contains(t, byID, "CKV_TF_1")
	require.Contains(t, byID, "CKV_DOCKER_7")
	assert.Equal(t, []string{"terraform"}, byID["CKV_TF_1"].Tags["check_type"])
	assert.Equal(t, []string{"dockerfile"}, byID["CKV_DOCKER_7"].Tags["check_type"])
}

// ---- bc_check_id tag ----

func TestConvertCheckovToHDF_BcCheckIDTag(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range result.Baselines[0].Requirements {
		byID[r.ID] = r
	}
	require.Contains(t, byID, "CKV_TF_1")
	require.Contains(t, byID, "CKV_AWS_18")
	assert.Equal(t, "BC_CROSS_1", byID["CKV_TF_1"].Tags["bc_check_id"],
		"bc_check_id must carry the Bridgecrew check identifier as a string")
	assert.Equal(t, "BC_AWS_S3_13", byID["CKV_AWS_18"].Tags["bc_check_id"])
}

func TestConvertCheckovToHDF_BcCheckIDOmittedWhenAbsent(t *testing.T) {
	// No bc_check_id key on the check → the tag must be omitted entirely.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_NOBC_1",
				"check_name": "No bc_check_id",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	_, present := result.Baselines[0].Requirements[0].Tags["bc_check_id"]
	assert.False(t, present, "bc_check_id tag must be absent when the source field is missing")
}

func TestConvertCheckovToHDF_BcCheckIDOmittedWhenNull(t *testing.T) {
	// Explicit null bc_check_id → the tag must be omitted entirely.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_NULLBC_1",
				"check_name": "Null bc_check_id",
				"bc_check_id": null,
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	_, present := result.Baselines[0].Requirements[0].Tags["bc_check_id"]
	assert.False(t, present, "bc_check_id tag must be absent when the source field is null")
}

// ---- SourceLocation ----

func TestConvertCheckovToHDF_SourceLocation(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range result.Baselines[0].Requirements {
		byID[r.ID] = r
	}
	require.Contains(t, byID, "CKV_TF_1")
	loc := byID["CKV_TF_1"].SourceLocation
	require.NotNil(t, loc, "requirement must carry structured sourceLocation")
	require.NotNil(t, loc.Ref)
	assert.Equal(t, "/main.tf", *loc.Ref, "ref is file_path of the representative check")
	require.NotNil(t, loc.Line, "line is the START of file_line_range [26,49]")
	assert.InDelta(t, 26.0, *loc.Line, 0.001)

	// A skipped check anchored elsewhere in the file.
	require.Contains(t, byID, "CKV_AWS_18")
	skipLoc := byID["CKV_AWS_18"].SourceLocation
	require.NotNil(t, skipLoc)
	require.NotNil(t, skipLoc.Line)
	assert.InDelta(t, 115.0, *skipLoc.Line, 0.001, "line is START of file_line_range [115,119]")
}

func TestConvertCheckovToHDF_SourceLocationOmittedWhenNoFilePath(t *testing.T) {
	// Empty file_path → the whole sourceLocation field must be omitted.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_NOLOC_1",
				"check_name": "No file_path",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "",
				"file_line_range": [1, 5],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	assert.Nil(t, result.Baselines[0].Requirements[0].SourceLocation,
		"sourceLocation must be omitted when file_path is absent")
}

func TestConvertCheckovToHDF_SourceLocationRefOnlyWhenNoLineRange(t *testing.T) {
	// file_path present but empty file_line_range → Ref only, Line omitted.
	input := []byte(`{
		"check_type": "terraform",
		"results": {
			"passed_checks": [],
			"failed_checks": [{
				"check_id": "CKV_NORANGE_1",
				"check_name": "No line range",
				"check_result": {"result": "FAILED"},
				"severity": null,
				"file_path": "/main.tf",
				"file_line_range": [],
				"resource": "aws_s3_bucket.test",
				"guideline": null,
				"code_block": null,
				"check_class": "test"
			}],
			"skipped_checks": [],
			"parsing_errors": []
		},
		"summary": {"passed": 0, "failed": 1, "skipped": 0, "parsing_errors": 0, "resource_count": 1, "checkov_version": "3.2.524"}
	}`)
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	loc := result.Baselines[0].Requirements[0].SourceLocation
	require.NotNil(t, loc)
	require.NotNil(t, loc.Ref)
	assert.Equal(t, "/main.tf", *loc.Ref)
	assert.Nil(t, loc.Line, "line must be omitted when file_line_range is empty")
}

// ---- Empty checks ----

func TestConvertCheckovToHDF_EmptyChecks(t *testing.T) {
	input := loadFixture(t, "input/empty.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Baselines, 1)
	require.Len(t, result.Baselines[0].Requirements, 1)

	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "checkov-no-findings", req.ID)
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Passed, req.Results[0].Status)
	assert.Contains(t, req.Results[0].CodeDesc, "Checkov")
	assert.Contains(t, req.Results[0].CodeDesc, "terraform")
	assert.Contains(t, req.Results[0].CodeDesc, "zero findings")
}

// ---- SARIF routing ----

func TestConvertCheckovToHDF_SARIFRouting(t *testing.T) {
	sarifPath := filepath.Join(shared.GetConvertersDir(), "sarif-to-hdf", "fixtures", "input", "gosec.sarif")
	input, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Skipf("SARIF fixture not found: %s", sarifPath)
	}

	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err, "SARIF input should be accepted by checkov converter")
	require.NotNil(t, result)
	require.Len(t, result.Baselines, 1)
	assert.NotEmpty(t, result.Baselines[0].Requirements)
}

// ---- Snapshot tests ----

func TestSnapshots(t *testing.T) {
	// Checkov JSON carries no per-finding scan time; startTime is the conversion-time fallback.
	shared.RunSnapshotTests(t, "checkov-to-hdf", func(input []byte) (interface{}, error) {
		return ConvertCheckovToHDF(input, "1.0.0")
	}, "*")
}

func TestConvertCheckovToHDF_VerificationMethod(t *testing.T) {
	input := loadFixture(t, "input/minimal.json")
	result, err := ConvertCheckovToHDF(input, testVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines)
	reqs := result.Baselines[0].Requirements
	require.NotEmpty(t, reqs)

	for _, req := range reqs {
		require.NotNil(t, req.VerificationMethod, "every requirement must have verificationMethod set")
		assert.Equal(t, hdf.VerificationMethodEnumAutomated, *req.VerificationMethod,
			"requirement %q should be marked automated", req.ID)
	}
}
