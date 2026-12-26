package gosec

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
	require.NoError(t, err, "failed to read fixture %s", name)
	return data
}

// ---- ConvertGosecToHDF top-level ----

func TestConverterContract(t *testing.T) {
	shared.RunConverterContractTests(t, shared.ConverterContractSpec{
		ConverterName:  "gosec-to-hdf",
		ConvertFn:      func(input []byte) (interface{}, error) { return ConvertGosecToHDF(input, testVersion) },
		MinimalFixture: "ethereum.json",
	})
}

func TestConvertGosecToHDF_Generator(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Equal(t, "gosec-to-hdf", result.Generator.Name)
	assert.Equal(t, testVersion, result.Generator.Version)
}

func TestConvertGosecToHDF_Tool(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	require.NotNil(t, result.Tool)
	require.NotNil(t, result.Tool.Name)
	assert.Equal(t, "gosec", *result.Tool.Name)
	require.NotNil(t, result.Tool.Version)
	assert.Equal(t, "dev", *result.Tool.Version)
	assert.Nil(t, result.Tool.Format)
}

func TestConvertGosecToHDF_BaselineCount(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	require.Len(t, result.Baselines, 1)
}

func TestConvertGosecToHDF_BaselineName(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	assert.Equal(t, "gosec Scan", result.Baselines[0].Name)
}

func TestConvertGosecToHDF_Checksum(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	require.NotNil(t, result.Baselines[0].ResultsChecksum)
	assert.Equal(t, hdf.Sha256, result.Baselines[0].ResultsChecksum.Algorithm)
	assert.NotEmpty(t, result.Baselines[0].ResultsChecksum.Value)
}

// ---- Grouping by rule_id ----

func TestConvertGosecToHDF_GroupsByRuleID(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	// ethereum.json has G104, G301, G302, G304, G404 → 5 requirements
	reqs := result.Baselines[0].Requirements
	assert.Len(t, reqs, 5)
}

func TestConvertGosecToHDF_MultipleResultsPerRequirement(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	var g304 *hdf.EvaluatedRequirement
	for i := range reqs {
		if reqs[i].ID == "G304" {
			g304 = &reqs[i]
			break
		}
	}
	require.NotNil(t, g304, "expected requirement G304")
	assert.Len(t, g304.Results, 6, "G304 should have 6 results (one per issue)")
}

// ---- Requirement fields ----

func TestConvertGosecToHDF_RequirementID(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	ids := make(map[string]bool)
	for _, req := range result.Baselines[0].Requirements {
		ids[req.ID] = true
	}
	assert.True(t, ids["G304"], "expected requirement ID G304")
	assert.True(t, ids["G404"], "expected requirement ID G404")
	assert.True(t, ids["G104"], "expected requirement ID G104")
	assert.True(t, ids["G301"], "expected requirement ID G301")
	assert.True(t, ids["G302"], "expected requirement ID G302")
}

func TestConvertGosecToHDF_RequirementTitle(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			require.NotNil(t, req.Title)
			assert.Equal(t, "Potential file inclusion via variable", *req.Title)
		}
	}
}

// ---- requirement.code (CODE tab) ----

func TestConvertGosecToHDF_RequirementCode(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	// The representative code is the literal source of the first issue in each
	// rule group — exactly what Heimdall's CODE tab renders.
	var report GosecReport
	require.NoError(t, json.Unmarshal(input, &report))
	firstCode := map[string]string{}
	for _, iss := range report.Issues {
		if _, seen := firstCode[iss.RuleID]; !seen {
			firstCode[iss.RuleID] = iss.Code
		}
	}

	for i := range result.Baselines[0].Requirements {
		req := &result.Baselines[0].Requirements[i]
		want, ok := firstCode[req.ID]
		require.True(t, ok, "unexpected requirement %s", req.ID)
		require.NotNil(t, req.Code, "requirement %s missing code (CODE tab empty)", req.ID)
		assert.Equal(t, want, *req.Code, "requirement %s code should be the literal source snippet", req.ID)
	}
}

// ---- Impact mapping ----

func TestConvertGosecToHDF_ImpactHigh(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G404" {
			assert.InDelta(t, 0.7, req.Impact, 0.001)
		}
	}
}

func TestConvertGosecToHDF_ImpactMedium(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			assert.InDelta(t, 0.5, req.Impact, 0.001)
		}
	}
}

func TestConvertGosecToHDF_ImpactLow(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G104" {
			assert.InDelta(t, 0.3, req.Impact, 0.001)
		}
	}
}

// ---- Status mapping ----

func TestConvertGosecToHDF_StatusFailed(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			for _, r := range req.Results {
				assert.Equal(t, hdf.Failed, r.Status)
			}
		}
	}
}

func TestConvertGosecToHDF_StatusNotReviewedWhenSuppressed(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	// G301 has 2 issues, both with external suppression → notReviewed
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G301" {
			require.Len(t, req.Results, 2)
			for _, r := range req.Results {
				assert.Equal(t, hdf.NotReviewed, r.Status)
			}
		}
	}
}

func TestConvertGosecToHDF_StatusNotReviewedWhenNosec(t *testing.T) {
	// Use inline fixture since real Go Ethereum data has no nosec=true issues
	input := []byte(`{
		"Golang errors": {},
		"Issues": [
			{
				"severity": "LOW", "confidence": "HIGH",
				"cwe": {"id": "703", "url": "https://cwe.mitre.org/data/definitions/703.html"},
				"rule_id": "G104", "details": "Errors unhandled.",
				"file": "/app/main.go", "code": "defer f.Close()\n",
				"line": "5", "column": "2", "nosec": true, "suppressions": null
			},
			{
				"severity": "LOW", "confidence": "HIGH",
				"cwe": {"id": "703", "url": "https://cwe.mitre.org/data/definitions/703.html"},
				"rule_id": "G104", "details": "Errors unhandled.",
				"file": "/app/util.go", "code": "_ = conn.Close()\n",
				"line": "10", "column": "8", "nosec": false, "suppressions": null
			}
		],
		"Stats": {"files": 2, "lines": 50, "nosec": 1, "found": 2},
		"GosecVersion": "dev"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G104" {
			// Two issues: one nosec=true (notReviewed), one nosec=false (failed)
			statuses := make(map[hdf.ResultStatus]int)
			for _, r := range req.Results {
				statuses[r.Status]++
			}
			assert.Equal(t, 1, statuses[hdf.NotReviewed], "nosec=true issue should be notReviewed")
			assert.Equal(t, 1, statuses[hdf.Failed], "nosec=false issue should be failed")
		}
	}
}

// ---- Skip message ----

func TestConvertGosecToHDF_SkipMessageWithJustification(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G301" {
			r := req.Results[0]
			require.NotNil(t, r.Message)
			assert.Contains(t, *r.Message, "Globally suppressed.")
			assert.Contains(t, *r.Message, "external")
		}
	}
}

func TestConvertGosecToHDF_SkipMessageNoJustification(t *testing.T) {
	// suppressions list is non-nil but justification is empty
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "MEDIUM", "confidence": "HIGH",
			"cwe": {"id": "22", "url": "https://cwe.mitre.org/data/definitions/22.html"},
			"rule_id": "G304", "details": "File inclusion",
			"file": "/app/main.go", "code": "f, _ := os.Open(x)\n",
			"line": "5", "column": "2", "nosec": false,
			"suppressions": [{"kind": "inSource", "justification": ""}]
		}],
		"Stats": {"files": 1, "lines": 10, "nosec": 0, "found": 1},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	r := result.Baselines[0].Requirements[0].Results[0]
	assert.Equal(t, hdf.NotReviewed, r.Status)
	require.NotNil(t, r.Message)
	assert.Contains(t, *r.Message, "No justification provided")
}

// ---- CodeDesc and Message ----

func TestConvertGosecToHDF_CodeDesc(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			found := false
			for _, r := range req.Results {
				if r.CodeDesc != "" {
					assert.Contains(t, r.CodeDesc, "G304")
					assert.Contains(t, r.CodeDesc, "go-ethereum-master")
					found = true
					break
				}
			}
			assert.True(t, found, "expected at least one result with non-empty CodeDesc")
		}
	}
}

func TestConvertGosecToHDF_Message(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			r := req.Results[0]
			require.NotNil(t, r.Message)
			assert.Contains(t, *r.Message, "HIGH")
			assert.Contains(t, *r.Message, "os.OpenFile")
		}
	}
}

// ---- Descriptions ----

func TestConvertGosecToHDF_DescriptionDefault(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			defaultDesc := findDescription(req.Descriptions, "default")
			require.NotNil(t, defaultDesc, "expected a 'default' description")
			assert.Equal(t, "Potential file inclusion via variable", defaultDesc.Data)
		}
	}
}

func TestConvertGosecToHDF_DescriptionCheck(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			checkDesc := findDescription(req.Descriptions, "check")
			require.NotNil(t, checkDesc, "expected a 'check' description")
			assert.Contains(t, checkDesc.Data, "CWE-22")
			assert.Contains(t, checkDesc.Data, "cwe.mitre.org")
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

// ---- NIST / CWE tags ----

func TestConvertGosecToHDF_NISTTagsFromCWE(t *testing.T) {
	// CWE-338 → SC-13 (from cwe-nist-mappings.json)
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G404" {
			nist, ok := req.Tags["nist"].([]string)
			require.True(t, ok, "nist tag should be []string")
			assert.Contains(t, nist, "SC-13")
		}
	}
}

func TestConvertGosecToHDF_NISTFallback(t *testing.T) {
	// CWE-9999 does not exist → fallback ["SI-2", "RA-5"]
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "MEDIUM", "confidence": "HIGH",
			"cwe": {"id": "9999", "url": "https://cwe.mitre.org/data/definitions/9999.html"},
			"rule_id": "G999", "details": "Unknown rule",
			"file": "/app/main.go", "code": "x()\n",
			"line": "1", "column": "1", "nosec": false, "suppressions": null
		}],
		"Stats": {"files": 1, "lines": 5, "nosec": 0, "found": 1},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	nist, ok := result.Baselines[0].Requirements[0].Tags["nist"].([]string)
	require.True(t, ok)
	assert.Equal(t, []string{"SI-2", "RA-5"}, nist)
}

func TestConvertGosecToHDF_ConfidenceTag(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	// G304's representative (first) issue carries HIGH confidence in ethereum.json.
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			assert.Equal(t, "HIGH", req.Tags["confidence"])
		}
	}
}

func TestConvertGosecToHDF_ConfidenceTagAbsentWhenEmpty(t *testing.T) {
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "MEDIUM", "confidence": "",
			"cwe": {"id": "22", "url": "https://cwe.mitre.org/data/definitions/22.html"},
			"rule_id": "G304", "details": "File inclusion",
			"file": "/app/main.go", "code": "f, _ := os.Open(x)\n",
			"line": "5", "column": "2", "nosec": false, "suppressions": null
		}],
		"Stats": {"files": 1, "lines": 10, "nosec": 0, "found": 1},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	_, has := result.Baselines[0].Requirements[0].Tags["confidence"]
	assert.False(t, has, "confidence tag must be omitted when source confidence is empty")
}

func TestConvertGosecToHDF_UnratedSeverityMarker(t *testing.T) {
	// Empty severity → severity_rating: unrated; a rated severity must not
	// carry the marker.
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "", "confidence": "HIGH",
			"cwe": {"id": "22", "url": "https://cwe.mitre.org/data/definitions/22.html"},
			"rule_id": "G304", "details": "File inclusion",
			"file": "/app/main.go", "code": "f, _ := os.Open(x)\n",
			"line": "5", "column": "2", "nosec": false, "suppressions": null
		}, {
			"severity": "HIGH", "confidence": "HIGH",
			"cwe": {"id": "338", "url": "https://cwe.mitre.org/data/definitions/338.html"},
			"rule_id": "G404", "details": "Weak random number generator",
			"file": "/app/rand.go", "code": "rand.Intn(10)\n",
			"line": "8", "column": "2", "nosec": false, "suppressions": null
		}],
		"Stats": {"files": 2, "lines": 20, "nosec": 0, "found": 2},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	byID := map[string]map[string]interface{}{}
	for _, req := range result.Baselines[0].Requirements {
		byID[req.ID] = req.Tags
	}
	require.Contains(t, byID, "G304")
	require.Contains(t, byID, "G404")
	assert.Equal(t, "unrated", byID["G304"]["severity_rating"], "empty severity must carry severity_rating: unrated")
	_, has := byID["G404"]["severity_rating"]
	assert.False(t, has, "rated severity must not carry the severity_rating tag")
}

func TestConvertGosecToHDF_CWEFirstClass(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	var g304 *hdf.EvaluatedRequirement
	for i := range result.Baselines[0].Requirements {
		if result.Baselines[0].Requirements[i].ID == "G304" {
			g304 = &result.Baselines[0].Requirements[i]
			break
		}
	}
	require.NotNil(t, g304, "expected requirement G304")

	// CWE is now a first-class []string in "CWE-N" form.
	assert.Equal(t, []string{"CWE-22"}, g304.Cwe)

	// The legacy tags.cwe object is gone; tags.nist stays.
	_, hasCweTag := g304.Tags["cwe"]
	assert.False(t, hasCweTag, "tags.cwe should be removed (CWE now first-class)")
	_, hasNist := g304.Tags["nist"]
	assert.True(t, hasNist, "tags.nist must be preserved")
}

func TestConvertGosecToHDF_CWEAbsentWhenNoID(t *testing.T) {
	// An issue with no CWE id must not emit an empty cwe[].
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "LOW", "confidence": "HIGH",
			"cwe": {"id": "", "url": ""},
			"rule_id": "G000", "details": "No CWE",
			"file": "/app/main.go", "code": "x()\n",
			"line": "1", "column": "1", "nosec": false, "suppressions": null
		}],
		"Stats": {"files": 1, "lines": 5, "nosec": 0, "found": 1},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	assert.Nil(t, result.Baselines[0].Requirements[0].Cwe, "cwe[] must be omitted when no CWE id")
}

// ---- Empty Issues ----

func TestConvertGosecToHDF_EmptyIssues(t *testing.T) {
	input := []byte(`{
		"Golang errors": {},
		"Issues": [],
		"Stats": {"files": 0, "lines": 0, "nosec": 0, "found": 0},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines[0].Requirements, 1)
	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "gosec-no-findings", req.ID)
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Passed, req.Results[0].Status)
	assert.Contains(t, req.Results[0].CodeDesc, "gosec")
	assert.Contains(t, req.Results[0].CodeDesc, "Go codebase")
}

func TestConvertGosecToHDF_EmptyIssuesFixture(t *testing.T) {
	input := loadFixture(t, "input/empty.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)
	require.Len(t, result.Baselines[0].Requirements, 1)
	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "gosec-no-findings", req.ID)
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Passed, req.Results[0].Status)
	assert.Contains(t, req.Results[0].CodeDesc, "gosec")
	assert.Contains(t, req.Results[0].CodeDesc, "Go codebase")
}

// ---- Real fixture smoke test ----

func TestConvertGosecToHDF_RealFixture(t *testing.T) {
	input := loadFixture(t, "input/real.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	reqs := result.Baselines[0].Requirements
	assert.NotEmpty(t, reqs)
	for _, req := range reqs {
		assert.NotEmpty(t, req.ID)
		assert.NotEmpty(t, req.Results)
	}
}

// ---- Helper: getImpact ----

func TestGetImpact(t *testing.T) {
	tests := []struct {
		severity string
		expected float64
	}{
		{"HIGH", 0.7},
		{"high", 0.7},
		{"MEDIUM", 0.5},
		{"medium", 0.5},
		{"LOW", 0.3},
		{"low", 0.3},
		{"", 0.5},
		{"unknown", 0.5},
	}
	for _, tc := range tests {
		t.Run(tc.severity, func(t *testing.T) {
			assert.InDelta(t, tc.expected, getImpact(tc.severity), 0.001)
		})
	}
}

// ---- Helper: isSuppressed ----

func TestIsSuppressed(t *testing.T) {
	// nosec=false, nil suppressions → not suppressed
	assert.False(t, isSuppressed(GosecIssue{Nosec: false, Suppressions: nil}))
	// nosec=true → suppressed
	assert.True(t, isSuppressed(GosecIssue{Nosec: true, Suppressions: nil}))
	// non-nil suppressions list → suppressed
	assert.True(t, isSuppressed(GosecIssue{Nosec: false, Suppressions: []GosecSuppression{{Kind: "external", Justification: "ok"}}}))
}

// ---- Helper: formatSkipMessage ----

func TestFormatSkipMessage(t *testing.T) {
	// nil suppressions → no skip message
	assert.Nil(t, formatSkipMessage(nil))

	// empty slice → "No justification provided"
	msg := formatSkipMessage([]GosecSuppression{})
	require.NotNil(t, msg)
	assert.Equal(t, "No justification provided", *msg)

	// with justification
	msg = formatSkipMessage([]GosecSuppression{{Kind: "external", Justification: "Globally suppressed."}})
	require.NotNil(t, msg)
	assert.Contains(t, *msg, "Globally suppressed.")
	assert.Contains(t, *msg, "external")

	// justification empty in a suppression → "No justification provided"
	msg = formatSkipMessage([]GosecSuppression{{Kind: "inSource", Justification: ""}})
	require.NotNil(t, msg)
	assert.Contains(t, *msg, "No justification provided")
	assert.Contains(t, *msg, "inSource")
}

// ---- Helper: formatCodeDesc ----

func TestFormatCodeDesc(t *testing.T) {
	issue := GosecIssue{RuleID: "G304", File: "/app/main.go", Line: "42", Column: "12"}
	desc := formatCodeDesc(issue)
	assert.Contains(t, desc, "G304")
	assert.Contains(t, desc, "/app/main.go")
	assert.Contains(t, desc, "42")
	assert.Contains(t, desc, "12")
}

// ---- Helper: formatMessage ----

func TestFormatMessage(t *testing.T) {
	issue := GosecIssue{Confidence: "HIGH", Code: "os.Open(x)\n"}
	msg := formatMessage(issue)
	assert.Contains(t, msg, "HIGH")
	assert.Contains(t, msg, "os.Open(x)")
}

// ---- Helper: nistTags ----

func TestNistTagsForIssue_KnownCWE(t *testing.T) {
	issue := GosecIssue{CWE: GosecCWE{ID: "338", URL: "https://cwe.mitre.org/data/definitions/338.html"}}
	tags := nistTagsForIssue(issue)
	assert.Contains(t, tags, "SC-13")
}

func TestNistTagsForIssue_UnknownCWE(t *testing.T) {
	issue := GosecIssue{CWE: GosecCWE{ID: "99999"}}
	tags := nistTagsForIssue(issue)
	assert.Equal(t, []string{"SI-2", "RA-5"}, tags)
}

func TestNistTagsForIssue_EmptyCWE(t *testing.T) {
	issue := GosecIssue{CWE: GosecCWE{ID: ""}}
	tags := nistTagsForIssue(issue)
	assert.Equal(t, []string{"SI-2", "RA-5"}, tags)
}

// ---- Helper: cweIDs ----

func TestCweIDs(t *testing.T) {
	assert.Equal(t, []string{"CWE-22"}, cweIDs(GosecIssue{CWE: GosecCWE{ID: "22"}}))
	assert.Nil(t, cweIDs(GosecIssue{CWE: GosecCWE{ID: ""}}))
}

// ---- requirement.sourceLocation (structured locus) ----

func TestConvertGosecToHDF_SourceLocation(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	// G304's representative (first) issue in ethereum.json is bloom.go:86.
	for _, req := range result.Baselines[0].Requirements {
		if req.ID == "G304" {
			require.NotNil(t, req.SourceLocation, "G304 should carry a sourceLocation")
			require.NotNil(t, req.SourceLocation.Ref)
			assert.Equal(t, `C:\Users\REDACTED\Downloads\go-ethereum-master\core\state\pruner\bloom.go`, *req.SourceLocation.Ref)
			require.NotNil(t, req.SourceLocation.Line)
			assert.InDelta(t, 86.0, *req.SourceLocation.Line, 0.001)
		}
	}
}

func TestConvertGosecToHDF_SourceLocationOmittedWhenNoFile(t *testing.T) {
	// An issue with no file must not emit a sourceLocation.
	input := []byte(`{
		"Golang errors": {},
		"Issues": [{
			"severity": "MEDIUM", "confidence": "HIGH",
			"cwe": {"id": "22", "url": "https://cwe.mitre.org/data/definitions/22.html"},
			"rule_id": "G304", "details": "File inclusion",
			"file": "", "code": "f, _ := os.Open(x)\n",
			"line": "5", "column": "2", "nosec": false, "suppressions": null
		}],
		"Stats": {"files": 1, "lines": 10, "nosec": 0, "found": 1},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	assert.Nil(t, result.Baselines[0].Requirements[0].SourceLocation,
		"sourceLocation must be omitted when the issue carries no file")
}

func TestParseSourceLine(t *testing.T) {
	tests := []struct {
		name string
		line string
		want *float64
	}{
		{"plain", "42", ptrFloat(42)},
		{"range uses start", "108-110", ptrFloat(108)},
		{"empty", "", nil},
		{"non-numeric", "abc", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseSourceLine(tc.line)
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.InDelta(t, *tc.want, *got, 0.001)
		})
	}
}

func TestBuildSourceLocation(t *testing.T) {
	// No file → nil.
	assert.Nil(t, buildSourceLocation(GosecIssue{File: "", Line: "5"}))

	// File + numeric line.
	loc := buildSourceLocation(GosecIssue{File: "/app/main.go", Line: "42"})
	require.NotNil(t, loc)
	require.NotNil(t, loc.Ref)
	assert.Equal(t, "/app/main.go", *loc.Ref)
	require.NotNil(t, loc.Line)
	assert.InDelta(t, 42.0, *loc.Line, 0.001)

	// File but non-numeric line → Ref only, Line omitted.
	loc = buildSourceLocation(GosecIssue{File: "/app/main.go", Line: ""})
	require.NotNil(t, loc)
	require.NotNil(t, loc.Ref)
	assert.Nil(t, loc.Line)
}

func ptrFloat(f float64) *float64 { return &f }

// ---- SARIF format detection and routing ----

func TestConvertGosecToHDF_SARIFRouting(t *testing.T) {
	// Load the gosec SARIF fixture from the SARIF converter's fixtures
	sarifPath := filepath.Join(shared.GetConvertersDir(), "sarif-to-hdf", "fixtures", "input", "gosec.sarif")
	input, err := os.ReadFile(sarifPath)
	require.NoError(t, err, "Failed to read gosec.sarif fixture")

	// Should be detected as SARIF and routed to the SARIF converter
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err, "SARIF input should be accepted by gosec converter")
	require.NotNil(t, result)

	// Verify the SARIF converter produced the output (baseline name = tool driver name)
	require.Len(t, result.Baselines, 1)
	assert.Equal(t, "gosec", result.Baselines[0].Name)
	assert.NotEmpty(t, result.Baselines[0].Requirements)

	// Verify enriched SARIF data came through (CWE from relationships)
	reqs := result.Baselines[0].Requirements
	var g201 *hdf.EvaluatedRequirement
	for i := range reqs {
		if reqs[i].ID == "G201" {
			g201 = &reqs[i]
			break
		}
	}
	require.NotNil(t, g201, "expected G201 requirement from SARIF")
	cweIds, ok := g201.Tags["cwe"].([]string)
	require.True(t, ok, "CWE should be []string from SARIF converter")
	assert.Contains(t, cweIds, "CWE-89")
}

func TestSnapshots(t *testing.T) {
	// gosec output carries no per-finding timestamp.
	shared.RunSnapshotTests(t, "gosec-to-hdf", func(input []byte) (interface{}, error) {
		return ConvertGosecToHDF(input, "1.0.0")
	}, "*")
}

// countDistinctGosecRules unmarshals raw gosec JSON into a minimal local struct
// — deliberately NOT the converter's structs — and returns the number of
// distinct rule_id values across all Issues. gosec's emission unit is the
// distinct rule (issues sharing a rule_id collapse into one requirement with
// many results), so a plain Issues count would overshoot.
func countDistinctGosecRules(t *testing.T, input []byte) int {
	t.Helper()
	var doc struct {
		Issues []struct {
			RuleID string `json:"rule_id"`
		} `json:"Issues"`
	}
	require.NoError(t, json.Unmarshal(input, &doc), "failed to parse gosec JSON for anchor count")
	distinct := make(map[string]struct{})
	for _, i := range doc.Issues {
		distinct[i.RuleID] = struct{}{}
	}
	return len(distinct)
}

// Ground-truth anchor: the converter emits one requirement per DISTINCT rule_id.
// The distinct count is derived independently of the converter's parser, so a
// silent under-extraction (e.g. dropping a rule group) fails even when Go/TS
// golden parity agrees. ethereum.json's 173 issues collapse to 5 rules.
func TestConvertGosecToHDF_DistinctRuleAnchor(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	shared.AssertRequirementCount(t, result, countDistinctGosecRules(t, input),
		"ethereum.json: one requirement per distinct rule_id")
}

// ---- Auxiliary scan metadata (baseline.extensions.passthrough['gosec']) ----

// gosecExt extracts the gosec extensions object from a converted baseline.
func gosecExt(t *testing.T, result *hdf.HDFResults) map[string]interface{} {
	t.Helper()
	require.NotNil(t, result.Baselines[0].Extensions, "baseline.extensions should be present")
	gosec, ok := result.Baselines[0].Extensions.Passthrough["gosec"].(map[string]interface{})
	require.True(t, ok, "extensions.passthrough.gosec should be an object")
	return gosec
}

func TestConvertGosecToHDF_ExtensionsStats(t *testing.T) {
	// ethereum.json carries Stats={files:156,lines:46219,nosec:0,found:171}.
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	gosec := gosecExt(t, result)
	stats, ok := gosec["stats"].(*GosecStats)
	require.True(t, ok, "extensions.gosec.stats should be *GosecStats")
	assert.Equal(t, GosecStats{Files: 156, Lines: 46219, Nosec: 0, Found: 171}, *stats)

	// ethereum.json has an empty "Golang errors" map → goErrors omitted.
	_, hasErrors := gosec["goErrors"]
	assert.False(t, hasErrors, "goErrors must be omitted when Golang errors is empty")
}

func TestConvertGosecToHDF_ExtensionsGoErrors(t *testing.T) {
	// Non-empty "Golang errors" (real gosec shape: file → [{line,column,error}]).
	input := []byte(`{
		"Golang errors": {
			"/app/z.go": [{"line": 3, "column": 1, "error": "expected ';', found 'EOF'"}],
			"/app/a.go": [
				{"line": 10, "column": 5, "error": "undefined: Foo"},
				{"line": 12, "column": 2, "error": "undefined: Bar"}
			]
		},
		"Issues": [],
		"Stats": {"files": 2, "lines": 40, "nosec": 0, "found": 0},
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	gosec := gosecExt(t, result)
	goErrors, ok := gosec["goErrors"].([]gosecFlatGoError)
	require.True(t, ok, "extensions.gosec.goErrors should be []gosecFlatGoError")

	// Files are sorted ("/app/a.go" before "/app/z.go"); per-file order preserved.
	assert.Equal(t, []gosecFlatGoError{
		{File: "/app/a.go", Line: 10, Column: 5, Error: "undefined: Foo"},
		{File: "/app/a.go", Line: 12, Column: 2, Error: "undefined: Bar"},
		{File: "/app/z.go", Line: 3, Column: 1, Error: "expected ';', found 'EOF'"},
	}, goErrors)

	stats, ok := gosec["stats"].(*GosecStats)
	require.True(t, ok)
	assert.Equal(t, GosecStats{Files: 2, Lines: 40, Nosec: 0, Found: 0}, *stats)
}

func TestConvertGosecToHDF_GoErrorsSortedByteOrder(t *testing.T) {
	// Byte order: U+FF41 (EF BD 81) before U+1F600 (F0 9F 98 80); TS asserts the same.
	input := []byte(`{
		"Golang errors": {
			"/app/😀.go": [{"line": 1, "column": 1, "error": "e2"}],
			"/app/ａ.go": [{"line": 2, "column": 1, "error": "e1"}]
		},
		"Issues": [],
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)

	goErrors, ok := gosecExt(t, result)["goErrors"].([]gosecFlatGoError)
	require.True(t, ok)
	assert.Equal(t, []gosecFlatGoError{
		{File: "/app/ａ.go", Line: 2, Column: 1, Error: "e1"},
		{File: "/app/😀.go", Line: 1, Column: 1, Error: "e2"},
	}, goErrors)
}

func TestConvertGosecToHDF_ExtensionsAbsentWhenNoMetadata(t *testing.T) {
	// No Stats key and no Golang errors → extensions omitted entirely.
	input := []byte(`{
		"Issues": [{
			"severity": "LOW", "confidence": "HIGH",
			"cwe": {"id": "703", "url": "https://cwe.mitre.org/data/definitions/703.html"},
			"rule_id": "G104", "details": "Errors unhandled.",
			"file": "/app/main.go", "code": "defer f.Close()\n",
			"line": "5", "column": "2", "nosec": false, "suppressions": null
		}],
		"GosecVersion": "2.18.0"
	}`)
	result, err := ConvertGosecToHDF(input, testVersion)
	require.NoError(t, err)
	assert.Nil(t, result.Baselines[0].Extensions,
		"extensions must be omitted when the source carries neither Stats nor Golang errors")
}

func TestFlattenGoErrors(t *testing.T) {
	// Empty / nil map → nil.
	assert.Nil(t, flattenGoErrors(nil))
	assert.Nil(t, flattenGoErrors(map[string][]GosecGoError{}))

	// Sorted by file; per-file order preserved.
	out := flattenGoErrors(map[string][]GosecGoError{
		"b.go": {{Line: 1, Column: 1, Err: "e1"}},
		"a.go": {{Line: 2, Column: 2, Err: "e2"}, {Line: 3, Column: 3, Err: "e3"}},
	})
	assert.Equal(t, []gosecFlatGoError{
		{File: "a.go", Line: 2, Column: 2, Error: "e2"},
		{File: "a.go", Line: 3, Column: 3, Error: "e3"},
		{File: "b.go", Line: 1, Column: 1, Error: "e1"},
	}, out)
}

func TestBuildGosecExtensions(t *testing.T) {
	// Neither Stats nor errors → nil.
	assert.Nil(t, buildGosecExtensions(GosecReport{}))

	// Stats only.
	ext := buildGosecExtensions(GosecReport{Stats: &GosecStats{Files: 1, Lines: 2, Nosec: 0, Found: 1}})
	require.NotNil(t, ext)
	gosec := ext.Passthrough["gosec"].(map[string]interface{})
	assert.Equal(t, &GosecStats{Files: 1, Lines: 2, Nosec: 0, Found: 1}, gosec["stats"])
	_, hasErrors := gosec["goErrors"]
	assert.False(t, hasErrors)

	// Errors only (no Stats).
	ext = buildGosecExtensions(GosecReport{GolangErrors: map[string][]GosecGoError{
		"x.go": {{Line: 1, Column: 1, Err: "boom"}},
	}})
	require.NotNil(t, ext)
	gosec = ext.Passthrough["gosec"].(map[string]interface{})
	_, hasStats := gosec["stats"]
	assert.False(t, hasStats)
	assert.Equal(t, []gosecFlatGoError{{File: "x.go", Line: 1, Column: 1, Error: "boom"}}, gosec["goErrors"])
}

func TestConvertGosecToHDF_ControlType(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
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

func TestConvertGosecToHDF_VerificationMethod(t *testing.T) {
	input := loadFixture(t, "input/ethereum.json")
	result, err := ConvertGosecToHDF(input, testVersion)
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
