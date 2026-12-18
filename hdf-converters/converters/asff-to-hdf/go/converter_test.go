package asff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hdftoasff "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-asff/go"
	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const converterVersion = "0.1.0"

func fixtureDir() string {
	return filepath.Join(shared.GetConvertersDir(), "asff-to-hdf", "fixtures", "input")
}

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureDir(), name))
	require.NoError(t, err)
	return data
}

// baselineByName finds a baseline by its Name, failing the test if absent.
func baselineByName(t *testing.T, r *hdf.HDFResults, name string) hdf.EvaluatedBaseline {
	t.Helper()
	for _, b := range r.Baselines {
		if b.Name == name {
			return b
		}
	}
	names := make([]string, 0, len(r.Baselines))
	for _, b := range r.Baselines {
		names = append(names, b.Name)
	}
	require.Failf(t, "baseline not found", "want %q, have %v", name, names)
	return hdf.EvaluatedBaseline{}
}

func requirementIDs(b hdf.EvaluatedBaseline) []string {
	ids := make([]string, 0, len(b.Requirements))
	for _, req := range b.Requirements {
		ids = append(ids, req.ID)
	}
	return ids
}

func TestConvertAsff_Minimal_SplitsBaselinesPerStandard(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "minimal.json"), converterVersion)
	require.NoError(t, err)
	require.NotNil(t, result)

	require.NotNil(t, result.Generator)
	assert.Equal(t, "asff-to-hdf", result.Generator.Name)
	assert.Equal(t, converterVersion, result.Generator.Version)
	require.NotNil(t, result.Timestamp)

	// One baseline per Security Hub standard.
	require.Len(t, result.Baselines, 2)

	cis := baselineByName(t, result, "CIS AWS Foundations Benchmark v1.2.0")
	assert.ElementsMatch(t, []string{"1.1", "2.5"}, requirementIDs(cis))

	afsbp := baselineByName(t, result, "AWS Foundational Security Best Practices v1.0.0")
	assert.ElementsMatch(t, []string{"S3.2", "Config.1"}, requirementIDs(afsbp))
}

func TestConvertAsff_Minimal_StatusAndImpact(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "minimal.json"), converterVersion)
	require.NoError(t, err)

	afsbp := baselineByName(t, result, "AWS Foundational Security Best Practices v1.0.0")

	var s32, config1 hdf.EvaluatedRequirement
	for _, req := range afsbp.Requirements {
		switch req.ID {
		case "S3.2":
			s32 = req
		case "Config.1":
			config1 = req
		}
	}

	// S3.2 is PASSED in the fixture; INFORMATIONAL severity is up-graded to MEDIUM (0.5) for Security Hub.
	require.Len(t, s32.Results, 1)
	assert.Equal(t, hdf.Passed, s32.Results[0].Status)
	assert.InDelta(t, 0.5, s32.Impact, 0.0001)

	// Config.1 is FAILED, MEDIUM.
	require.Len(t, config1.Results, 1)
	assert.Equal(t, hdf.Failed, config1.Results[0].Status)
	assert.InDelta(t, 0.5, config1.Impact, 0.0001)

	// Every result carries a non-empty codeDesc (resource summary) and a start time.
	for _, req := range afsbp.Requirements {
		for _, res := range req.Results {
			assert.NotEmpty(t, res.CodeDesc)
			assert.False(t, res.StartTime.IsZero())
		}
	}
}

func TestConvertAsff_Minimal_CloudAccountComponent(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "minimal.json"), converterVersion)
	require.NoError(t, err)

	require.Len(t, result.Components, 1)
	c := result.Components[0]
	assert.Equal(t, "123456789123", c.Name)
	assert.Equal(t, hdf.CloudAccount, c.Type)
	require.NotNil(t, c.Provider)
	assert.Equal(t, hdf.Aws, *c.Provider)
	require.NotNil(t, c.AccountID)
	assert.Equal(t, "123456789123", *c.AccountID)
	assert.Nil(t, c.Region, "some of the account's findings name no region, so none is claimed")
}

// Only the real sample's findings that name a region are kept (whole findings
// dropped), so every finding of the account agrees on us-east-1.
func TestConvertAsff_RegionWhenEveryFindingOfTheAccountNamesIt(t *testing.T) {
	var doc struct {
		Findings []map[string]any `json:"Findings"`
	}
	require.NoError(t, json.Unmarshal(loadFixture(t, "securityhub_sample.json"), &doc))
	var kept []map[string]any
	for _, f := range doc.Findings {
		if f["Region"] != nil {
			kept = append(kept, f)
		}
	}
	require.NotEmpty(t, kept)
	require.Less(t, len(kept), len(doc.Findings), "the sample also has findings with no region")
	input, err := json.Marshal(map[string]any{"Findings": kept})
	require.NoError(t, err)

	result, err := ConvertAsffToHDF(input, converterVersion)
	require.NoError(t, err)
	require.Len(t, result.Components, 1)
	require.NotNil(t, result.Components[0].Region)
	assert.Equal(t, "us-east-1", *result.Components[0].Region)
}

func TestConvertAsff_SecurityHubSample_IsSchemaValid(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "securityhub_sample.json"), converterVersion)
	require.NoError(t, err)

	// 18 real findings across two standards → two baselines.
	require.Len(t, result.Baselines, 2)

	out, err := json.Marshal(result)
	require.NoError(t, err)
	v := validators.ValidateResults(out)
	assert.Truef(t, v.Valid, "converter output must pass HDF schema validation: %s", v.Error())
}

func TestConvertAsff_UnmappedConfigRuleFallsBackToCM6(t *testing.T) {
	// A Security Hub finding backed by a Config rule the mapping tables don't cover
	// (synthetic name so it stays unmapped) floors to CM-6 — the configuration-settings
	// control — matching aws-config-to-hdf, not the SA-11/RA-5 static-analysis default.
	input := []byte(`{"Findings":[{
		"SchemaVersion":"2018-10-08",
		"Id":"arn:aws:securityhub:us-east-1:123456789123:subscription/aws-foundational-security-best-practices/v/1.0.0/EXAMPLE.1/finding/abc",
		"ProductArn":"arn:aws:securityhub:us-east-1::product/aws/securityhub",
		"GeneratorId":"aws-foundational-security-best-practices/v/1.0.0/EXAMPLE.1",
		"AwsAccountId":"123456789123",
		"Types":["Software and Configuration Checks"],
		"Severity":{"Label":"HIGH","Normalized":70},
		"Title":"EXAMPLE.1 An unmapped config rule",
		"Description":"A Security Hub control backed by a Config rule we do not map.",
		"Resources":[{"Type":"AwsS3Bucket","Id":"arn:aws:s3:::some-bucket","Region":"us-east-1"}],
		"ProductFields":{"RelatedAWSResources:0/name":"zzz-nonexistent-config-rule","RelatedAWSResources:0/type":"AWS::Config::ConfigRule","StandardsArn":"arn:aws:securityhub:::standards/aws-foundational-security-best-practices/v/1.0.0"},
		"Compliance":{"Status":"FAILED"},
		"RecordState":"ACTIVE"
	}]}`)
	result, err := ConvertAsffToHDF(input, converterVersion)
	require.NoError(t, err)
	require.NotEmpty(t, result.Baselines)
	require.NotEmpty(t, result.Baselines[0].Requirements)
	nistRaw, ok := result.Baselines[0].Requirements[0].Tags["nist"].([]interface{})
	require.True(t, ok, "an unmapped config-rule finding should still carry a nist tag")
	assert.Equal(t, []interface{}{"CM-6"}, nistRaw)
}

func TestConvertAsff_EmptyFindings_SynthesizesPassedPlaceholder(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "empty.json"), converterVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)
	require.Len(t, result.Baselines[0].Requirements, 1)
	req := result.Baselines[0].Requirements[0]
	assert.Equal(t, "asff-no-findings", req.ID)
	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Passed, req.Results[0].Status)

	out, err := json.Marshal(result)
	require.NoError(t, err)
	assert.True(t, validators.ValidateResults(out).Valid)
}

func TestConvertAsff_InvalidInput(t *testing.T) {
	_, err := ConvertAsffToHDF([]byte("not valid json"), converterVersion)
	assert.Error(t, err)
}

func TestConvertAsff_EmptyInput(t *testing.T) {
	_, err := ConvertAsffToHDF([]byte(""), converterVersion)
	assert.Error(t, err)
}

// --- helper-level unit tests: cover the branches the real fixtures don't ---

func TestMapComplianceStatus(t *testing.T) {
	cases := map[string]hdf.ResultStatus{
		"PASSED":        hdf.Passed,
		"FAILED":        hdf.Failed,
		"WARNING":       hdf.NotReviewed,
		"NOT_AVAILABLE": hdf.NotReviewed,
		"":              hdf.Failed, // absent Compliance.Status defaults to failed
		"BOGUS":         hdf.Error,
	}
	for input, want := range cases {
		assert.Equalf(t, want, mapComplianceStatus(input), "status %q", input)
	}
}

func TestSeverityLabelToImpact(t *testing.T) {
	cases := map[string]float64{
		"CRITICAL":      0.9,
		"HIGH":          0.7,
		"MEDIUM":        0.5,
		"LOW":           0.3,
		"INFORMATIONAL": 0.0,
	}
	for label, want := range cases {
		assert.InDeltaf(t, want, severityLabelToImpact(label), 0.0001, "label %q", label)
	}
}

func TestParseFindings_NullFindingsEnvelope(t *testing.T) {
	// A present-but-null Findings key is an empty envelope, matching the TS side —
	// NOT one empty finding from the single-object fallback.
	fs, err := parseFindings([]byte(`{"Findings": null}`))
	require.NoError(t, err)
	assert.Empty(t, fs)

	fs, err = parseFindings([]byte(`{"Findings": []}`))
	require.NoError(t, err)
	assert.Empty(t, fs)
}

// Suppression no longer touches impact: it travels as a statusOverride, so a
// suppressed CRITICAL finding keeps the severity it actually has.
func TestSuppressedWorkflowKeepsRealImpact(t *testing.T) {
	f := asffFinding{
		Severity: asffSeverity{Label: "CRITICAL"},
		Workflow: asffWorkflow{Status: "SUPPRESSED"},
	}
	assert.InDelta(t, 0.9, findingImpact(f, nil), 0.0001)
}

// --- branch coverage for helpers and non-Security-Hub / default paths ---

func TestParseFindings_Shapes(t *testing.T) {
	fs, err := parseFindings([]byte(`{"Findings":[{"Id":"c"}]}`))
	require.NoError(t, err)
	require.Len(t, fs, 1)

	fs, err = parseFindings([]byte(`[{"Id":"a","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/guardduty"}]`))
	require.NoError(t, err)
	require.Len(t, fs, 1)

	fs, err = parseFindings([]byte(`{"Id":"b","ProductArn":"x"}`))
	require.NoError(t, err)
	require.Len(t, fs, 1)

	_, err = parseFindings([]byte(`nope`))
	assert.Error(t, err)
}

func TestBaselineName_NonSecurityHubAndEmpty(t *testing.T) {
	gd := asffFinding{ProductArn: "arn:aws:securityhub:us-east-1::product/aws/guardduty"}
	assert.Equal(t, "aws - guardduty", baselineName(gd))
	assert.Equal(t, "AWS Security Finding Format", baselineName(asffFinding{}))
}

func TestControlID_Fallbacks(t *testing.T) {
	// A compliance/control finding from an unrecognized producer groups by its
	// generator-derived control ref, so many resource evaluations aggregate.
	compliance := asffFinding{
		ProductArn:  "arn:aws:securityhub:us-east-1::product/aws/guardduty",
		GeneratorID: "foo/bar/GD.1",
		Compliance:  asffCompliance{Status: "FAILED"},
	}
	assert.Equal(t, "GD.1", controlID(compliance))

	// A per-instance finding (no compliance status) keys by the unique finding Id,
	// so distinct findings never collapse — even when they share a GeneratorId, as
	// every Inspector finding does ("AWSInspector").
	insp1 := asffFinding{ProductArn: "arn:aws:securityhub:us-east-1::product/aws/inspector", GeneratorID: "AWSInspector", ID: "finding-1"}
	insp2 := asffFinding{ProductArn: "arn:aws:securityhub:us-east-1::product/aws/inspector", GeneratorID: "AWSInspector", ID: "finding-2"}
	assert.Equal(t, "finding-1", controlID(insp1))
	assert.NotEqual(t, controlID(insp1), controlID(insp2), "shared GeneratorId must not collapse distinct findings")
}

func TestImpact_Fallbacks(t *testing.T) {
	assert.InDelta(t, 0.0, severityLabelToImpact("WHATEVER"), 0.0001)

	n := 40.0
	gd := asffFinding{ProductArn: "arn:aws:securityhub:us-east-1::product/aws/guardduty", Severity: asffSeverity{Normalized: &n}}
	assert.InDelta(t, 0.4, findingImpact(gd, nil), 0.0001)

	assert.InDelta(t, 0.9, findingImpact(asffFinding{}, &standardsControl{SeverityRating: "CRITICAL"}), 0.0001)
}

func TestSecurityHubStandardName_TitleCaseElseBranch(t *testing.T) {
	// No Types → title-case the ARN slug.
	f := asffFinding{ProductFields: map[string]string{
		"StandardsControlArn": "arn:aws:securityhub:us-east-1:1:control/pci-dss/v/3.2.1/PCI.S3.1",
	}}
	assert.Equal(t, "Pci Dss v3.2.1", securityHubStandardName(f))
}

func TestRemediationResourceAndStatusHelpers(t *testing.T) {
	var f asffFinding
	f.Remediation.Recommendation.Text = "do X"
	f.Remediation.Recommendation.URL = "http://u"
	assert.Equal(t, "do X\nhttp://u", remediationText(f))

	f2 := asffFinding{Resources: []asffResource{{Type: "AwsAccount", ID: "acct", Partition: "aws", Region: "us-east-1"}}}
	assert.Equal(t, "Resources: [Type: AwsAccount, Id: acct, Partition: aws, Region: us-east-1]", resourceCodeDesc(f2))

	f3 := asffFinding{Compliance: asffCompliance{StatusReasons: []asffStatusReason{{ReasonCode: "RC", Description: "desc"}}}}
	assert.Equal(t, "ReasonCode: RC\nDescription: desc", statusReason(f3))
}

func TestBuildRequirement_RefsAndNormalizedImpact(t *testing.T) {
	n := 70.0
	f := asffFinding{
		ID:          "x",
		ProductArn:  "arn:aws:securityhub:us-east-1::product/aws/guardduty",
		Title:       "T",
		Description: "D",
		SourceURL:   "http://ref",
		Severity:    asffSeverity{Normalized: &n},
		Compliance:  asffCompliance{Status: "FAILED"},
	}
	req := buildRequirement("x", []asffFinding{f})
	assert.InDelta(t, 0.7, req.Impact, 0.0001)
	require.Len(t, req.Refs, 1)
	require.NotNil(t, req.Refs[0].URL)
	assert.Equal(t, "http://ref", *req.Refs[0].URL)
}

// --- product special-cases: Prowler, Trivy ---

func TestConvertAsff_Prowler(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "prowler_sample.json"), converterVersion)
	require.NoError(t, err)

	// Prowler → one baseline named by ProviderName.
	require.Len(t, result.Baselines, 1)
	b := result.Baselines[0]
	assert.Equal(t, "Prowler", b.Name)
	// control ids are GeneratorId after the first hyphen (prowler-check11 → check11).
	assert.ElementsMatch(t, []string{"check11", "check12"}, requirementIDs(b))

	for _, req := range b.Requirements {
		// Prowler folds its description into the result codeDesc; control desc is blank.
		require.NotEmpty(t, req.Descriptions)
		assert.Equal(t, " ", req.Descriptions[0].Data)
		for _, res := range req.Results {
			assert.Equal(t, hdf.Failed, res.Status)
			assert.NotEmpty(t, res.CodeDesc)
		}
	}

	out, err := json.Marshal(result)
	require.NoError(t, err)
	assert.Truef(t, validators.ValidateResults(out).Valid, "%s", validators.ValidateResults(out).Error())
}

func TestConvertAsff_Prowler_NDJSON(t *testing.T) {
	jsonResult, err := ConvertAsffToHDF(loadFixture(t, "prowler_sample.json"), converterVersion)
	require.NoError(t, err)
	ndjsonResult, err := ConvertAsffToHDF(loadFixture(t, "prowler_sample.ndjson"), converterVersion)
	require.NoError(t, err)

	// NDJSON and JSON forms of the same Prowler data yield the same baseline + control set.
	require.Len(t, ndjsonResult.Baselines, 1)
	assert.Equal(t, "Prowler", ndjsonResult.Baselines[0].Name)
	assert.ElementsMatch(t, requirementIDs(jsonResult.Baselines[0]), requirementIDs(ndjsonResult.Baselines[0]))
}

func TestConvertAsff_Trivy(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "trivy_sample.json"), converterVersion)
	require.NoError(t, err)

	require.Len(t, result.Baselines, 1)
	b := result.Baselines[0]
	assert.Equal(t, "Aqua Security - Trivy", b.Name)

	var cve hdf.EvaluatedRequirement
	for _, req := range b.Requirements {
		if req.ID == "Trivy/CVE-2021-36159" {
			cve = req
		}
	}
	require.Equal(t, "Trivy/CVE-2021-36159", cve.ID)
	require.Len(t, cve.Results, 1)
	assert.Equal(t, hdf.Failed, cve.Results[0].Status)
	require.NotNil(t, cve.Results[0].Message)
	assert.Contains(t, *cve.Results[0].Message, "For package apk-tools")
	// CVE findings map to the remediation NIST bundle.
	assert.ElementsMatch(t, []interface{}{"SI-2", "RA-5"}, cve.Tags["nist"])

	out, err := json.Marshal(result)
	require.NoError(t, err)
	assert.Truef(t, validators.ValidateResults(out).Valid, "%s", validators.ValidateResults(out).Error())
}

func TestConvertAsff_TrivyMisconfigAndSecret(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "trivy_config_secret_sample.json"), converterVersion)
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)

	var messages []string
	for _, req := range result.Baselines[0].Requirements {
		require.Len(t, req.Results, 1)
		assert.Equal(t, hdf.Failed, req.Results[0].Status, "req %s", req.ID)
		if req.Results[0].Message != nil {
			messages = append(messages, *req.Results[0].Message)
		}
	}
	joined := strings.Join(messages, "\n")

	// Misconfiguration: the remediation message and file location are surfaced
	// (previously dropped — the finding still converted but lost its detail).
	assert.Contains(t, joined, "Specify at least 1 USER command in Dockerfile with non-root user as argument (Dockerfile)")
	// Secret: the file the secret was found in is surfaced.
	assert.Contains(t, joined, "Secret detected in config.yaml.")

	out, err := json.Marshal(result)
	require.NoError(t, err)
	assert.Truef(t, validators.ValidateResults(out).Valid, "%s", validators.ValidateResults(out).Error())
}

func TestTrivyLocation(t *testing.T) {
	assert.Equal(t, "Dockerfile", trivyLocation(map[string]string{"Filename": "Dockerfile", "StartLine": "0", "EndLine": "0"}))
	assert.Equal(t, "main.tf:12", trivyLocation(map[string]string{"Filename": "main.tf", "StartLine": "12", "EndLine": "12"}))
	assert.Equal(t, "main.tf:12-18", trivyLocation(map[string]string{"Filename": "main.tf", "StartLine": "12", "EndLine": "18"}))
	// A line number with no filename is meaningless — return empty, not ":12".
	assert.Equal(t, "", trivyLocation(map[string]string{"StartLine": "12"}))
}

// TestSnapshots asserts whole-document output against frozen goldens. The
// TypeScript test asserts the SAME goldens, which is what keeps the two
// implementations from drifting apart. Version is "1.0.0" to match the TS
// converter's default, so generator.version is asserted rather than normalized.
func TestSnapshots(t *testing.T) {
	// empty.json has zero findings, so the converter synthesizes a placeholder
	// result whose startTime is the conversion time (non-deterministic) — mask it.
	// Every real-finding fixture asserts startTime against its input-derived value.
	shared.RunSnapshotTests(t, "asff-to-hdf", func(input []byte) (interface{}, error) {
		return ConvertAsffToHDF(input, "1.0.0")
	}, "empty.json")
}

// A producer we have no special case for — a detection engine that does not yet
// exist — must still convert correctly from standard ASFF fields alone: distinct
// per-instance findings never collapse (even sharing a GeneratorId), their
// Vulnerabilities[] data survives, and compliance findings still group by control.
func TestUnknownProducer_GenericPath(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "unknown-producer.json"), "1.0.0")
	require.NoError(t, err)
	require.Len(t, result.Baselines, 1)
	reqs := result.Baselines[0].Requirements
	require.Len(t, reqs, 3, "two distinct CVE findings + one control; the CVEs must not collapse")

	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range reqs {
		byID[r.ID] = r
	}
	// The two per-instance findings share GeneratorId "AcmeScanner" but are keyed
	// by their unique finding Ids.
	v1, ok := byID["acme/future-scanner/finding/0001"]
	require.True(t, ok, "first CVE finding keyed by its Id, not the shared GeneratorId")
	require.NotEmpty(t, v1.Results)
	require.NotNil(t, v1.Results[0].Message)
	assert.Contains(t, *v1.Results[0].Message, "CVE-2099-0001")
	assert.Contains(t, *v1.Results[0].Message, "CVSS 3.1 8.1")
	assert.Contains(t, *v1.Results[0].Message, "libexample@1.2.3 (fixed in 1.2.4)")
	require.Len(t, v1.Refs, 1)
	assert.Equal(t, "https://example.test/CVE-2099-0001", *v1.Refs[0].URL)

	_, hasSecond := byID["acme/future-scanner/finding/0002"]
	assert.True(t, hasSecond, "the second CVE is its own requirement")
	// The compliance finding still groups by its control ref.
	_, hasControl := byID["ACME.1"]
	assert.True(t, hasControl, "a compliance finding groups by control ref")
}

// A generic ASFF vulnerability finding must surface its scoring data in
// STRUCTURED HDF fields — requirement.cvss[] and tags.cve — not only in the
// freetext result message, so Heimdall risk sort/filter can act on it.
func TestUnknownProducer_StructuredScoring(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "unknown-producer.json"), "1.0.0")
	require.NoError(t, err)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range result.Baselines[0].Requirements {
		byID[r.ID] = r
	}

	v1 := byID["acme/future-scanner/finding/0001"]
	require.Len(t, v1.Cvss, 1)
	require.NotNil(t, v1.Cvss[0].BaseScore)
	assert.InDelta(t, 8.1, *v1.Cvss[0].BaseScore, 1e-9)
	assert.Equal(t, hdf.The31, v1.Cvss[0].Version)
	require.NotNil(t, v1.Cvss[0].BaseSeverity)
	assert.Equal(t, hdf.CVSSSeverityHigh, *v1.Cvss[0].BaseSeverity)
	require.NotNil(t, v1.Cvss[0].Source)
	assert.Equal(t, "NVD", *v1.Cvss[0].Source)
	assert.Nil(t, v1.Cvss[0].BaseVector, "ASFF carries no CVSS vector")
	assert.Equal(t, []string{"CVE-2099-0001"}, v1.Tags["cve"])
	// ASFF lacks the EPSS percentile/date and KEV dates the schema requires, so
	// neither structured field is emitted — no fabrication.
	assert.Nil(t, v1.Epss)
	assert.Nil(t, v1.Kev)

	v2 := byID["acme/future-scanner/finding/0002"]
	require.Len(t, v2.Cvss, 1)
	require.NotNil(t, v2.Cvss[0].BaseScore)
	assert.InDelta(t, 5.4, *v2.Cvss[0].BaseScore, 1e-9)
	require.NotNil(t, v2.Cvss[0].BaseSeverity)
	assert.Equal(t, hdf.CVSSSeverityMedium, *v2.Cvss[0].BaseSeverity)
	assert.Equal(t, []string{"CVE-2099-0002"}, v2.Tags["cve"])

	// The compliance finding carries no vulnerability data: no cvss[], no tags.cve.
	ctrl := byID["ACME.1"]
	assert.Empty(t, ctrl.Cvss)
	_, hasCVE := ctrl.Tags["cve"]
	assert.False(t, hasCVE)
}

// tags.types surfaces ASFF's Types[] taxonomy: present when a finding in the
// group carries Types, absent otherwise. No fabrication when the source omits it.
func TestTagsTypes_PresentAndAbsent(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "unknown-producer.json"), "1.0.0")
	require.NoError(t, err)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, r := range result.Baselines[0].Requirements {
		byID[r.ID] = r
	}

	// 0001 carries Types → tags.types pins the source taxonomy string.
	v1 := byID["acme/future-scanner/finding/0001"]
	assert.Equal(t, []string{"Software and Configuration Checks/Vulnerabilities/CVE"}, v1.Tags["types"])

	// 0002 has no Types → the key is omitted.
	v2 := byID["acme/future-scanner/finding/0002"]
	_, hasV2 := v2.Tags["types"]
	assert.False(t, hasV2, "no Types in source → no tags.types")

	// The compliance finding carries no Types → key omitted.
	ctrl := byID["ACME.1"]
	_, hasCtrl := ctrl.Tags["types"]
	assert.False(t, hasCtrl)
}

// groupTypes dedupes Types across an aggregated group, preserving first-seen
// order, and no-ops when no finding carries Types.
func TestGroupTypes_DedupAndEmpty(t *testing.T) {
	group := []asffFinding{
		{Types: []string{"A", "B"}},
		{Types: []string{"B", "C"}},
		{Types: nil},
	}
	assert.Equal(t, []string{"A", "B", "C"}, groupTypes(group))
	assert.Empty(t, groupTypes([]asffFinding{{Types: nil}, {}}))
}

// FindingProviderFields.Severity is the finding provider's authoritative rating
// and takes precedence over the top-level Severity that Security Hub may overwrite.
func TestFindingImpact_FindingProviderFieldsPrecedence(t *testing.T) {
	// FPF severity (LOW) overrides the top-level Severity (HIGH).
	f := asffFinding{
		Severity:              asffSeverity{Label: "HIGH"},
		FindingProviderFields: &asffFindingProviderFields{Severity: asffSeverity{Label: "LOW"}},
	}
	assert.InDelta(t, 0.3, findingImpact(f, nil), 1e-9)

	// An empty FPF label falls back to the top-level Severity.
	f2 := asffFinding{
		Severity:              asffSeverity{Label: "HIGH"},
		FindingProviderFields: &asffFindingProviderFields{Severity: asffSeverity{}},
	}
	assert.InDelta(t, 0.7, findingImpact(f2, nil), 1e-9)
}

// vulnCvss maps each scored Cvss entry via the shared builder and skips scoreless
// ones; vulnCVEs dedupes CVE ids and ignores empties. Both no-op on a finding
// with no Vulnerabilities[], leaving the structured fields unset.
func TestVulnCvssAndCVEs_Branches(t *testing.T) {
	score := 9.8
	f := asffFinding{Vulnerabilities: []asffVulnerability{
		{ID: "CVE-1", Cvss: []asffCvss{
			{Version: "3.0", BaseScore: &score, Source: "NVD"},
			{Version: "3.1"}, // no BaseScore -> skipped
		}},
		{ID: "CVE-1"}, // duplicate id -> deduped
		{ID: ""},      // empty id -> ignored
		{ID: "CVE-2"},
	}}
	cvss := vulnCvss(f)
	require.Len(t, cvss, 1)
	assert.Equal(t, hdf.The30, cvss[0].Version)
	assert.Equal(t, []string{"CVE-1", "CVE-2"}, vulnCVEs(f))

	assert.Empty(t, vulnCvss(asffFinding{}))
	assert.Empty(t, vulnCVEs(asffFinding{}))
}

// --- requirement.code (CODE-tab fill) ---

// A real finding's requirement.code is the finding object re-indented in place,
// preserving every source field and key order, and parses back to the source.
func TestConvertAsff_RequirementCode_SerializesFinding(t *testing.T) {
	result, err := ConvertAsffToHDF(loadFixture(t, "minimal.json"), converterVersion)
	require.NoError(t, err)

	afsbp := baselineByName(t, result, "AWS Foundational Security Best Practices v1.0.0")
	var config1 hdf.EvaluatedRequirement
	for _, req := range afsbp.Requirements {
		if req.ID == "Config.1" {
			config1 = req
		}
	}
	require.NotNil(t, config1.Code, "requirement.code must be populated for a real finding")

	// The code is valid indented JSON that round-trips to the source finding's fields.
	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(*config1.Code), &decoded))
	assert.Equal(t, "arn:aws:securityhub:us-east-1::product/aws/securityhub", decoded["ProductArn"])
	assert.Contains(t, *config1.Code, "\n  \"Id\":", "code must be 2-space indented")
}

// buildRequirementCode round-trips a crafted finding: indented output decodes
// back to the same object it was built from.
func TestBuildRequirementCode_RoundTrips(t *testing.T) {
	src := []byte(`{"Id":"x","Severity":{"Label":"HIGH"},"Nested":{"a":1}}`)
	var f asffFinding
	require.NoError(t, json.Unmarshal(src, &f))

	code := buildRequirementCode(f)
	require.NotEmpty(t, code)
	assert.Contains(t, code, "\n  \"Id\": \"x\"")

	var got map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(code), &got))
	var want map[string]interface{}
	require.NoError(t, json.Unmarshal(src, &want))
	assert.Equal(t, want, got)
}

// A finding with no captured raw source (constructed, never unmarshaled) yields
// no code — the NOT-IN-SOURCE branch that leaves requirement.code unset.
func TestBuildRequirementCode_EmptyRawUnset(t *testing.T) {
	assert.Empty(t, buildRequirementCode(asffFinding{}))

	req := buildRequirement("id-1", []asffFinding{{ID: "id-1", Title: "t"}})
	assert.Nil(t, req.Code, "a raw-less finding must leave requirement.code unset")
}

// Defensive: malformed raw bytes cannot be re-indented, so no code is emitted.
func TestBuildRequirementCode_InvalidRawUnset(t *testing.T) {
	assert.Empty(t, buildRequirementCode(asffFinding{raw: json.RawMessage("{not-json")}))
}

// The raw-capturing UnmarshalJSON surfaces a decode error when a finding field
// has the wrong shape, rather than swallowing it.
func TestAsffFinding_UnmarshalJSON_TypeMismatchErrors(t *testing.T) {
	var f asffFinding
	err := json.Unmarshal([]byte(`{"Severity": 123}`), &f)
	require.Error(t, err)
}

// suppressedFinding is an AUTHORED input, not captured output: no published ASFF
// sample carries Workflow.Status SUPPRESSED, and AWS publishes a syntax outline
// rather than a schema to confirm one against. It sets one of the four documented
// Workflow.Status values on an otherwise ordinary Security Hub finding; the owner
// ruled that acceptable for this case rather than fabricate a fixture file.
//
// UpdatedAt is deliberately far-future: it becomes the override's appliedAt, and
// expiresAt is a year after that. A realistic date would make the override lapse
// on a known day and the effective-status assertions below would start failing on
// it, which is the wall-clock trap CLAUDE.md forbids.
const suppressedFinding = `{"Findings":[{
	"Id": "arn:aws:securityhub:us-east-1:111111111111:subscription/cis-aws-foundations-benchmark/v/1.2.0/1.1/finding/suppressed-1",
	"ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
	"GeneratorId": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0/rule/1.1",
	"AwsAccountId": "111111111111",
	"Title": "1.1 Avoid the use of the root account",
	"Description": "The root account has unrestricted access to all resources.",
	"CreatedAt": "2026-03-01T00:00:00.000Z",
	"UpdatedAt": "2099-12-31T00:00:00.000Z",
	"LastObservedAt": "2026-03-03T00:00:00.000Z",
	"Severity": {"Label": "HIGH"},
	"Compliance": {"Status": "FAILED"},
	"Workflow": {"Status": "SUPPRESSED"},
	"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}]
}]}`

// TestConvertAsff_SuppressedCarriesOverrideNotImpactZero pins the ruled shape: the
// failing verdict survives in results[], the acceptance travels as a statusOverride,
// and impact is the finding's real severity rather than a flag.
func TestConvertAsff_SuppressedCarriesOverrideNotImpactZero(t *testing.T) {
	out, err := ConvertAsffToHDF([]byte(suppressedFinding), converterVersion)
	require.NoError(t, err)

	req := out.Baselines[0].Requirements[0]

	require.Len(t, req.Results, 1)
	assert.Equal(t, hdf.Failed, req.Results[0].Status, "the verdict is evidence and must survive")
	assert.InDelta(t, 0.7, req.Impact, 1e-9, "impact is the real HIGH severity, not a suppression flag")

	require.Len(t, req.StatusOverrides, 1, "the suppression must travel as an override")
	ov := req.StatusOverrides[0]
	assert.Equal(t, hdf.OverrideTypeWaiver, ov.Type)
	require.NotNil(t, ov.Status)
	assert.Equal(t, hdf.Passed, *ov.Status)
	assert.Equal(t, "Suppressed in AWS Security Hub (Workflow.Status: SUPPRESSED). "+
		"Security Hub records the suppression but not its justification.", ov.Reason,
		"the reason string is not covered by any golden, so parity rests on this assertion")
	assert.Equal(t, "aws security hub suppression", ov.AppliedBy.Identifier)
	assert.Equal(t, hdf.IdentityTypeOther, ov.AppliedBy.Type)
	// appliedAt is the finding's own UpdatedAt, the tightest proxy ASFF offers.
	assert.Equal(t, "2099-12-31T00:00:00Z", ov.AppliedAt.UTC().Format(time.RFC3339))
	assert.Equal(t, shared.DefaultOverrideExpiry(ov.AppliedAt), ov.ExpiresAt)

	// The override is new output shape, so pin that it validates.
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	v := validators.ValidateResults(raw)
	assert.Truef(t, v.Valid, "suppressed output must pass HDF schema validation: %s", v.Error())
}

// TestConvertAsff_SuppressedNonFailureGetsNoOverride: a suppression over a
// finding that never failed adjudicates no adverse verdict. Overriding there
// would drive the requirement to passed and move it into the compliance
// numerator on the strength of a decision about nothing.
func TestConvertAsff_SuppressedNonFailureGetsNoOverride(t *testing.T) {
	// UNKNOWN_FUTURE_VALUE maps to an error result. That is the case the first
	// three rows cannot see: error is indeterminate, not a failure
	// (exportmap.IsFailing), so there is no verdict to accept — and exportmap
	// would refuse to export it as suppressed anyway, so an override here would
	// score the requirement passed and then lose the suppression on re-export.
	for _, complianceStatus := range []string{"PASSED", "WARNING", "NOT_AVAILABLE", "UNKNOWN_FUTURE_VALUE"} {
		t.Run(complianceStatus, func(t *testing.T) {
			doc := strings.Replace(suppressedFinding,
				`"Compliance": {"Status": "FAILED"}`,
				`"Compliance": {"Status": "`+complianceStatus+`"}`, 1)
			require.NotEqual(t, suppressedFinding, doc, "the document must actually differ")

			out, err := ConvertAsffToHDF([]byte(doc), converterVersion)
			require.NoError(t, err)

			req := out.Baselines[0].Requirements[0]
			assert.NotEqual(t, hdf.Failed, req.Results[0].Status, "precondition: not a failure")
			assert.Empty(t, req.StatusOverrides, "nothing adverse was adjudicated, so nothing is waived")
		})
	}
}

// TestConvertAsff_SuppressedSurvivesTheComposedRoundTrip composes the two
// converters. Each side is asserted separately above, but nothing crossed the
// seam: this feeds the importer's own output straight back out through the
// exporter, which is what a consumer round-tripping a Security Hub export does.
func TestConvertAsff_SuppressedSurvivesTheComposedRoundTrip(t *testing.T) {
	out, err := ConvertAsffToHDF([]byte(suppressedFinding), converterVersion)
	require.NoError(t, err)
	hdfDoc, err := json.Marshal(out)
	require.NoError(t, err)

	back, err := hdftoasff.ConvertHDFToASFF(hdfDoc, converterVersion)
	require.NoError(t, err)
	var doc struct {
		Findings []map[string]interface{} `json:"Findings"`
	}
	require.NoError(t, json.Unmarshal(back, &doc))
	require.Len(t, doc.Findings, 1)

	f := doc.Findings[0]
	// The verdict and the acceptance both survive; reporting the roll-up here
	// would hand back PASSED and drop Workflow entirely.
	assert.Equal(t, "FAILED", f["Compliance"].(map[string]interface{})["Status"])
	assert.Equal(t, map[string]interface{}{"Status": "SUPPRESSED"}, f["Workflow"])
}

// TestConvertAsff_SuppressedWithoutUpdatedAtFallsBackToResultTime covers the
// appliedAt fallback: with no parseable UpdatedAt the override still needs a real
// timestamp, since a zero one would read as "never applied".
func TestConvertAsff_SuppressedWithoutUpdatedAtFallsBackToResultTime(t *testing.T) {
	doc := strings.Replace(suppressedFinding, `"UpdatedAt": "2099-12-31T00:00:00.000Z",`, "", 1)
	require.NotEqual(t, suppressedFinding, doc, "the document must actually differ")

	out, err := ConvertAsffToHDF([]byte(doc), converterVersion)
	require.NoError(t, err)

	req := out.Baselines[0].Requirements[0]
	require.Len(t, req.StatusOverrides, 1)
	ov := req.StatusOverrides[0]
	assert.False(t, ov.AppliedAt.IsZero(), "a zero appliedAt would read as never applied")
	assert.Equal(t, req.Results[0].StartTime, ov.AppliedAt, "falls back to the result time")
	assert.Equal(t, shared.DefaultOverrideExpiry(ov.AppliedAt), ov.ExpiresAt)
}

// TestConvertAsff_SuppressedIsExportedAsSuppressed is the export-side contract:
// exportmap drives Workflow.Status on re-export, so the round trip restores itself.
func TestConvertAsff_SuppressedIsExportedAsSuppressed(t *testing.T) {
	out, err := ConvertAsffToHDF([]byte(suppressedFinding), converterVersion)
	require.NoError(t, err)

	raw, err := json.Marshal(out.Baselines[0].Requirements[0])
	require.NoError(t, err)
	var req map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &req))

	st := exportmap.StatusOf(req)
	assert.True(t, st.Suppressed, "a waived failing verdict is the suppression shape")
	assert.Equal(t, "failed", st.Raw)
	assert.Equal(t, "passed", st.Rollup)
}

// TestConvertAsff_MixedGroupGetsNoOverride guards the aggregation hazard: ASFF folds
// findings sharing a control id into one requirement, and an override is
// requirement-level. One unsuppressed failure beside a suppressed one must keep the
// requirement failing — an override here would clear a live finding.
func TestConvertAsff_MixedGroupGetsNoOverride(t *testing.T) {
	mixed := strings.Replace(suppressedFinding,
		`"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}]
}]}`,
		`"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}]
},{
	"Id": "arn:aws:securityhub:us-east-1:111111111111:subscription/cis-aws-foundations-benchmark/v/1.2.0/1.1/finding/live-1",
	"ProductArn": "arn:aws:securityhub:us-east-1::product/aws/securityhub",
	"GeneratorId": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0/rule/1.1",
	"AwsAccountId": "111111111111",
	"Title": "1.1 Avoid the use of the root account",
	"CreatedAt": "2026-03-01T00:00:00.000Z",
	"UpdatedAt": "2099-12-31T00:00:00.000Z",
	"Severity": {"Label": "HIGH"},
	"Compliance": {"Status": "FAILED"},
	"Workflow": {"Status": "NEW"},
	"Resources": [{"Type": "AwsAccount", "Id": "AWS::::Account:111111111111"}]
}]}`, 1)
	require.NotEqual(t, suppressedFinding, mixed, "the mixed document must actually differ")

	out, err := ConvertAsffToHDF([]byte(mixed), converterVersion)
	require.NoError(t, err)

	req := out.Baselines[0].Requirements[0]
	require.Len(t, req.Results, 2, "both findings share the control id and fold into one requirement")
	assert.Empty(t, req.StatusOverrides, "an unsuppressed failure must not be waived by its neighbour")
}
