package emass_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requirement builds one synthetic results-document requirement and
// SCHEMA-VALIDATES it, the same guard override() applies on the amendments side.
// Without it a test can feed a shape HDF does not define and prove nothing about
// real input.
//
// It carries no effectiveStatus: that field is an output cache this adapter does
// not read, so a fixture setting it would assert the opposite of the convention.
func requirement(fields map[string]any) map[string]any {
	built := requirementFields(fields)
	validateResultsRequirement(nil, built)
	return built
}

// requirementT is requirement with a *testing.T, so a fixture failure names the
// test rather than panicking.
func requirementT(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	built := requirementFields(fields)
	validateResultsRequirement(t, built)
	return built
}

func requirementFields(fields map[string]any) map[string]any {
	base := map[string]any{
		"id":     "V-230221",
		"impact": 0.5,
		"tags":   map[string]any{"nist": []any{"AC-1"}},
		"descriptions": []any{map[string]any{
			"label": "default", "data": "verify the setting",
		}},
		"results": []any{map[string]any{
			"status":    "passed",
			"codeDesc":  "the check passed",
			"startTime": "2026-01-15T12:00:00Z",
		}},
	}
	for k, v := range fields {
		if v == nil {
			delete(base, k)
			continue
		}
		base[k] = v
	}
	return base
}

// validateResultsRequirement wraps the requirement in a minimal results document
// and validates it. A fixture that is not valid HDF fails here rather than
// silently exercising a shape no real document has.
func validateResultsRequirement(t *testing.T, req map[string]any) {
	document, err := json.Marshal(map[string]any{
		"timestamp": "2026-01-15T12:00:00Z",
		"generator": map[string]any{"name": "hdf-cli test", "version": "0.0.0"},
		"baselines": []any{map[string]any{
			"name":         "synthetic baseline",
			"requirements": []any{req},
		}},
	})
	if err != nil {
		panic(err)
	}

	result := validators.ValidateResults(document)
	if result.Valid {
		return
	}
	messages := make([]string, 0, len(result.Errors))
	for _, e := range result.Errors {
		messages = append(messages, fmt.Sprintf("%+v", e))
	}
	failure := "this test's own requirement is not valid HDF, so it proves nothing about real input:\n  " +
		strings.Join(messages, "\n  ")
	if t != nil {
		t.Fatal(failure)
		return
	}
	panic(failure)
}

func resultsInput() emass.OperatorInput {
	in := operatorInput()
	in.AssessmentProcedure = map[string]string{"V-230221": "AC-1.1"}
	in.TestedBy = "Dower, Will"
	return in
}

func TestDeriveTestResults_MapsTheStatusVocabulary(t *testing.T) {
	cases := map[string]string{
		"passed":        "Compliant",
		"failed":        "Non-Compliant",
		"notApplicable": "Not Applicable",
	}
	for hdfStatus, emassStatus := range cases {
		t.Run(hdfStatus, func(t *testing.T) {
			derived, err := emass.DeriveTestResults(
				[]map[string]any{requirementT(t, resultWithStatus(hdfStatus))}, resultsInput())
			require.NoError(t, err)
			require.Len(t, derived.Entities, 1)
			assert.Equal(t, emassStatus, derived.Entities[0].Content["complianceStatus"])
			assert.Empty(t, derived.Unverifiable)
		})
	}
}

// notReviewed and error have nowhere to go: reporting either as Non-Compliant
// would assert a failing assessment that did not happen, and as Not Applicable a
// scope decision nobody made. So they are not pushed, and they are named rather
// than dropped — the eMASS record keeps whatever it already held.
func TestDeriveTestResults_NotReviewedAndErrorAreNotPushed(t *testing.T) {
	for _, status := range []string{"notReviewed", "error"} {
		t.Run(status, func(t *testing.T) {
			derived, err := emass.DeriveTestResults(
				[]map[string]any{requirementT(t, resultWithStatus(status))}, resultsInput())
			require.NoError(t, err)

			assert.Empty(t, derived.Entities, "nothing may be written for a posture the package cannot assert")
			require.Len(t, derived.Unverifiable, 1, "and the requirement must be named, not silently skipped")
			assert.Equal(t, "V-230221", derived.Unverifiable[0].RequirementID)
			assert.Contains(t, derived.Unverifiable[0].Reason, status)
		})
	}
}

// The natural key is the control acronym plus the assessment procedure, and the
// procedure is operator input because HDF identifies requirements by its own id,
// by NIST control and by CCI — never by an eMASS procedure.
func TestDeriveTestResults_KeyIsControlPlusAssessmentProcedure(t *testing.T) {
	derived, err := emass.DeriveTestResults([]map[string]any{requirement(nil)}, resultsInput())
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)

	assert.Equal(t, emass.TestResultKey("AC-1", "AC-1.1"), derived.Entities[0].Key)
	assert.Equal(t, "AC-1.1", derived.Entities[0].Content["assessmentProcedure"])
	assert.Equal(t, push.KindTestResult, derived.Entities[0].Kind)
}

// A requirement with no assessment procedure configured cannot be written at
// all: the field is required and eMASS derives the control and CCI from it.
func TestDeriveTestResults_RequirementWithNoProcedureIsReportedNotGuessed(t *testing.T) {
	in := resultsInput()
	in.AssessmentProcedure = map[string]string{}

	derived, err := emass.DeriveTestResults([]map[string]any{requirement(nil)}, in)
	require.NoError(t, err)

	assert.Empty(t, derived.Entities)
	require.Len(t, derived.Unmapped, 1)
	assert.Equal(t, "V-230221", derived.Unmapped[0].RequirementID)
	assert.Contains(t, derived.Unmapped[0].Reason, "assessmentProcedure")
}

func TestDeriveTestResults_MapsTheProseAndTheDate(t *testing.T) {
	derived, err := emass.DeriveTestResults([]map[string]any{requirement(nil)}, resultsInput())
	require.NoError(t, err)
	content := derived.Entities[0].Content

	assert.Equal(t, "the check passed", content["description"])
	assert.Equal(t, int64(1768478400), content["testDate"], "the result's startTime as Unix seconds")
	assert.Equal(t, "Dower, Will", content["testedBy"])
}

// eMASS caps the description at 4000 characters and the HDF field has no
// maximum, so it is truncated here with the truncation made visible rather than
// discovered as a silent loss on the far side.
func TestDeriveTestResults_TruncatesAnOverlongDescriptionVisibly(t *testing.T) {
	long := strings.Repeat("x", 5000)
	derived, err := emass.DeriveTestResults([]map[string]any{requirement(map[string]any{
		"results": []any{map[string]any{"status": "passed", "codeDesc": long, "startTime": "2026-01-15T12:00:00Z"}},
	})}, resultsInput())
	require.NoError(t, err)

	description := derived.Entities[0].Content["description"].(string)
	// Counted in characters, as eMASS's limit is: assert.Len would count the
	// marker's multi-byte ellipsis as three.
	assert.Equal(t, 4000, utf8.RuneCountInString(description))
	assert.Contains(t, description, "truncated", "a reader of the eMASS record must know prose was lost")
	require.Len(t, derived.Truncated, 1, "and the push must report it")
	assert.Equal(t, "V-230221", derived.Truncated[0].RequirementID)
}

func TestDeriveArtifacts_MapsExternalEvidence(t *testing.T) {
	entities, err := emass.DeriveArtifacts([]map[string]any{{
		"uri":         "evidence/scan.json",
		"description": "the raw scanner output",
		"format":      "json",
	}}, operatorInput())
	require.NoError(t, err)
	require.Len(t, entities, 1)

	assert.Equal(t, "scan.json", entities[0].Key, "the filename is the natural key")
	assert.Equal(t, "scan.json", entities[0].Content["filename"])
	assert.Equal(t, "the raw scanner output", entities[0].Content["description"])
	assert.Equal(t, "Evidence", entities[0].Content["category"], "the documented create-time default")
	assert.Equal(t, "Scan Result", entities[0].Content["type"],
		"derivable for scanner output rather than falling back to Other")
	assert.Equal(t, push.KindArtifact, entities[0].Kind)
}

// Two evidence entries whose URIs differ but whose basenames collide would both
// key on the same filename, and eMASS keys artifacts on filename too. Writing
// both would have one silently overwrite the other.
func TestDeriveArtifacts_RefusesCollidingFilenames(t *testing.T) {
	_, err := emass.DeriveArtifacts([]map[string]any{
		{"uri": "first/scan.json"},
		{"uri": "second/scan.json"},
	}, operatorInput())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "scan.json")
	assert.Contains(t, err.Error(), "first/scan.json")
	assert.Contains(t, err.Error(), "second/scan.json")
}

func TestDeriveArtifacts_RefusesAnEntryWithNoURI(t *testing.T) {
	_, err := emass.DeriveArtifacts([]map[string]any{{"description": "nameless"}}, operatorInput())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "uri")
}

// The status roll-up consults status overrides before result statuses: a
// requirement adjudicated notApplicable by a non-expired override, over a failed
// result, is Not Applicable in eMASS. Pushing it as Non-Compliant would assert a
// failing assessment that did not happen.
func TestDeriveTestResults_AGoverningOverrideDecidesTheStatus(t *testing.T) {
	req := requirementT(t, map[string]any{
		"results": []any{map[string]any{
			"status": "failed", "codeDesc": "the check failed", "startTime": "2026-01-15T12:00:00Z",
		}},
		"statusOverrides": []any{map[string]any{
			"type":      "falsePositive",
			"status":    "notApplicable",
			"reason":    "the check does not apply to this platform",
			"appliedBy": map[string]any{"identifier": "op@example.mil", "type": "email"},
			"appliedAt": "2026-01-20T00:00:00Z",
			// Far-future so the override is non-expired whenever this runs; the
			// roll-up's reference time is the wall clock.
			"expiresAt": "2099-12-31T00:00:00Z",
		}},
	})

	derived, err := emass.DeriveTestResults([]map[string]any{req}, resultsInputFor(req))
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)

	assert.Equal(t, "Not Applicable", derived.Entities[0].Content["complianceStatus"],
		"the override governs; the failed result alone would be Non-Compliant")
}

// An EXPIRED override does not govern, so the result statuses decide.
func TestDeriveTestResults_AnExpiredOverrideDoesNotGovern(t *testing.T) {
	req := requirementT(t, map[string]any{
		"results": []any{map[string]any{
			"status": "failed", "codeDesc": "the check failed", "startTime": "2026-01-15T12:00:00Z",
		}},
		"statusOverrides": []any{map[string]any{
			"type":      "falsePositive",
			"status":    "notApplicable",
			"reason":    "ruled a false positive, but the waiver has since lapsed",
			"appliedBy": map[string]any{"identifier": "op@example.mil", "type": "email"},
			"appliedAt": "2020-01-01T00:00:00Z",
			"expiresAt": "2020-06-01T00:00:00Z",
		}},
	})

	derived, err := emass.DeriveTestResults([]map[string]any{req}, resultsInputFor(req))
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)

	assert.Equal(t, "Non-Compliant", derived.Entities[0].Content["complianceStatus"],
		"the override lapsed, so the failed result stands")
}

// A REVOKED override does not govern either: a later decision ended it.
func TestDeriveTestResults_ARevokedOverrideDoesNotGovern(t *testing.T) {
	req := requirementT(t, map[string]any{
		"results": []any{map[string]any{
			"status": "failed", "codeDesc": "the check failed", "startTime": "2026-01-15T12:00:00Z",
		}},
		"statusOverrides": []any{map[string]any{
			"type":      "falsePositive",
			"status":    "notApplicable",
			"reason":    "ruled a false positive, then reverted when the finding was detected again",
			"appliedBy": map[string]any{"identifier": "op@example.mil", "type": "email"},
			"appliedAt": "2020-01-01T00:00:00Z",
			"expiresAt": "2099-12-31T00:00:00Z",
			"revokedAt": "2020-06-01T00:00:00Z",
		}},
	})

	derived, err := emass.DeriveTestResults([]map[string]any{req}, resultsInputFor(req))
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)

	assert.Equal(t, "Non-Compliant", derived.Entities[0].Content["complianceStatus"],
		"the override was revoked, so the failed result stands")
}

// resultsInputFor configures the one assessment procedure the given requirement
// needs, since eMASS derives the control and CCI from it and HDF carries none.
func resultsInputFor(req map[string]any) emass.OperatorInput {
	input := resultsInput()
	input.AssessmentProcedure = map[string]string{req["id"].(string): "AC-1.1"}
	return input
}

// resultWithStatus overrides the fixture's single result with one carrying the
// given status, which is where a results document records what was assessed.
func resultWithStatus(status string) map[string]any {
	return map[string]any{"results": []any{map[string]any{
		"status":    status,
		"codeDesc":  "the check reported " + status,
		"startTime": "2026-01-15T12:00:00Z",
	}}}
}

// A real result carries codeDesc, which HDF requires, and may also carry a
// message. Both reach the one prose field eMASS has, in that order.
func TestDeriveTestResults_ProseCarriesBothCodeDescAndMessage(t *testing.T) {
	req := requirementT(t, map[string]any{
		"results": []any{map[string]any{
			"status":    "failed",
			"codeDesc":  "the control requires the setting to be enabled",
			"message":   "found it disabled",
			"startTime": "2026-01-15T12:00:00Z",
		}},
	})

	derived, err := emass.DeriveTestResults([]map[string]any{req}, resultsInputFor(req))
	require.NoError(t, err)
	require.Len(t, derived.Entities, 1)

	description, ok := derived.Entities[0].Content["description"].(string)
	require.True(t, ok)
	assert.Contains(t, description, "requires the setting to be enabled")
	assert.Contains(t, description, "found it disabled",
		"the message is the finding's detail and must not be dropped")
}

// eMASS states its limits in characters, so the cut counts runes. A byte cut
// lands inside a multi-byte rune, and encoding/json then substitutes U+FFFD —
// so what reaches eMASS differs from the RemoteState the receipt compares.
func TestDeriveTestResults_TruncatesOnRuneBoundaries(t *testing.T) {
	// Cyrillic: 2 bytes per rune, so 4001 runes is 8002 bytes.
	long := strings.Repeat("ж", 4001)
	derived, err := emass.DeriveTestResults([]map[string]any{requirement(map[string]any{
		"results": []any{map[string]any{"status": "passed", "codeDesc": long, "startTime": "2026-01-15T12:00:00Z"}},
	})}, resultsInput())
	require.NoError(t, err)

	description := derived.Entities[0].Content["description"].(string)
	assert.True(t, utf8.ValidString(description), "a byte cut would split a rune")
	assert.Equal(t, 4000, utf8.RuneCountInString(description), "the limit is in characters")
	assert.Contains(t, description, "truncated")
	require.Len(t, derived.Truncated, 1)
}

// Non-ASCII prose that fits in characters must not be truncated for being long
// in bytes: len() counts bytes, and eMASS's limit is not in bytes.
func TestDeriveTestResults_DoesNotTruncateNonASCIIProseThatFits(t *testing.T) {
	fits := strings.Repeat("ж", 3000) // 3000 characters, 6000 bytes
	derived, err := emass.DeriveTestResults([]map[string]any{requirement(map[string]any{
		"results": []any{map[string]any{"status": "passed", "codeDesc": fits, "startTime": "2026-01-15T12:00:00Z"}},
	})}, resultsInput())
	require.NoError(t, err)

	assert.Equal(t, fits, derived.Entities[0].Content["description"], "it fits in characters")
	assert.Empty(t, derived.Truncated)
}
