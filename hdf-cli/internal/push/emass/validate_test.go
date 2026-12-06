package emass_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stepFor(kind push.EntityKind, key string, content map[string]any) push.Step {
	return push.Step{
		Entity: push.Entity{Kind: kind, Key: key, Source: "overrides[0]", Content: content},
		Action: push.ActionCreate,
	}
}

func validTestResult() map[string]any {
	return map[string]any{
		"assessmentProcedure": "AC-1.1",
		"testedBy":            "Dower, Will",
		"testDate":            int64(1764547200),
		"description":         "verified by automated scan",
		"complianceStatus":    "Compliant",
	}
}

// The specification misplaces required and additionalProperties at the array
// level on every write body, so neither Prism nor a generated client enforces
// them. The adapter has to, before issuing anything.
func TestValidate_MissingRequiredFieldIsRejectedBeforeSending(t *testing.T) {
	for _, missing := range []string{"assessmentProcedure", "testedBy", "testDate", "description", "complianceStatus"} {
		t.Run("without "+missing, func(t *testing.T) {
			content := validTestResult()
			delete(content, missing)

			err := emass.ValidateStep(stepFor(push.KindTestResult, "AC-1/AC-1.1", content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
		})
	}
}

// An unsendable extra field is the defect the crosswalk found on cci: eMASS's
// write body does not carry it, and additionalProperties being inert means the
// request would be accepted with the field silently dropped.
func TestValidate_FieldTheWriteBodyDoesNotCarryIsRejected(t *testing.T) {
	content := validTestResult()
	content["cci"] = "CCI-000366"

	err := emass.ValidateStep(stepFor(push.KindTestResult, "AC-1/AC-1.1", content))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cci")
	assert.Contains(t, err.Error(), "test result", "the message names the entity a reader must go look at")
}

func TestValidate_AcceptsAWellFormedBody(t *testing.T) {
	require.NoError(t, emass.ValidateStep(stepFor(push.KindTestResult, "AC-1/AC-1.1", validTestResult())))
}

// complianceStatus has no enum on the write body — the three values are prose
// only — so nothing but this check will ever catch a wrong one.
func TestValidate_ProseOnlyVocabularyIsEnforced(t *testing.T) {
	t.Run("the three documented values pass", func(t *testing.T) {
		for _, status := range []string{"Compliant", "Non-Compliant", "Not Applicable"} {
			content := validTestResult()
			content["complianceStatus"] = status
			assert.NoError(t, emass.ValidateStep(stepFor(push.KindTestResult, "k", content)), status)
		}
	})

	t.Run("an HDF status leaking through is rejected", func(t *testing.T) {
		content := validTestResult()
		content["complianceStatus"] = "passed" // an HDF Result_Status, not an eMASS one
		err := emass.ValidateStep(stepFor(push.KindTestResult, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "passed")
		assert.Contains(t, err.Error(), "Compliant", "the message lists what is accepted")
	})
}

// A prose-only character limit against an unbounded HDF field is a live
// truncation risk, so it is checked rather than discovered on a rejection.
func TestValidate_ProseOnlyCharacterLimitsAreEnforced(t *testing.T) {
	cases := []struct {
		field string
		limit int
	}{
		{"vulnerabilityDescription", 2000},
		{"comments", 2000},
		{"resources", 250},
		{"pocOrganization", 100},
		{"externalUid", 100},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			content := validPoam()
			content[tc.field] = strings.Repeat("x", tc.limit+1)

			err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.field)
			assert.Contains(t, err.Error(), "characters", "the message says what the limit is")

			content[tc.field] = strings.Repeat("x", tc.limit)
			assert.NoError(t, emass.ValidateStep(stepFor(push.KindPOAM, "k", content)), "exactly at the limit is fine")
		})
	}
}

func validPoam() map[string]any {
	return map[string]any{
		"status":                         "Ongoing",
		"vulnerabilityDescription":       "the finding",
		"sourceIdentifyingVulnerability": "nessus",
		"pocOrganization":                "Example Org",
		"resources":                      "staff time",
		"externalUid":                    "RHEL-08-010010",
	}
}

func TestValidate_PoamStatusVocabularyIsEnforced(t *testing.T) {
	t.Run("the five documented values pass", func(t *testing.T) {
		for _, status := range []string{"Ongoing", "Risk Accepted", "Completed", "Not Applicable", "Archived"} {
			content := validPoam()
			content["status"] = status
			assert.NoError(t, emass.ValidateStep(stepFor(push.KindPOAM, "k", content)), status)
		}
	})

	t.Run("an HDF Result_Status is rejected", func(t *testing.T) {
		content := validPoam()
		content["status"] = "notApplicable" // HDF spelling, not eMASS's "Not Applicable"
		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "notApplicable")
	})
}

// The artifact type and category vocabularies are documented in prose AND the
// specification says an instance may add its own, so a value outside the
// documented set cannot be rejected without breaking a legitimate instance.
// This is the one vocabulary the adapter does not enforce, and it says so.
func TestValidate_InstanceExtensibleVocabulariesAreNotRejected(t *testing.T) {
	content := validArtifact()
	content["type"] = "Locally Defined Type"
	content["category"] = "Locally Defined Category"

	assert.NoError(t, emass.ValidateStep(stepFor(push.KindArtifact, "scan.json", content)),
		"the specification permits administrator-defined values, so rejecting one would break a valid instance")
}

func validArtifact() map[string]any {
	return map[string]any{
		"filename":   "scan.json",
		"isTemplate": false,
		"type":       "Scan Result",
		"category":   "Evidence",
	}
}

func TestValidate_ArtifactRequiredFields(t *testing.T) {
	for _, missing := range []string{"filename", "type", "category"} {
		t.Run("without "+missing, func(t *testing.T) {
			content := validArtifact()
			delete(content, missing)
			err := emass.ValidateStep(stepFor(push.KindArtifact, "scan.json", content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
		})
	}
}

// A skip is never sent, so validating it would reject a plan over a body that
// no request will carry.
func TestValidate_SkipsAreNotValidated(t *testing.T) {
	step := stepFor(push.KindTestResult, "k", map[string]any{"nonsense": true})
	step.Action = push.ActionSkipUnchanged
	assert.NoError(t, emass.ValidateStep(step))
}

// description means a different limit on each entity, so one table keyed by
// field name alone rejects a valid test result and accepts an overlong
// milestone. Each kind's own cap is asserted at its boundary.
func TestValidate_DescriptionLimitIsPerEntityKind(t *testing.T) {
	cases := []struct {
		kind    push.EntityKind
		limit   int
		content func(string) map[string]any
	}{
		{push.KindTestResult, 4000, func(d string) map[string]any {
			c := validTestResult()
			c["description"] = d
			return c
		}},
		{push.KindArtifact, 10000, func(d string) map[string]any {
			c := validArtifact()
			c["description"] = d
			return c
		}},
	}

	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			atLimit := strings.Repeat("x", tc.limit)
			assert.NoError(t, emass.ValidateStep(stepFor(tc.kind, "k", tc.content(atLimit))),
				"exactly at the limit is valid")

			overLimit := strings.Repeat("x", tc.limit+1)
			err := emass.ValidateStep(stepFor(tc.kind, "k", tc.content(overLimit)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), fmt.Sprintf("allows %d", tc.limit))
		})
	}

	t.Run("a milestone's own cap is 2000, not the POA&M's", func(t *testing.T) {
		content := validPoam()
		content["milestones"] = []any{map[string]any{
			"description":             strings.Repeat("x", 2001),
			"scheduledCompletionDate": int64(1764547200),
		}}
		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "allows 2000")
	})
}

// A value of the wrong type passes a presence check and then converts to a zero,
// so the type is checked before anything is sent. Each eMASS type is covered.
func TestValidate_RefusesAValueOfTheWrongType(t *testing.T) {
	cases := []struct {
		name  string
		kind  push.EntityKind
		field string
		value any
		want  string
	}{
		{"a number as a string", push.KindTestResult, "testDate", "1764547200", "types it as a number"},
		{"a number as a bool", push.KindArtifact, "signedDate", true, "types it as a number"},
		{"a string as a number", push.KindTestResult, "description", 42, "types it as a string"},
		{"a bool as a string", push.KindArtifact, "isTemplate", "true", "types it as a boolean"},
		{"milestones as an object", push.KindPOAM, "milestones", map[string]any{}, "rather than an array"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := contentFor(tc.kind)
			content[tc.field] = tc.value

			err := emass.ValidateStep(stepFor(tc.kind, "k", content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Contains(t, err.Error(), tc.field, "the message must name the field")
		})
	}
}

// A content map round-tripped through JSON carries float64 where a Go builder
// carried int64. Both are the same number, so both must pass.
func TestValidate_AcceptsEveryNumericShapeAContentMapCarries(t *testing.T) {
	for _, value := range []any{int64(1764547200), 1764547200, float64(1764547200)} {
		content := validTestResult()
		content["testDate"] = value
		assert.NoError(t, emass.ValidateStep(stepFor(push.KindTestResult, "k", content)),
			"%T is a number a content map legitimately carries", value)
	}
}

// A nil value is an absence, which the required check reports in its own words.
// Reporting it as a type error instead would name the wrong problem.
func TestValidate_ANilValueReadsAsAbsentNotMistyped(t *testing.T) {
	content := validTestResult()
	content["testDate"] = nil

	err := emass.ValidateStep(stepFor(push.KindTestResult, "k", content))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing testDate")
	assert.NotContains(t, err.Error(), "types it as")
}

func contentFor(kind push.EntityKind) map[string]any {
	switch kind {
	case push.KindTestResult:
		return validTestResult()
	case push.KindPOAM, push.KindMilestone:
		return validPoam()
	case push.KindArtifact:
		return validArtifact()
	}
	return nil
}

// MilestonesRequiredPut nests additionalProperties:false inside items — one of
// the few places the specification places it correctly, so it is enforced and
// an id among a milestone's fields would be rejected by eMASS itself.
func TestValidate_AMilestoneMayNotCarryAnID(t *testing.T) {
	content := validPoam()
	content["milestones"] = []any{map[string]any{
		"milestoneId":             int64(5),
		"description":             "patch the host",
		"scheduledCompletionDate": int64(1780272000),
	}}

	err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "milestoneId")
	assert.Contains(t, err.Error(), "does not accept")
}

// The specification documents the artifact vocabularies and then says an
// administrator may extend them, so an unlisted value is reported rather than
// refused — refusing would break a legitimate instance.
func TestWarnings_UnlistedArtifactVocabularyIsReportedNotRefused(t *testing.T) {
	cases := []struct {
		field string
		value string
	}{
		{"type", "Custom Instance Type"},
		{"category", "Custom Instance Category"},
	}

	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			content := validArtifact()
			content[tc.field] = tc.value
			step := stepFor(push.KindArtifact, "scan.json", content)

			assert.NoError(t, emass.ValidateStep(step), "an unlisted value must not block the write")

			warnings := emass.Warnings(step)
			require.Len(t, warnings, 1)
			assert.Contains(t, warnings[0], tc.value)
			assert.Contains(t, warnings[0], "sent anyway")
		})
	}
}

// Every documented value is silent, or the warning would be noise on every push.
func TestWarnings_DocumentedArtifactValuesAreSilent(t *testing.T) {
	for _, artifactType := range []string{
		"Procedure", "Diagram", "Policy", "Labor", "Document",
		"Image", "Other", "Scan Result", "Auditor Report",
	} {
		content := validArtifact()
		content["type"] = artifactType
		assert.Empty(t, emass.Warnings(stepFor(push.KindArtifact, "scan.json", content)), artifactType)
	}

	for _, category := range []string{"Implementation Guidance", "Evidence"} {
		content := validArtifact()
		content["category"] = category
		assert.Empty(t, emass.Warnings(stepFor(push.KindArtifact, "scan.json", content)), category)
	}
}

// Both wrong at once are both reported: fixing one should not hide the other.
func TestWarnings_BothVocabulariesAreCheckedIndependently(t *testing.T) {
	content := validArtifact()
	content["type"] = "Nonstandard"
	content["category"] = "Also Nonstandard"

	warnings := emass.Warnings(stepFor(push.KindArtifact, "scan.json", content))
	require.Len(t, warnings, 2)
}

// A skip carries no body, so there is nothing to warn about.
func TestWarnings_ASkipIsNotWarnedAbout(t *testing.T) {
	content := validArtifact()
	content["type"] = "Nonstandard"
	step := stepFor(push.KindArtifact, "scan.json", content)
	step.Action = push.ActionSkipUnchanged

	assert.Empty(t, emass.Warnings(step))
}

// The vocabularies belong to artifacts alone, so no other kind is examined
// against them — a POA&M's status has its own enforced vocabulary, and warning
// about it here would duplicate a check that already refuses.
func TestWarnings_OnlyArtifactsAreExamined(t *testing.T) {
	for _, kind := range []push.EntityKind{push.KindPOAM, push.KindTestResult, push.KindMilestone} {
		content := contentFor(kind)
		content["type"] = "Nonstandard"     // ignored: not an artifact field
		content["category"] = "Nonstandard" // likewise
		assert.Empty(t, emass.Warnings(stepFor(kind, "k", content)), "%s", kind)
	}
}

// HDF's severity vocabulary and eMASS's overlap on High and Low only, so a leak
// of an HDF band is invisible unless the test uses one of the three that differ.
// critical and informational have no eMASS counterpart at all.
func TestValidate_HDFSeverityBandsAreRejected(t *testing.T) {
	for _, field := range []string{"severity", "rawSeverity"} {
		for _, hdfBand := range []string{"critical", "medium", "informational"} {
			t.Run(field+"/"+hdfBand, func(t *testing.T) {
				content := validPoam()
				content[field] = hdfBand

				err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
				require.Error(t, err, "an HDF band is not an eMASS band")
				assert.Contains(t, err.Error(), field)
				assert.Contains(t, err.Error(), "Very High", "the message names the vocabulary eMASS wants")
			})
		}
	}
}

// And every eMASS band passes, in both fields.
func TestValidate_EMASSSeverityBandsAreAccepted(t *testing.T) {
	for _, field := range []string{"severity", "rawSeverity"} {
		for _, band := range []string{"Very Low", "Low", "Moderate", "High", "Very High"} {
			content := validPoam()
			content[field] = band
			assert.NoError(t, emass.ValidateStep(stepFor(push.KindPOAM, "k", content)), "%s=%s", field, band)
		}
	}
}

// The limits on the other two kinds had no guard: deleting their rows from the
// table left the suite green. filename and testedBy are named by the card; name
// is capped at 100 by the specification and had no row at all.
func TestValidate_CharacterLimitsOnTheOtherKindsAreEnforced(t *testing.T) {
	cases := []struct {
		kind    push.EntityKind
		content func() map[string]any
		field   string
		limit   int
	}{
		{push.KindTestResult, validTestResult, "testedBy", 100},
		{push.KindArtifact, validArtifact, "filename", 1000},
		{push.KindArtifact, validArtifact, "name", 100},
	}
	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			content := tc.content()
			content[tc.field] = strings.Repeat("x", tc.limit+1)

			err := emass.ValidateStep(stepFor(tc.kind, "k", content))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.field)
			assert.Contains(t, err.Error(), "characters", "the message says what the limit is")

			content[tc.field] = strings.Repeat("x", tc.limit)
			assert.NoError(t, emass.ValidateStep(stepFor(tc.kind, "k", content)), "exactly at the limit is fine")
		})
	}
}

// Only the milestone write schema nests additionalProperties:false inside items,
// so only there does eMASS reject an extra field itself. On the other three the
// keyword sits on the array and is inert, and the message must not claim eMASS
// would refuse a field it in fact accepts and the adapter merely does not map.
func TestValidate_AnExtraFieldSaysWhoWouldRejectIt(t *testing.T) {
	t.Run("a closed schema names eMASS", func(t *testing.T) {
		content := map[string]any{"description": "m", "scheduledCompletionDate": int64(1), "milestoneId": int64(7)}
		poam := validPoam()
		poam["milestones"] = []any{content}

		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", poam))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "eMASS would reject the whole body")
	})

	t.Run("an open schema blames the adapter, not eMASS", func(t *testing.T) {
		content := validPoam()
		content["pocFirstName"] = "Dana" // a real POA&M property this adapter does not map

		err := emass.ValidateStep(stepFor(push.KindPOAM, "k", content))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "this adapter does not map")
		assert.NotContains(t, err.Error(), "does not accept",
			"eMASS does accept pocFirstName; saying otherwise would send a maintainer the wrong way")
	})
}

// The limits are in characters, and the validator reports them as characters,
// so a value that fits in characters passes however many bytes it occupies.
func TestValidate_CharacterLimitsCountCharactersNotBytes(t *testing.T) {
	for _, field := range []string{"vulnerabilityDescription", "comments", "resources", "pocOrganization", "externalUid"} {
		t.Run(field, func(t *testing.T) {
			content := validPoam()
			content[field] = strings.Repeat("ж", characterLimitOf(field))

			require.NoError(t, emass.ValidateStep(stepFor(push.KindPOAM, "k", content)))
		})
	}
}

func characterLimitOf(field string) int {
	switch field {
	case "vulnerabilityDescription", "comments":
		return 2000
	case "resources":
		return 250
	default:
		return 100
	}
}
