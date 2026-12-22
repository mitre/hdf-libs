package emass_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// operatorInput carries the values eMASS requires that an evidence package
// cannot supply. The crosswalk lists each one; a push takes them from
// configuration rather than inventing them.
func operatorInput() emass.OperatorInput {
	return emass.OperatorInput{PocOrganization: "Example Org", Resources: "staff time"}
}

// override builds one synthetic amendments override and SCHEMA-VALIDATES it
// before returning it. Without that check a test can feed a field HDF does not
// define — which is how a mapping off overrides[].poams[].explanation survived
// here, reading a property an override may not carry at all.
func override(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	built := overrideFields(fields)

	document, err := json.Marshal(map[string]any{
		"name":      "synthetic amendments document for a derivation test",
		"overrides": []any{built},
	})
	require.NoError(t, err)

	result := validators.ValidateAmendments(document)
	if !result.Valid {
		messages := make([]string, 0, len(result.Errors))
		for _, e := range result.Errors {
			messages = append(messages, fmt.Sprintf("%+v", e))
		}
		t.Fatalf("this test's own override is not a valid HDF amendments override, so it proves nothing about real input:\n  %s",
			strings.Join(messages, "\n  "))
	}
	return built
}

func overrideFields(fields map[string]any) map[string]any {
	base := map[string]any{
		"requirementId": "RHEL-08-010010",
		"type":          "poam",
		"reason":        "remediation pending",
		"appliedBy":     map[string]any{"identifier": "op@example.mil", "type": "email"},
		"appliedAt":     "2026-01-01T00:00:00Z",
		"expiresAt":     "2099-12-31T00:00:00Z",
		// HDF requires an override to carry status or impact — except an
		// operationalRequirement, which must carry neither. impact is the one
		// that satisfies it without disturbing the status these tests derive.
		"impact": map[string]any{"value": 0.5},
		// eMASS cannot save an ongoing POA&M without milestones, so a fixture
		// meant to derive to a pushable one carries one.
		"milestones": []any{map[string]any{
			"description":         "patch the host",
			"status":              "pending",
			"estimatedCompletion": "2026-06-01T00:00:00Z",
		}},
	}
	for k, v := range fields {
		if v == nil {
			delete(base, k)
			continue
		}
		base[k] = v
	}

	if base["type"] == "operationalRequirement" {
		delete(base, "impact")
		delete(base, "status")
	} else if _, hasStatus := base["status"]; hasStatus {
		delete(base, "impact") // one of the two is enough; both is noise
	}
	return base
}

// eMASS's status is a remediation lifecycle and HDF has no single field for it,
// so the crosswalk derives it. Each row of that table is a case here.
func TestDerivePoams_StatusDerivation(t *testing.T) {
	cases := []struct {
		name   string
		fields map[string]any
		want   string
	}{
		// Risk Accepted and Not Applicable items carry no milestones: eMASS
		// refuses the first with any, and the second describes no remediation.
		{"riskAdjustment is an accepted risk", map[string]any{"type": "riskAdjustment", "milestones": []any{}}, "Risk Accepted"},
		{"operationalRequirement likewise", map[string]any{"type": "operationalRequirement", "milestones": []any{}}, "Risk Accepted"},
		{"falsePositive is not applicable", map[string]any{"type": "falsePositive", "milestones": []any{}}, "Not Applicable"},
		{"an override setting notApplicable likewise", map[string]any{"status": "notApplicable", "milestones": []any{}}, "Not Applicable"},
		{
			"every milestone completed is Completed",
			map[string]any{"milestones": []any{
				map[string]any{"description": "a", "status": "completed", "estimatedCompletion": "2026-02-01T00:00:00Z", "completedAt": "2026-02-01T00:00:00Z"},
				map[string]any{"description": "b", "status": "completed", "estimatedCompletion": "2026-02-02T00:00:00Z", "completedAt": "2026-02-02T00:00:00Z"},
			}},
			"Completed",
		},
		{
			"any milestone pending is Ongoing",
			map[string]any{"milestones": []any{
				map[string]any{"description": "a", "status": "completed", "estimatedCompletion": "2026-02-01T00:00:00Z", "completedAt": "2026-02-01T00:00:00Z"},
				map[string]any{"description": "b", "status": "pending", "estimatedCompletion": "2026-06-01T00:00:00Z"},
			}},
			"Ongoing",
		},
		{
			"inProgress is Ongoing too",
			map[string]any{"milestones": []any{
				map[string]any{"description": "a", "status": "inProgress", "estimatedCompletion": "2026-06-01T00:00:00Z"},
			}},
			"Ongoing",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, tc.fields)}, operatorInput())
			require.NoError(t, err)
			require.Len(t, derivedPoams.Entities, 1)
			assert.Equal(t, tc.want, derivedPoams.Entities[0].Content["status"])
		})
	}
}

// Archived has no HDF source — it is an eMASS-side lifecycle state — so nothing
// may derive to it.
func TestDerivePoams_NothingDerivesToArchived(t *testing.T) {
	for _, overrideType := range []string{"waiver", "attestation", "poam", "inherited", "falsePositive", "riskAdjustment", "operationalRequirement"} {
		derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{"type": overrideType})}, operatorInput())
		require.NoError(t, err)
		if len(derivedPoams.Entities) == 0 {
			continue // some override types describe no remediation at all
		}
		assert.NotEqual(t, "Archived", derivedPoams.Entities[0].Content["status"], "type %s", overrideType)
	}
}

// The requirement id is the only handle a push has on a POA&M, so it must reach
// externalUid or correlation is impossible on the next push.
func TestDerivePoams_RequirementIDBecomesTheExternalUID(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, nil)}, operatorInput())
	require.NoError(t, err)
	require.Len(t, derivedPoams.Entities, 1)

	assert.Equal(t, "RHEL-08-010010", derivedPoams.Entities[0].Key, "the natural key is the externalUid")
	assert.Equal(t, "RHEL-08-010010", derivedPoams.Entities[0].Content["externalUid"])
	assert.Equal(t, push.KindPOAM, derivedPoams.Entities[0].Kind)
	assert.Contains(t, derivedPoams.Entities[0].Source, "overrides[0]", "the receipt traces back to the document")
}

func TestDerivePoams_MapsTheProseAndOperatorFields(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, nil)}, operatorInput())
	require.NoError(t, err)
	content := derivedPoams.Entities[0].Content

	assert.Equal(t, "remediation pending", content["vulnerabilityDescription"], "from the override's reason")
	assert.Equal(t, "Example Org", content["pocOrganization"], "operator input")
	assert.Equal(t, "staff time", content["resources"], "operator input")
}

// An override carrying no remediation is not a POA&M. Pushing an attestation or
// an inherited control as one would assert remediation nobody planned.
func TestDerivePoams_SkipsOverridesThatDescribeNoRemediation(t *testing.T) {
	for _, overrideType := range []string{"waiver", "attestation", "inherited"} {
		t.Run(overrideType, func(t *testing.T) {
			derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{"type": overrideType})}, operatorInput())
			require.NoError(t, err)
			assert.Empty(t, derivedPoams.Entities, "%s describes no remediation, so it is not a POA&M", overrideType)
		})
	}
}

// Milestones ride in the POA&M body, with the dates the crosswalk maps.
func TestDerivePoams_CarriesMilestonesWithTheirDates(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"milestones": []any{map[string]any{
			"description":         "patch the host",
			"status":              "pending",
			"estimatedCompletion": "2026-06-01T00:00:00Z",
		}},
	})}, operatorInput())
	require.NoError(t, err)

	milestones, ok := derivedPoams.Entities[0].Content["milestones"].([]any)
	require.True(t, ok)
	require.Len(t, milestones, 1)
	first := milestones[0].(map[string]any)
	assert.Equal(t, "patch the host", first["description"], "HDF's milestone description is the one that maps")
	assert.Equal(t, int64(1780272000), first["scheduledCompletionDate"], "estimatedCompletion as Unix seconds")
}

// rawSeverity takes five prose bands and a CVSS base score is a number, and the
// crosswalk records the banding as a decision it does not make. So nothing is
// derived rather than a threshold being invented.
func TestDerivePoams_DoesNotInventACVSSBanding(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"cvss": map[string]any{"baseScore": 7.5, "version": "3.1"},
	})}, operatorInput())
	require.NoError(t, err)

	_, present := derivedPoams.Entities[0].Content["rawSeverity"]
	assert.False(t, present, "the band thresholds are an open decision; guessing writes a wrong risk rating")
}

// Missing operator input is refused rather than defaulted: eMASS requires these
// and a wrong default writes bad data into an authorization package.
func TestDerivePoams_RefusesWithoutRequiredOperatorInput(t *testing.T) {
	_, err := emass.DerivePoams([]map[string]any{override(t, nil)}, emass.OperatorInput{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pocOrganization")
	assert.Contains(t, err.Error(), "resources")
}

// A requirement id longer than eMASS's externalUid limit must be caught at
// derivation, not discovered as a truncation on the far side.
func TestDerivePoams_RefusesAnOverlongRequirementID(t *testing.T) {
	long := make([]byte, 101)
	for i := range long {
		long[i] = 'x'
	}
	_, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{"requirementId": string(long)})}, operatorInput())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "externalUid")
}

// "Completed or Ongoing — Cannot be saved without Milestones." An override with
// none derives to Ongoing, which eMASS would refuse, so it is reported instead.
// Supplying a date to make it pushable would put one nobody assessed into an
// authorization package.
func TestDerivePoams_AMilestonelessPoamIsReportedNotPushed(t *testing.T) {
	for name, milestones := range map[string]any{"no milestones key": nil, "an empty array": []any{}} {
		t.Run(name, func(t *testing.T) {
			derivedPoams, err := emass.DerivePoams(
				[]map[string]any{override(t, map[string]any{"milestones": milestones})}, operatorInput())
			require.NoError(t, err)

			assert.Empty(t, derivedPoams.Entities, "eMASS would refuse it, so nothing is sent")
			require.Len(t, derivedPoams.Unmapped, 1, "but it must be named, not dropped")
			assert.Equal(t, "RHEL-08-010010", derivedPoams.Unmapped[0].RequirementID)
			assert.Contains(t, derivedPoams.Unmapped[0].Reason, "without milestones")
		})
	}
}

// "Risk Accepted — POA&M Item cannot be saved with a Scheduled Completion Date
// or have Milestones." The same conflict from the other side, reported rather
// than quietly stripped: dropping the milestones would discard real HDF data.
func TestDerivePoams_RiskAcceptedWithMilestonesIsReportedNotStripped(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"type": "riskAdjustment",
	})}, operatorInput())
	require.NoError(t, err)

	assert.Empty(t, derivedPoams.Entities)
	require.Len(t, derivedPoams.Unmapped, 1)
	assert.Contains(t, derivedPoams.Unmapped[0].Reason, "Risk Accepted")
	assert.Contains(t, derivedPoams.Unmapped[0].Reason, "with milestones")
}

// The POA&M-level scheduled date eMASS requires on an ongoing item is the latest
// date its own milestones are scheduled for — real HDF data, not a default.
func TestDerivePoams_ScheduledCompletionIsTheLatestMilestoneDate(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"milestones": []any{
			map[string]any{"description": "a", "status": "pending", "estimatedCompletion": "2026-06-01T00:00:00Z"},
			map[string]any{"description": "b", "status": "pending", "estimatedCompletion": "2026-09-01T00:00:00Z"},
		},
	})}, operatorInput())
	require.NoError(t, err)
	require.Len(t, derivedPoams.Entities, 1)

	assert.Equal(t, int64(1788220800), derivedPoams.Entities[0].Content["scheduledCompletionDate"],
		"the later of the two, as Unix seconds")
}

// completionDate applies to a completed item only, and comes from the latest
// date a milestone was actually completed.
func TestDerivePoams_CompletionDateComesFromTheMilestonesActualCompletion(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"milestones": []any{map[string]any{
			"description": "a", "status": "completed",
			"estimatedCompletion": "2026-02-01T00:00:00Z", "completedAt": "2026-02-03T00:00:00Z",
		}},
	})}, operatorInput())
	require.NoError(t, err)
	require.Len(t, derivedPoams.Entities, 1)

	content := derivedPoams.Entities[0].Content
	require.Equal(t, "Completed", content["status"])
	assert.Equal(t, int64(1770076800), content["completionDate"], "from the milestone's completedAt")
}

// eMASS's comments field has no amendments-side source. The crosswalk maps it
// from baselines[].requirements[].poams[].explanation, which is a RESULTS
// document path, and an amendments override sets unevaluatedProperties:false
// with no poams property — so nothing an override can legally carry reaches it.
//
// The override's own reason is not a substitute: vulnerabilityDescription
// already carries it, and sending it twice tells an eMASS reader the same thing
// in two fields.
func TestDerivePoams_CommentsHaveNoAmendmentsSideSource(t *testing.T) {
	derivedPoams, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{
		"reason": "the finding itself",
	})}, operatorInput())
	require.NoError(t, err)

	_, present := derivedPoams.Entities[0].Content["comments"]
	assert.False(t, present, "the reason must not be duplicated into comments")
	assert.Equal(t, "the finding itself", derivedPoams.Entities[0].Content["vulnerabilityDescription"])
}

// The limit is on characters, so a requirement id that fits in characters is
// accepted however many bytes it occupies.
func TestDerivePoams_AcceptsANonASCIIRequirementIDThatFits(t *testing.T) {
	id := strings.Repeat("ж", 100) // 100 characters, 200 bytes
	derived, err := emass.DerivePoams([]map[string]any{override(t, map[string]any{"requirementId": id})}, operatorInput())
	require.NoError(t, err)
	require.NotEmpty(t, derived.Entities)
	assert.Equal(t, id, derived.Entities[0].Content["externalUid"])
}
