package emass

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// OperatorInput carries the values eMASS requires that an evidence package
// cannot supply. The crosswalk lists each one and why: HDF describes what an
// assessment found, not who owns remediating it or what that costs.
//
// These are configuration, never flags — a wrong default writes bad data into an
// authorization package, so a missing one is refused rather than guessed.
type OperatorInput struct {
	PocOrganization string
	Resources       string
	// AssessmentProcedure maps an HDF requirement id to the eMASS assessment
	// procedure a test result must name. HDF identifies requirements by its own
	// id and by NIST control and CCI, never by an eMASS procedure.
	AssessmentProcedure map[string]string
	// TestedBy names the person answerable for the assessment. runner.operator
	// supplies it where the package records one.
	TestedBy string
}

// Override types that describe a remediation, and so become a POA&M. The others
// in the vocabulary — waiver, attestation, inherited — assert that a requirement
// need not be remediated, and pushing one as a POA&M would claim a remediation
// nobody planned.
var remediationTypes = []string{"poam", "falsePositive", "riskAdjustment", "operationalRequirement"}

// DerivePoams turns an amendments document's overrides into POA&M entities.
//
// An override that describes no remediation is skipped rather than converted,
// and the overrides are indexed by their position so a receipt entry traces back
// to the document that produced it.
//
// Every entity returned satisfies the write body's own schema — required
// fields, vocabularies, limits and types — and an override that cannot produce
// that much is reported in Unmapped instead. eMASS's conditional rules across
// fields are not modelled, so a body valid here can still be refused.
func DerivePoams(overrides []map[string]any, input OperatorInput) (DerivedPoams, error) {
	if err := input.requireForPoam(); err != nil {
		return DerivedPoams{}, err
	}

	var derived DerivedPoams
	for i, override := range overrides {
		overrideType := str(override, "type")
		if !slices.Contains(remediationTypes, overrideType) && str(override, "status") != "notApplicable" {
			continue
		}

		requirementID := str(override, "requirementId")
		if requirementID == "" {
			return DerivedPoams{}, fmt.Errorf("overrides[%d] has no requirementId, which is the only handle eMASS has on a POA&M", i)
		}
		if characters := utf8.RuneCountInString(requirementID); characters > characterLimits["externalUid"] {
			return DerivedPoams{}, fmt.Errorf(
				"overrides[%d] has a requirementId of %d characters; it becomes the eMASS externalUid, which allows %d",
				i, characters, characterLimits["externalUid"])
		}

		milestones := milestonesFromOverride(override)
		status := poamStatusFor(override, overrideType, milestones)

		// eMASS's conditional rules across fields, which no schema keyword
		// expresses. A POA&M that breaks one is reported rather than sent: it
		// would be refused, and supplying the missing value would put a date
		// nobody assessed into an authorization package.
		if broken := brokenBusinessRule(status, milestones); broken != "" {
			derived.Unmapped = append(derived.Unmapped, Skipped{RequirementID: requirementID, Reason: broken})
			continue
		}

		content := omitEmpty(map[string]any{
			"externalUid":                    requirementID,
			"status":                         status,
			"vulnerabilityDescription":       str(override, "reason"),
			"sourceIdentifyingVulnerability": requirementID,
			"pocOrganization":                input.PocOrganization,
			"resources":                      input.Resources,
			"milestones":                     milestones,
			"scheduledCompletionDate":        scheduledCompletionFor(status, milestones),
			"completionDate":                 completionDateFor(status, override),
		})

		entity := push.Entity{
			Kind:    push.KindPOAM,
			Key:     requirementID,
			Source:  fmt.Sprintf("overrides[%d]", i),
			Content: content,
		}

		// Checked here rather than left for the write: an entity that cannot be
		// written has no business in a plan an operator is asked to confirm.
		if err := ValidateStep(push.Step{Entity: entity, Action: push.ActionCreate}); err != nil {
			derived.Unmapped = append(derived.Unmapped, Skipped{
				RequirementID: requirementID,
				Reason:        err.Error(),
			})
			continue
		}
		derived.Entities = append(derived.Entities, entity)
	}
	return derived, nil
}

// DerivedPoams is what an amendments document yields, with any override that
// could not produce a writable body named rather than dropped.
type DerivedPoams struct {
	Entities []push.Entity
	Unmapped []Skipped
}

// requireForPoam refuses rather than defaulting. Both of these are required by
// eMASS and have no HDF source at all.
func (o OperatorInput) requireForPoam() error {
	var missing []string
	if strings.TrimSpace(o.PocOrganization) == "" {
		missing = append(missing, "pocOrganization")
	}
	if strings.TrimSpace(o.Resources) == "" {
		missing = append(missing, "resources")
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			"eMASS requires %s on every POA&M and an evidence package carries neither; supply them as operator input rather than letting a default write bad data",
			strings.Join(missing, " and "))
	}
	return nil
}

// poamStatusFor derives eMASS's remediation lifecycle, which HDF has no single
// field for. The order matters: an accepted risk or a false positive is a
// statement about the finding itself and outranks whatever its milestones say.
//
// Archived is deliberately unreachable — it is an eMASS-side lifecycle state
// with no HDF source.
func poamStatusFor(override map[string]any, overrideType string, milestones []any) string {
	switch {
	case overrideType == "riskAdjustment" || overrideType == "operationalRequirement":
		return "Risk Accepted"
	case overrideType == "falsePositive" || str(override, "status") == "notApplicable":
		return "Not Applicable"
	case len(milestones) > 0 && allMilestonesCompleted(override):
		return "Completed"
	default:
		// Ongoing covers an item with open milestones and one with none: a POA&M
		// that exists at all describes work not yet done.
		return "Ongoing"
	}
}

func allMilestonesCompleted(override map[string]any) bool {
	raw, ok := override["milestones"].([]any)
	if !ok || len(raw) == 0 {
		return false
	}
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok || str(m, "status") != "completed" {
			return false
		}
	}
	return true
}

// milestonesFromOverride maps HDF milestones onto eMASS's. HDF's description is
// the one that maps; its title has no eMASS counterpart, because an eMASS
// milestone carries a description and nothing else prose-like.
func milestonesFromOverride(override map[string]any) []any {
	raw, ok := override["milestones"].([]any)
	if !ok {
		return nil
	}
	out := make([]any, 0, len(raw))
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		// estimatedCompletion is required on every HDF milestone, so it is the
		// scheduled date whatever the milestone's status. completedAt is the
		// actual one and has no eMASS counterpart: a milestone there carries a
		// single scheduled date.
		out = append(out, omitEmpty(map[string]any{
			"description":             str(m, "description"),
			"scheduledCompletionDate": unixSeconds(str(m, "estimatedCompletion")),
		}))
	}
	return out
}

// unixSeconds parses an HDF timestamp through the repo's shared parser, never
// time.Parse: a zone-less value read as host-local diverges across machines.
func unixSeconds(timestamp string) int64 {
	if timestamp == "" {
		return 0
	}
	parsed := hdfutil.ParseTimestamp(timestamp)
	if parsed.IsZero() {
		return 0
	}
	return parsed.Unix()
}

// scheduledCompletionFor is the POA&M-level date eMASS requires on an ongoing or
// completed item. It is the latest date its milestones are scheduled for, which
// is real HDF data rather than a default: the item completes when its last
// milestone does. Risk Accepted items may carry none at all.
func scheduledCompletionFor(status string, milestones []any) int64 {
	if status == "Risk Accepted" || status == "Not Applicable" {
		return 0
	}
	var latest int64
	for _, entry := range milestones {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if when, ok := m["scheduledCompletionDate"].(int64); ok && when > latest {
			latest = when
		}
	}
	return latest
}

// completionDateFor applies only to a completed item. It is the latest date one
// of its milestones was actually completed, which HDF records as completedAt.
func completionDateFor(status string, override map[string]any) int64 {
	if status != "Completed" {
		return 0
	}
	raw, ok := override["milestones"].([]any)
	if !ok {
		return 0
	}
	var latest int64
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if when := unixSeconds(str(m, "completedAt")); when > latest {
			latest = when
		}
	}
	return latest
}

// brokenBusinessRule names a rule a derived POA&M would violate, or "" when it
// breaks none of the two checked here. It is NOT a complete gate on eMASS's
// prose rules: those below need state this function does not have, and are
// expected to surface as refusals during the live campaign.
//
//   - Approved, Completed or Ongoing cannot have their scheduled completion date
//     updated, which an update of a rescheduled milestone would attempt.
//   - A Not Applicable item is updated through test-result creation, not here.
//   - A completed item's completion date may not be in the future.
//   - An Archived item cannot be updated at all.
func brokenBusinessRule(status string, milestones []any) string {
	switch status {
	case "Ongoing", "Completed":
		if len(milestones) == 0 {
			return fmt.Sprintf(
				"derives to %s, which eMASS cannot save without milestones, and the HDF override carries none", status)
		}
	case "Risk Accepted":
		if len(milestones) > 0 {
			return "derives to Risk Accepted, which eMASS cannot save with milestones, but the HDF override carries some"
		}
	}
	return ""
}
