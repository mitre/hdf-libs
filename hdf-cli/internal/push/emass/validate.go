package emass

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
)

// The specification misplaces required and additionalProperties at the array
// level on every write body, so no schema validator — not Prism, not a generated
// client — enforces either. These tables are what makes a well-formed body a
// checked property instead of a hope. Each fields list is the subset of the
// write schema's items.properties that this adapter maps, not the whole of it,
// and each required list is what the endpoint descriptions state in prose.
var writeSchemas = map[push.EntityKind]writeSchema{
	push.KindTestResult: {
		label:    "test result",
		fields:   []string{"assessmentProcedure", "testedBy", "testDate", "description", "complianceStatus"},
		required: []string{"assessmentProcedure", "testedBy", "testDate", "description", "complianceStatus"},
	},
	push.KindPOAM: {
		label: "POA&M item",
		fields: []string{
			"poamId", "displayPoamId", "externalUid", "status", "vulnerabilityDescription",
			"sourceIdentifyingVulnerability", "pocOrganization", "resources", "controlAcronym",
			"severity", "rawSeverity", "scheduledCompletionDate", "completionDate", "comments",
			"milestones",
		},
		required: []string{"status", "vulnerabilityDescription", "sourceIdentifyingVulnerability", "pocOrganization", "resources"},
		// poamId and displayPoamId are required on an update but are not in the
		// comparison content — the adapter fills them from what Read recorded,
		// so validating them here would reject a body that is about to be
		// correct.
	},
	// Milestones are validated inside the POA&M body rather than as their own
	// entity, since that is where both POA&M write bodies carry them.
	kindEmbeddedMilestone: {
		label:    "milestone",
		fields:   []string{"description", "scheduledCompletionDate", "isActive"},
		required: []string{"description", "scheduledCompletionDate"},
		closed:   true,
		// The whole of MilestonesRequiredPut's items.properties, which nests
		// additionalProperties:false correctly — so an id is rejected by eMASS
		// itself. isActive is absent from the comparison content because the
		// write path sets it; comparing it would make every milestone differ.
	},
	push.KindArtifact: {
		label: "artifact",
		fields: []string{
			"filename", "isTemplate", "type", "category", "name", "description", "controls", "signedDate",
		},
		required: []string{"filename", "type", "category"},
	},
}

type writeSchema struct {
	label    string
	fields   []string
	required []string
	// closed marks the one write schema whose additionalProperties:false nests
	// inside items, so eMASS rejects an extra field itself. On the others the
	// keyword sits on the array and is inert, and this check is the only thing
	// between a stray field and a silent drop.
	closed bool
}

// Vocabularies the specification fixes in prose rather than as a schema enum.
// Nothing but this check will ever catch a wrong value.
var (
	complianceStatuses = []string{"Compliant", "Non-Compliant", "Not Applicable"}
	poamStatuses       = []string{"Ongoing", "Risk Accepted", "Completed", "Not Applicable", "Archived"}
	severityBands      = []string{"Very Low", "Low", "Moderate", "High", "Very High"}
)

// Character limits the specification states in prose. Every one is against an
// HDF field with no maximum, so each is a live truncation risk. The four poc
// rows guard fields no derivation maps yet, so only checkFields reaches them
// today; they are here because the limit is the adapter's to enforce whenever
// one is mapped.
//
// They are per kind because `description` means three different limits: 2,000 on
// a milestone, 4,000 on a test result, 10,000 on an artifact. One table keyed by
// field name alone applies the wrong one to two of the three.
var characterLimits = map[string]int{
	"vulnerabilityDescription":       2000,
	"comments":                       2000,
	"sourceIdentifyingVulnerability": 2000,
	"resources":                      250,
	"pocOrganization":                100,
	"pocFirstName":                   100,
	"pocLastName":                    100,
	"pocPhoneNumber":                 100,
	"pocEmail":                       100,
	"name":                           100,
	"externalUid":                    100,
	"testedBy":                       100,
	"filename":                       1000,
}

// Fields eMASS types as something other than a string. A value of the wrong Go
// type passes a presence check and then converts to the zero value, which is how
// a hand-edited testDate of "1764547200" would be written as the epoch.
//
// One table serves every kind because eMASS does not reuse a field name at a
// different type: testDate and signedDate are always seconds, isActive and
// isTemplate always flags.
var (
	numericFields = []string{
		"poamId", "displayPoamId", "milestoneId",
		"testDate", "signedDate", "scheduledCompletionDate", "completionDate",
	}
	booleanFields = []string{"isActive", "isTemplate"}
)

// descriptionLimits are the per-kind caps on the one field whose limit differs
// by entity.
var descriptionLimits = map[push.EntityKind]int{
	push.KindTestResult:   4000,
	push.KindArtifact:     10000,
	kindEmbeddedMilestone: 2000,
}

// ValidateStep checks a write body before it is issued. A skip carries no body
// and is not checked.
//
// The artifact type and category vocabularies are deliberately NOT enforced: the
// specification documents their values and then says an administrator may add
// more, so rejecting an unlisted one would break a legitimate instance.
func ValidateStep(step push.Step) error {
	if !step.Writes() {
		return nil
	}

	schema, known := writeSchemas[step.Entity.Kind]
	if !known {
		return fmt.Errorf("no eMASS write body is defined for a %s", step.Entity.Kind)
	}

	if err := checkTypes(step, schema); err != nil {
		return err
	}

	if err := checkFields(step, schema); err != nil {
		return err
	}
	if err := checkVocabularies(step, schema); err != nil {
		return err
	}
	if err := checkLimits(step, schema); err != nil {
		return err
	}
	return checkEmbeddedMilestones(step)
}

// kindEmbeddedMilestone names the milestone schema without being a push kind:
// a milestone is never its own entity, so the reconciler never sees this.
const kindEmbeddedMilestone push.EntityKind = "embedded-milestone"

// checkEmbeddedMilestones applies the milestone schema to each milestone inside
// a POA&M body. An update must carry isActive on every one, which is what stops
// a re-push duplicating them.
func checkEmbeddedMilestones(step push.Step) error {
	if step.Entity.Kind != push.KindPOAM {
		return nil
	}
	milestones, present := step.Entity.Content["milestones"].([]any)
	if !present {
		return nil
	}

	for i, raw := range milestones {
		content, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("POA&M item %q has a milestone at index %d that is not an object", step.Entity.Key, i)
		}
		nested := push.Step{
			Entity: push.Entity{Kind: kindEmbeddedMilestone, Key: step.Entity.Key, Content: content},
			Action: step.Action,
		}
		schema := writeSchemas[kindEmbeddedMilestone]
		if err := checkTypes(nested, schema); err != nil {
			return err
		}
		if err := checkFields(nested, schema); err != nil {
			return err
		}
		if err := checkLimits(nested, schema); err != nil {
			return err
		}
	}
	return nil
}

func checkFields(step push.Step, schema writeSchema) error {
	for field := range step.Entity.Content {
		if !slices.Contains(schema.fields, field) {
			if schema.closed {
				return fmt.Errorf("%s %q carries %q, which the eMASS %s write body does not accept; eMASS would reject the whole body",
					schema.label, step.Entity.Key, field, schema.label)
			}
			return fmt.Errorf("%s %q carries %q, which this adapter does not map into the eMASS %s write body; it would be dropped rather than written",
				schema.label, step.Entity.Key, field, schema.label)
		}
	}

	// The update-only requirements — a POA&M's ids, a milestone's isActive, an
	// artifact's isTemplate — are not checked here because the write path fills
	// them after this runs; holding a body to them now would reject one that is
	// about to be correct. TestWriteBatch_UpdateBodyCarriesWhatOnlyAnUpdateNeeds
	// asserts the sent body instead.
	var missing []string
	for _, field := range schema.required {
		if value, present := step.Entity.Content[field]; !present || isBlank(value) {
			missing = append(missing, field)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("%s %q is missing %s, which eMASS requires to %s it",
			schema.label, step.Entity.Key, strings.Join(missing, ", "), step.Action)
	}
	return nil
}

func checkVocabularies(step push.Step, schema writeSchema) error {
	check := func(field string, allowed []string) error {
		value, ok := step.Entity.Content[field].(string)
		if !ok || value == "" || slices.Contains(allowed, value) {
			return nil
		}
		return fmt.Errorf("%s %q sets %s to %q; eMASS documents only %s, and the specification declares no enum so nothing else would catch this",
			schema.label, step.Entity.Key, field, value, strings.Join(allowed, ", "))
	}

	if step.Entity.Kind == push.KindTestResult {
		if err := check("complianceStatus", complianceStatuses); err != nil {
			return err
		}
	}
	if step.Entity.Kind == push.KindPOAM {
		if err := check("status", poamStatuses); err != nil {
			return err
		}
		for _, field := range []string{"severity", "rawSeverity"} {
			if err := check(field, severityBands); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkLimits(step push.Step, schema writeSchema) error {
	limits := make(map[string]int, len(characterLimits)+1)
	for field, limit := range characterLimits {
		limits[field] = limit
	}
	if limit, kinded := descriptionLimits[step.Entity.Kind]; kinded {
		limits["description"] = limit
	}

	for field, limit := range limits {
		value, ok := step.Entity.Content[field].(string)
		characters := utf8.RuneCountInString(value)
		if !ok || characters <= limit {
			continue
		}
		return fmt.Errorf("%s %q sets %s to %d characters; eMASS allows %d, and the HDF field it comes from has no maximum",
			schema.label, step.Entity.Key, field, characters, limit)
	}
	return nil
}

// isBlank treats a present-but-empty value as absent: eMASS rejects a blank
// required field, and sending one is a worse failure than catching it here.
func isBlank(v any) bool {
	switch value := v.(type) {
	case string:
		return strings.TrimSpace(value) == ""
	case nil:
		return true
	default:
		return false
	}
}

// checkTypes refuses a value of the wrong type rather than letting it convert to
// a zero. A testDate that silently became 0 would be recorded as 1970 against a
// control in an authorization package.
func checkTypes(step push.Step, schema writeSchema) error {
	for _, field := range schema.fields {
		value, present := step.Entity.Content[field]
		if !present || value == nil {
			continue
		}

		switch {
		case slices.Contains(numericFields, field):
			if !isNumeric(value) {
				return fmt.Errorf("%s %q sets %s to %T; eMASS types it as a number, and converting it would write a zero",
					schema.label, step.Entity.Key, field, value)
			}
		case slices.Contains(booleanFields, field):
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("%s %q sets %s to %T; eMASS types it as a boolean",
					schema.label, step.Entity.Key, field, value)
			}
		case field == "milestones":
			if _, ok := value.([]any); !ok {
				return fmt.Errorf("%s %q sets milestones to %T rather than an array",
					schema.label, step.Entity.Key, value)
			}
		default:
			if _, ok := value.(string); !ok {
				return fmt.Errorf("%s %q sets %s to %T; eMASS types it as a string",
					schema.label, step.Entity.Key, field, value)
			}
		}
	}
	return nil
}

// isNumeric accepts the three shapes a content map carries: int64 from a Go
// builder, and int or float64 from a JSON round trip.
func isNumeric(value any) bool {
	switch value.(type) {
	case int64, int, float64:
		return true
	default:
		return false
	}
}

// Artifact vocabularies the specification documents and then says an
// administrator may extend. They are advisory for exactly that reason: a value
// outside them is reported, never refused, because refusing would break a
// legitimate instance whose administrator added one.
var (
	artifactTypes = []string{
		"Procedure", "Diagram", "Policy", "Labor", "Document",
		"Image", "Other", "Scan Result", "Auditor Report",
	}
	artifactCategories = []string{"Implementation Guidance", "Evidence"}
)

// Warnings reports what a push should tell its operator about a step without
// refusing it. Nothing here blocks a write: ValidateStep owns that.
func Warnings(step push.Step) []string {
	if !step.Writes() || step.Entity.Kind != push.KindArtifact {
		return nil
	}

	var out []string
	for _, check := range []struct {
		field      string
		documented []string
	}{
		{"type", artifactTypes},
		{"category", artifactCategories},
	} {
		value, ok := step.Entity.Content[check.field].(string)
		if !ok || value == "" || slices.Contains(check.documented, value) {
			continue
		}
		out = append(out, fmt.Sprintf(
			"artifact %q sets %s to %q, which is not one of the values eMASS documents (%s); an administrator may have added it, so it is sent anyway",
			step.Entity.Key, check.field, value, strings.Join(check.documented, ", ")))
	}
	return out
}
