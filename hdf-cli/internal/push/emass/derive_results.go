package emass

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// eMASS's complianceStatus admits three values and HDF's effectiveStatus has
// five. The two that do not map are deliberately absent: reporting notReviewed
// as Non-Compliant would assert a failing assessment that did not happen, and as
// Not Applicable a scope decision nobody made.
var complianceFor = map[string]string{
	"passed":        "Compliant",
	"failed":        "Non-Compliant",
	"notApplicable": "Not Applicable",
}

// descriptionLimit is eMASS's cap on a test result's prose. The HDF field it
// comes from has no maximum.
const descriptionLimit = 4000

// DerivedResults is what a results document yields, with everything the push
// could not write named rather than dropped. A requirement that silently fails
// to reach eMASS is the failure mode this type exists to prevent.
type DerivedResults struct {
	Entities []push.Entity
	// Unverifiable are requirements whose posture the package cannot assert —
	// notReviewed or error. Nothing is written and eMASS keeps whatever it holds,
	// so the push reports the staleness on its own output.
	Unverifiable []Skipped
	// Unmapped are requirements eMASS could accept but that lack the operator
	// input a write needs.
	Unmapped []Skipped
	// Truncated are requirements whose prose exceeded an eMASS limit.
	Truncated []Skipped
}

// Skipped names one requirement the push could not carry whole, and why.
type Skipped struct {
	RequirementID string
	Reason        string
}

// DeriveTestResults turns a results document's requirements into test-result
// entities.
//
// It reports rather than guesses: a requirement whose posture cannot be asserted
// is not written, one with no assessment procedure configured is not invented,
// and prose past eMASS's limit is truncated visibly. All three are returned so
// the command can show them before anything is sent.
func DeriveTestResults(requirements []map[string]any, input OperatorInput) (DerivedResults, error) {
	var derived DerivedResults

	for _, req := range requirements {
		id := str(req, "id")
		if id == "" {
			return DerivedResults{}, fmt.Errorf("a requirement with no id cannot be correlated to an eMASS record")
		}

		status := effectiveStatusOf(req)
		compliance, mappable := complianceFor[status]
		if !mappable {
			derived.Unverifiable = append(derived.Unverifiable, Skipped{
				RequirementID: id,
				Reason: fmt.Sprintf(
					"effectiveStatus is %q, which eMASS's three-value vocabulary cannot express; the existing eMASS record is left as it is",
					status),
			})
			continue
		}

		procedure := input.AssessmentProcedure[id]
		if procedure == "" {
			derived.Unmapped = append(derived.Unmapped, Skipped{
				RequirementID: id,
				Reason:        "no assessmentProcedure is configured for this requirement; eMASS requires one and derives the control and CCI from it, and HDF names requirements by its own id, NIST control and CCI instead",
			})
			continue
		}

		description, truncated := describe(req)
		if truncated {
			derived.Truncated = append(derived.Truncated, Skipped{
				RequirementID: id,
				Reason:        fmt.Sprintf("the result prose exceeded eMASS's %d-character limit and was truncated", descriptionLimit),
			})
		}

		entity := push.Entity{
			Kind:   push.KindTestResult,
			Key:    TestResultKey(controlOf(req), procedure),
			Source: fmt.Sprintf("requirements[%s]", id),
			Content: omitEmpty(map[string]any{
				"assessmentProcedure": procedure,
				"testedBy":            input.TestedBy,
				"testDate":            startTimeOf(req),
				"description":         description,
				"complianceStatus":    compliance,
			}),
		}

		// A requirement whose document gave no assessment time or no prose cannot
		// produce a body eMASS accepts. Reporting it here keeps the plan honest;
		// leaving it would surface as a refusal mid-push instead.
		if err := ValidateStep(push.Step{Entity: entity, Action: push.ActionCreate}); err != nil {
			derived.Unmapped = append(derived.Unmapped, Skipped{RequirementID: id, Reason: err.Error()})
			continue
		}
		derived.Entities = append(derived.Entities, entity)
	}
	return derived, nil
}

// effectiveStatusOf computes the requirement's status through hdf-utilities'
// canonical ladder — governing override, else worst-wins over the results.
//
// The stored effectiveStatus field is deliberately NOT read. This repo's
// convention, stated at hdf-utilities/go/status.go and followed by every other
// Go consumer, is that it is an output cache which can be stale or disagree with
// the overrides: an expired override's verdict left in that field would
// otherwise be pushed as the current adjudication. A zero ref time means now.
func effectiveStatusOf(req map[string]any) string {
	input := hdfutil.EffectiveStatusInput{
		ResultStatuses: resultStatuses(req),
		Overrides:      statusOverridesOf(req),
	}
	if impact, ok := req["impact"].(float64); ok {
		input.Impact = impact
	}
	return hdfutil.ComputeEffectiveStatus(input, time.Time{})
}

func resultStatuses(req map[string]any) []string {
	results, ok := req["results"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(results))
	for _, entry := range results {
		if r, ok := entry.(map[string]any); ok {
			if status := str(r, "status"); status != "" {
				out = append(out, status)
			}
		}
	}
	return out
}

func statusOverridesOf(req map[string]any) []hdfutil.StatusOverrideInput {
	raw, ok := req["statusOverrides"].([]any)
	if !ok {
		return nil
	}
	out := make([]hdfutil.StatusOverrideInput, 0, len(raw))
	for _, entry := range raw {
		o, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, hdfutil.StatusOverrideInput{
			Status:    str(o, "status"),
			AppliedAt: hdfutil.ParseTimestamp(str(o, "appliedAt")),
			ExpiresAt: hdfutil.ParseTimestamp(str(o, "expiresAt")),
		})
	}
	return out
}

// describe builds the one prose field a test result carries. A truncation is
// marked in the text itself, so a reader of the eMASS record knows prose was
// lost rather than reading a sentence that stops mid-word.
func describe(req map[string]any) (string, bool) {
	var parts []string
	if results, ok := req["results"].([]any); ok {
		for _, entry := range results {
			r, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			for _, field := range []string{"codeDesc", "message"} {
				if value := str(r, field); value != "" {
					parts = append(parts, value)
				}
			}
		}
	}

	joined := strings.Join(parts, "\n")
	if utf8.RuneCountInString(joined) <= descriptionLimit {
		return joined, false
	}

	// eMASS counts characters, and prose carried verbatim from a scanner is
	// routinely multi-byte: a byte cut lands inside a rune, and encoding/json
	// then substitutes U+FFFD, so what is sent differs from the RemoteState the
	// receipt compares it against.
	const marker = "… [truncated]"
	keep := []rune(joined)[:descriptionLimit-utf8.RuneCountInString(marker)]
	return string(keep) + marker, true
}

// controlOf takes the first NIST control, which is what eMASS's single
// controlAcronym can hold. A requirement tagged with several loses the rest.
func controlOf(req map[string]any) string {
	tags, ok := req["tags"].(map[string]any)
	if !ok {
		return ""
	}
	switch nist := tags["nist"].(type) {
	case []any:
		if len(nist) > 0 {
			if first, ok := nist[0].(string); ok {
				return first
			}
		}
	case string:
		return nist
	}
	return ""
}

// startTimeOf takes the first result's start time, which is the only assessment
// time a requirement carries.
func startTimeOf(req map[string]any) int64 {
	results, ok := req["results"].([]any)
	if !ok {
		return 0
	}
	for _, entry := range results {
		if r, ok := entry.(map[string]any); ok {
			if when := unixSeconds(str(r, "startTime")); when != 0 {
				return when
			}
		}
	}
	return 0
}

// DeriveArtifacts turns an evidence package's external evidence into artifact
// entities.
//
// eMASS keys an artifact on its filename, so two entries whose basenames collide
// are refused: writing both would have one overwrite the other, and which one
// won would depend on order.
func DeriveArtifacts(evidence []map[string]any, _ OperatorInput) ([]push.Entity, error) {
	seen := make(map[string]string, len(evidence))
	entities := make([]push.Entity, 0, len(evidence))

	for i, entry := range evidence {
		uri := str(entry, "uri")
		if uri == "" {
			return nil, fmt.Errorf("externalEvidence[%d] has no uri, so there is no file to upload or filename to key on", i)
		}

		filename := path.Base(uri)
		if previous, collides := seen[filename]; collides {
			return nil, fmt.Errorf(
				"externalEvidence entries %q and %q both reduce to the filename %q, which is how eMASS keys an artifact; one would overwrite the other",
				previous, uri, filename)
		}
		seen[filename] = uri

		entities = append(entities, push.Entity{
			Kind:   push.KindArtifact,
			Key:    filename,
			Source: fmt.Sprintf("externalEvidence[%d]", i),
			Content: omitEmpty(map[string]any{
				"filename": filename,
				// Scan Result is one of the nine documented types and the honest
				// one for an evidence package's scanner output, so it is derived
				// rather than falling back to the Other default.
				"type":        "Scan Result",
				"category":    "Evidence",
				"description": str(entry, "description"),
			}),
		})
	}

	// Sorted so a plan reads the same way twice; map iteration above would
	// otherwise leak its order into the output.
	sort.Slice(entities, func(i, j int) bool { return entities[i].Key < entities[j].Key })
	return entities, nil
}
