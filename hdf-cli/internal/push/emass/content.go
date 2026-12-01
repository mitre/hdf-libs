package emass

import "time"

// The content maps below are what the reconciler compares for equality, so they
// carry only fields a push can write. A read-only field such as a POA&M's
// reviewStatus would differ on every push and make every entity look changed.

func testResultContent(r TestResult) map[string]any {
	return map[string]any{
		"assessmentProcedure": r.AssessmentProcedure,
		"testedBy":            r.TestedBy,
		"testDate":            r.TestDate,
		"description":         r.Description,
		"complianceStatus":    r.ComplianceStatus,
	}
}

func poamContent(p Poam) map[string]any {
	return omitEmpty(map[string]any{
		"externalUid":                    p.ExternalUID,
		"status":                         p.Status,
		"vulnerabilityDescription":       p.VulnerabilityDescription,
		"sourceIdentifyingVulnerability": p.SourceIdentifyingVulnerability,
		"pocOrganization":                p.PocOrganization,
		"resources":                      p.Resources,
		"controlAcronym":                 p.ControlAcronym,
		"severity":                       p.Severity,
		"rawSeverity":                    p.RawSeverity,
		"scheduledCompletionDate":        p.ScheduledCompletionDate,
		"completionDate":                 p.CompletionDate,
		"comments":                       p.Comments,
		"milestones":                     milestoneContents(p.Milestones),
	})
}

// milestoneContents returns an empty slice for a POA&M with none, which
// omitEmpty then drops — so a POA&M without milestones compares equal to one
// whose array eMASS omitted, rather than differing on every push.
func milestoneContents(ms []Milestone) []any {
	out := make([]any, 0, len(ms))
	for _, m := range ms {
		out = append(out, omitEmpty(map[string]any{
			"description":             m.Description,
			"scheduledCompletionDate": m.ScheduledCompletionDate,
		}))
	}
	return out
}

func artifactContent(a Artifact) map[string]any {
	return omitEmpty(map[string]any{
		"filename":    a.Filename,
		"isTemplate":  a.IsTemplate,
		"type":        a.Type,
		"category":    a.Category,
		"name":        a.Name,
		"description": a.Description,
		"controls":    a.Controls,
		"signedDate":  a.SignedDate,
	})
}

// omitEmpty drops zero values so a field eMASS did not return and one a package
// does not set compare equal, rather than making every entity look changed.
func omitEmpty(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		switch value := v.(type) {
		case string:
			if value != "" {
				out[k] = value
			}
		case int64:
			if value != 0 {
				out[k] = value
			}
		case bool:
			if value {
				out[k] = value
			}
		case []any:
			if len(value) > 0 {
				out[k] = value
			}
		default:
			if v != nil {
				out[k] = v
			}
		}
	}
	return out
}

// unixOrZero converts an eMASS Unix timestamp, leaving a zero value zero so the
// reconciler can tell "the target reported no creation time" from "created at
// the epoch" — conflict layer 2 turns itself off on the former.
func unixOrZero(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}
