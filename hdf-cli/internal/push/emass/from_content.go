package emass

import "fmt"

// The from* functions invert the content.go builders, turning a comparison
// content map back into the eMASS struct a request carries. They are lenient
// because ValidateStep runs first and refuses a missing required field, a wrong
// vocabulary value and a wrong type — that last check is why a mistyped number
// cannot reach a request as a silent zero.

func testResultFrom(c map[string]any) TestResult {
	return TestResult{
		AssessmentProcedure: str(c, "assessmentProcedure"),
		TestedBy:            str(c, "testedBy"),
		TestDate:            num(c, "testDate"),
		Description:         str(c, "description"),
		ComplianceStatus:    str(c, "complianceStatus"),
	}
}

func poamFrom(c map[string]any) Poam {
	return Poam{
		PoamID:                         num(c, "poamId"),
		DisplayPoamID:                  num(c, "displayPoamId"),
		ExternalUID:                    str(c, "externalUid"),
		Status:                         str(c, "status"),
		VulnerabilityDescription:       str(c, "vulnerabilityDescription"),
		SourceIdentifyingVulnerability: str(c, "sourceIdentifyingVulnerability"),
		PocOrganization:                str(c, "pocOrganization"),
		Resources:                      str(c, "resources"),
		ControlAcronym:                 str(c, "controlAcronym"),
		Severity:                       str(c, "severity"),
		RawSeverity:                    str(c, "rawSeverity"),
		ScheduledCompletionDate:        num(c, "scheduledCompletionDate"),
		CompletionDate:                 num(c, "completionDate"),
		Comments:                       str(c, "comments"),
		Milestones:                     milestonesFrom(c),
	}
}

func milestonesFrom(c map[string]any) []Milestone {
	raw, ok := c["milestones"].([]any)
	if !ok {
		return nil
	}
	out := make([]Milestone, 0, len(raw))
	for _, entry := range raw {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		milestone := Milestone{
			MilestoneID:             num(m, "milestoneId"),
			Description:             str(m, "description"),
			ScheduledCompletionDate: num(m, "scheduledCompletionDate"),
		}
		if active, present := m["isActive"].(bool); present {
			milestone.IsActive = &active
		}
		out = append(out, milestone)
	}
	return out
}

// artifactFrom reports an error rather than returning a half-built artifact,
// because a filename is what the whole upload is keyed on.
func artifactFrom(c map[string]any) (Artifact, error) {
	filename := str(c, "filename")
	if filename == "" {
		return Artifact{}, fmt.Errorf("an artifact with no filename cannot be uploaded")
	}
	active, _ := c["isTemplate"].(bool)
	return Artifact{
		Filename:    filename,
		IsTemplate:  active,
		Type:        str(c, "type"),
		Category:    str(c, "category"),
		Name:        str(c, "name"),
		Description: str(c, "description"),
		Controls:    str(c, "controls"),
		SignedDate:  num(c, "signedDate"),
	}, nil
}

func str(c map[string]any, key string) string {
	v, _ := c[key].(string)
	return v
}

// num accepts both int64 and float64: a content map built in Go carries int64,
// one round-tripped through JSON carries float64, and both reach here.
func num(c map[string]any, key string) int64 {
	switch v := c[key].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}
