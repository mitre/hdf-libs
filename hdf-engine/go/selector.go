package hdfengine

import (
	"fmt"
	"sort"
	"strings"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

// MatchRule names the rule that matched a results component to a system component.
type MatchRule string

// The rules, tried in this order; MatchRuleNone means none gave exactly one.
const (
	MatchRuleNone           MatchRule = ""
	MatchRuleComponentID    MatchRule = "componentId"
	MatchRuleTargetSelector MatchRule = "targetSelector"
	MatchRuleSoleComponent  MatchRule = "soleComponent"
)

// NoMatchReason says why no system component matched.
type NoMatchReason string

// NoMatchNone is the reason of a successful match.
const (
	NoMatchNone      NoMatchReason = ""
	NoMatchUnmatched NoMatchReason = "noMatch"
	NoMatchAmbiguous NoMatchReason = "ambiguous"
)

const selectorLabelPrefix = "labels."

// ComponentMatch is the outcome of MatchComponent. Index is the matched system
// component's position, or -1 when Rule is MatchRuleNone and Reason says why.
type ComponentMatch struct {
	Index    int
	Rule     MatchRule
	Reason   NoMatchReason
	Warnings []string
}

// Matched reports whether a system component was matched.
func (m ComponentMatch) Matched() bool { return m.Rule != MatchRuleNone }

// MatchComponent matches a results component to one of a system's components:
// by the same componentId, then by targetSelector read as labels.<key> pairs (AND)
// against the results component's own labels, then by the system's only component,
// stopping at the first rule that gives exactly one. A selector with any other key
// form matches nothing and is warned; no match or several is warned too.
func MatchComponent(results hdf.Component, system []hdf.Component) ComponentMatch {
	m := ComponentMatch{Index: -1, Warnings: []string{}}
	var ambiguous []int
	var ambiguousRule MatchRule

	steps := []struct {
		rule       MatchRule
		candidates func() []int
	}{
		{MatchRuleComponentID, func() []int { return byComponentID(results, system) }},
		{MatchRuleTargetSelector, func() []int { return bySelector(results, system, &m.Warnings) }},
		{MatchRuleSoleComponent, func() []int { return bySoleComponent(system) }},
	}
	for _, step := range steps {
		found := step.candidates()
		if len(found) == 1 {
			m.Index, m.Rule = found[0], step.rule
			return m
		}
		if len(found) > 1 && ambiguous == nil {
			ambiguous, ambiguousRule = found, step.rule
		}
	}

	if ambiguous != nil {
		m.Reason = NoMatchAmbiguous
		m.Warnings = append(m.Warnings, fmt.Sprintf(
			"results component %s: matches %d system components by %s (%s), "+
				"so only the system's root values apply",
			describeComponent(results), len(ambiguous), ambiguousRule,
			quotedNames(system, ambiguous)))
		return m
	}
	m.Reason = NoMatchUnmatched
	m.Warnings = append(m.Warnings, fmt.Sprintf(
		"results component %s: matches no system component, so only the system's root values apply",
		describeComponent(results)))
	return m
}

func byComponentID(results hdf.Component, system []hdf.Component) []int {
	if results.ComponentID == nil || *results.ComponentID == "" {
		return nil
	}
	var found []int
	for i, c := range system {
		if c.ComponentID != nil && *c.ComponentID == *results.ComponentID {
			found = append(found, i)
		}
	}
	return found
}

func bySelector(results hdf.Component, system []hdf.Component, warnings *[]string) []int {
	var found []int
	for i, c := range system {
		if selectorMatches(c, results.Labels, warnings) {
			found = append(found, i)
		}
	}
	return found
}

// selectorMatches treats an empty selector as matching nothing: AND over no
// pairs is vacuously true and would claim every results component.
func selectorMatches(c hdf.Component, labels map[string]string, warnings *[]string) bool {
	if len(c.TargetSelector) == 0 {
		return false
	}
	keys := make([]string, 0, len(c.TargetSelector))
	for k := range c.TargetSelector {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	valid, matches := true, true
	for _, k := range keys {
		label, ok := strings.CutPrefix(k, selectorLabelPrefix)
		if !ok || label == "" {
			valid = false
			*warnings = append(*warnings, fmt.Sprintf(
				"system component %s: targetSelector key %s is not of the form labels.<key>, "+
					"so the selector matches nothing",
				describeComponent(c), quoted(k)))
			continue
		}
		if v, has := labels[label]; !has || v != c.TargetSelector[k] {
			matches = false
		}
	}
	return valid && matches
}

func bySoleComponent(system []hdf.Component) []int {
	if len(system) == 1 {
		return []int{0}
	}
	return nil
}

func describeComponent(c hdf.Component) string {
	if c.ComponentID != nil && *c.ComponentID != "" {
		return quoted(c.Name) + " (componentId " + *c.ComponentID + ")"
	}
	return quoted(c.Name)
}

// quoted is not %q: Go's escaping differs from TypeScript's, and the two must agree.
func quoted(s string) string { return `"` + s + `"` }

func quotedNames(system []hdf.Component, indexes []int) string {
	names := make([]string, len(indexes))
	for i, idx := range indexes {
		names[i] = quoted(system[idx].Name)
	}
	return strings.Join(names, ", ")
}
