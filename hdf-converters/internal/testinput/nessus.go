// Package testinput builds a snippet of a tool's own format for a converter's
// unit tests, so a case states the element under test rather than a copy of
// the scaffolding around it. Values render verbatim: a test may pass text no
// number or date parser accepts, and the builder does not judge it.
//
// A root CLI command is not a caller. It runs on a real file and, where it
// emits an HDF document, validates that output through the shipped
// validators. See dev-docs/adr-0025-converter-test-input-builders.md.
package testinput

import (
	"fmt"
	"strings"
)

// defaultHostStart is a scan start every case can share: a real scan has one,
// and a case that cares passes its own or NoHostStart.
const defaultHostStart = "Mon Jan 29 10:00:00 2024"

// NessusElement is one child element of a report item.
type NessusElement struct {
	name  string
	value string
}

type nessusItem struct {
	pluginID string
	name     string
	family   string
	elements []NessusElement
}

type nessusScan struct {
	hostTags []NessusElement
	items    []nessusItem
}

// NessusOption configures the scan NessusScan renders.
type NessusOption func(*nessusScan)

// El is one child element of a report item, rendered in the order given.
func El(name, value string) NessusElement {
	return NessusElement{name: name, value: value}
}

// Item adds one report item carrying the given elements, named for its id.
func Item(pluginID string, elements ...NessusElement) NessusOption {
	return NamedItem(pluginID, "Synthetic Finding "+pluginID, "General", elements...)
}

// NamedItem adds a report item whose plugin name and family the case chooses.
// Both reach the converter: the family selects a NIST mapping and appears in
// the default description, so a case that cares must say what it carries.
func NamedItem(pluginID, pluginName, pluginFamily string, elements ...NessusElement) NessusOption {
	return func(s *nessusScan) {
		s.items = append(s.items, nessusItem{
			pluginID: pluginID, name: pluginName, family: pluginFamily, elements: elements,
		})
	}
}

// HostStart sets the host's scan start to the given raw text.
func HostStart(raw string) NessusOption {
	return HostTag("HOST_START", raw)
}

// NoHostStart drops the scan start, which is how a scan that reports none
// reaches the converter.
func NoHostStart() NessusOption {
	return func(s *nessusScan) {
		kept := s.hostTags[:0]
		for _, t := range s.hostTags {
			if t.name != "HOST_START" {
				kept = append(kept, t)
			}
		}
		s.hostTags = kept
	}
}

// HostTag sets one host property, replacing any earlier value for that name.
func HostTag(name, value string) NessusOption {
	return func(s *nessusScan) {
		for i, t := range s.hostTags {
			if t.name == name {
				s.hostTags[i].value = value
				return
			}
		}
		s.hostTags = append(s.hostTags, NessusElement{name: name, value: value})
	}
}

// NessusScan renders a minimal NessusClientData_v2 document. Options apply in
// order, so a later HostStart or NoHostStart wins.
func NessusScan(opts ...NessusOption) string {
	s := &nessusScan{hostTags: []NessusElement{{name: "HOST_START", value: defaultHostStart}}}
	for _, opt := range opts {
		opt(s)
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n<NessusClientData_v2>\n")
	b.WriteString("  <Policy>\n    <policyName>Synthetic</policyName>\n")
	b.WriteString("    <Preferences><ServerPreferences/></Preferences>\n  </Policy>\n")
	b.WriteString(`  <Report name="Synthetic">` + "\n" + `    <ReportHost name="10.0.0.1">` + "\n")
	b.WriteString("      <HostProperties>\n")
	for _, t := range s.hostTags {
		fmt.Fprintf(&b, "        <tag name=%q>%s</tag>\n", t.name, t.value)
	}
	b.WriteString("      </HostProperties>\n")
	for _, item := range s.items {
		fmt.Fprintf(&b, "      <ReportItem port=\"443\" svc_name=\"www\" protocol=\"tcp\" severity=\"3\""+
			" pluginID=%q pluginName=%q pluginFamily=%q>\n", item.pluginID, item.name, item.family)
		for _, el := range item.elements {
			fmt.Fprintf(&b, "        <%s>%s</%s>\n", el.name, el.value, el.name)
		}
		b.WriteString("      </ReportItem>\n")
	}
	b.WriteString("    </ReportHost>\n  </Report>\n</NessusClientData_v2>")
	return b.String()
}
