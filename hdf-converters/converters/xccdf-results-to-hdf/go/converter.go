package xccdf

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-mappings/go/v3/cci"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// XML namespace constants
const (
	xccdf12NS = "http://checklists.nist.gov/xccdf/1.2"
	xccdf11NS = "http://checklists.nist.gov/xccdf/1.1"
	arfNS     = "http://scap.nist.gov/schema/asset-reporting-format/1.1"
	coreNS    = "http://scap.nist.gov/schema/reporting-core/1.1"
	aiNS      = "http://scap.nist.gov/schema/asset-identification/1.1"
	dsNS      = "http://scap.nist.gov/schema/scap/source/1.2"
)

// isXccdfNS returns true if the namespace is either XCCDF 1.1 or 1.2.
func isXccdfNS(ns string) bool {
	return ns == xccdf12NS || ns == xccdf11NS
}

// ---------------------------------------------------------------------------
// XCCDF XML structs (namespace-agnostic for 1.1/1.2 compatibility)
// ---------------------------------------------------------------------------
// Namespace prefixes are intentionally omitted from XCCDF element tags so that
// Go's encoding/xml matches both 1.1 and 1.2 namespaces. XCCDF element names
// (Benchmark, Group, Rule, TestResult, etc.) are unique within the schema,
// so there is no collision risk.

// Benchmark is the root element of an XCCDF document.
type Benchmark struct {
	XMLName     xml.Name             `xml:"Benchmark"`
	ID          string               `xml:"id,attr"`
	Statuses    []BenchmarkStatus    `xml:"status"`
	Title       string               `xml:"title"`
	Description Prose                `xml:"description"`
	Notices     []Notice             `xml:"notice"`
	References  []BenchmarkReference `xml:"reference"`
	PlainTexts  []PlainText          `xml:"plain-text"`
	Version     string               `xml:"version"`
	Platforms   []Platform           `xml:"platform"`
	Profiles    []Profile            `xml:"Profile"`
	Groups      []Group              `xml:"Group"`
	Rules       []Rule               `xml:"Rule"`
	TestResult  TestResult           `xml:"TestResult"`
}

// BenchmarkStatus is the benchmark's XCCDF status with its date.
type BenchmarkStatus struct {
	Date  string `xml:"date,attr"`
	Value string `xml:",chardata"`
}

// Notice is a benchmark notice: prose (htmlTextWithSubType) with an id.
type Notice struct {
	ID    string `xml:"id,attr"`
	Inner string `xml:",innerxml"`
}

// BenchmarkReference is a benchmark-level reference with its Dublin Core
// publisher and source.
type BenchmarkReference struct {
	Publishers []string `xml:"publisher"`
	Sources    []string `xml:"source"`
}

// PlainText is a benchmark plain-text element, selected by id.
type PlainText struct {
	ID   string `xml:"id,attr"`
	Text string `xml:",chardata"`
}

// Profile is a benchmark Profile with the items it selects.
type Profile struct {
	ID      string          `xml:"id,attr"`
	Titles  []string        `xml:"title"`
	Selects []ProfileSelect `xml:"select"`
}

// ProfileSelect is one Profile select; @selected defaults to true in XCCDF.
type ProfileSelect struct {
	IDRef    string `xml:"idref,attr"`
	Selected string `xml:"selected,attr"`
}

// Platform represents an XCCDF platform element.
type Platform struct {
	IDRef string `xml:"idref,attr"`
}

// Group represents an XCCDF Group. A Group may hold any number of Rules and may
// nest further Groups — SCAP Security Guide content relies on both, so a Group
// bound to a single Rule silently drops every rule after the first, and a Group
// without nested Groups drops whole subtrees.
type Group struct {
	ID       string  `xml:"id,attr"`
	Selected string  `xml:"selected,attr"`
	Title    string  `xml:"title"`
	Rules    []Rule  `xml:"Rule"`
	Groups   []Group `xml:"Group"`
}

// groupedRule pairs a rule with the Group it was found in, at any depth.
type groupedRule struct {
	rule  *Rule
	group *Group
}

// collectRules is the single definition of which rules a benchmark yields:
// every rule with an id inside the Group tree, then every top-level rule with
// an id (group nil). The baseline conversion and its count both walk it.
func collectRules(benchmark *Benchmark) []groupedRule {
	rules := flattenGroups(benchmark.Groups)
	for i := range benchmark.Rules {
		rule := &benchmark.Rules[i]
		if rule.ID == "" {
			continue
		}
		rules = append(rules, groupedRule{rule: rule})
	}
	return rules
}

// flattenGroups walks the Group tree depth-first, collecting every rule at any
// depth. Rules may sit directly on a Group that also has nested Groups.
func flattenGroups(groups []Group) []groupedRule {
	var out []groupedRule
	for i := range groups {
		group := &groups[i]
		for j := range group.Rules {
			rule := &group.Rules[j]
			if rule.ID == "" {
				continue
			}
			out = append(out, groupedRule{rule: rule, group: group})
		}
		out = append(out, flattenGroups(group.Groups)...)
	}
	return out
}

// Rule represents an XCCDF Rule within a Group or top-level Benchmark.
type Rule struct {
	ID          string          `xml:"id,attr"`
	Selected    string          `xml:"selected,attr"`
	Severity    string          `xml:"severity,attr"`
	Weight      string          `xml:"weight,attr"`
	Version     string          `xml:"version"`
	Title       string          `xml:"title"`
	Description Prose           `xml:"description"`
	Rationale   Prose           `xml:"rationale"`
	Warning     Prose           `xml:"warning"`
	Fixtext     Fixtext         `xml:"fixtext"`
	Idents      []Ident         `xml:"ident"`
	Checks      []Check         `xml:"check"`
	References  []RuleReference `xml:"reference"`
}

// RuleReference is an XCCDF <reference> on a Rule. STIG content uses a Dublin
// Core reference (publisher/identifier/type in child elements); SSG/CIS content
// uses a plain text body plus an href. Both shapes flow into requirement.refs.
type RuleReference struct {
	Href       string `xml:"href,attr"`
	Text       string `xml:",chardata"`
	Publisher  string `xml:"publisher"`
	Identifier string `xml:"identifier"`
	Type       string `xml:"type"`
}

// Fixtext is an XCCDF fixtext element: prose with an optional fixref attribute.
type Fixtext struct {
	Inner  string `xml:",innerxml"`
	Fixref string `xml:"fixref,attr"`
}

// Text is the fixtext prose, read the way Prose is.
func (f Fixtext) Text() string {
	return proseFromInnerXML(f.Inner)
}

// Prose is the text of an htmlTextWithSubType element (description, rationale,
// warning, fixtext, front and rear matter). CIS and SCAP Security Guide content
// carries its words inside XHTML children, so the element's own character data
// is not the text; the raw inner XML is, with the markup stripped later by the
// callers, as DISA's escaped sub-elements already are.
type Prose string

func (p *Prose) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var raw struct {
		Inner string `xml:",innerxml"`
	}
	if err := d.DecodeElement(&raw, &start); err != nil {
		return err
	}
	*p = Prose(proseFromInnerXML(raw.Inner))
	return nil
}

var (
	cdataSectionRe = regexp.MustCompile(`(?s)<!\[CDATA\[(.*?)\]\]>`)
	xmlCommentOrPI = regexp.MustCompile(`(?s)<!--.*?-->|<\?.*?\?>`)
	xmlEntityRe    = regexp.MustCompile(`&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|(lt|gt|quot|apos|amp));`)
	lineEndingRe   = regexp.MustCompile(`\r\n?`)
)

var xmlNamedEntities = map[string]string{"lt": "<", "gt": ">", "quot": `"`, "apos": "'", "amp": "&"}

// proseFromInnerXML turns raw inner XML into the text the decoder would have
// produced for character data, and the same text the TypeScript converter
// produces from the same bytes: line endings folded to LF (XML 1.0 §2.11),
// CDATA sections literal, comments and processing instructions dropped (the
// markup stripper would stop at the first ">" inside one), and the predefined
// and numeric entities decoded everywhere else. Element tags stay in place for
// the markup stripper.
func proseFromInnerXML(inner string) string {
	inner = lineEndingRe.ReplaceAllString(inner, "\n")
	var b strings.Builder
	last := 0
	for _, m := range cdataSectionRe.FindAllStringSubmatchIndex(inner, -1) {
		b.WriteString(proseMarkupText(inner[last:m[0]]))
		b.WriteString(inner[m[2]:m[3]])
		last = m[1]
	}
	b.WriteString(proseMarkupText(inner[last:]))
	return b.String()
}

func proseMarkupText(s string) string {
	return decodeXMLEntities(xmlCommentOrPI.ReplaceAllString(s, ""))
}

// decodeXMLEntities decodes the five predefined entities and decimal or hex
// character references, and nothing else, matching the TypeScript decoder: a
// reference to no valid code point becomes U+FFFD in both.
func decodeXMLEntities(s string) string {
	return xmlEntityRe.ReplaceAllStringFunc(s, func(ref string) string {
		m := xmlEntityRe.FindStringSubmatch(ref)
		switch {
		case m[1] != "":
			return codePointText(m[1], 10)
		case m[2] != "":
			return codePointText(m[2], 16)
		default:
			return xmlNamedEntities[m[3]]
		}
	})
}

func codePointText(digits string, base int) string {
	n, err := strconv.ParseInt(digits, base, 32)
	if err != nil {
		return "\uFFFD"
	}
	return string(rune(n))
}

// Ident represents an XCCDF ident element (CCI, CCE, etc.).
type Ident struct {
	System string `xml:"system,attr"`
	Value  string `xml:",chardata"`
}

// Check represents an XCCDF check element.
type Check struct {
	System          string          `xml:"system,attr"`
	CheckContent    string          `xml:"check-content"`
	CheckContentRef CheckContentRef `xml:"check-content-ref"`
}

// CheckContentRef points at the external automated-check definition (e.g. the
// OVAL definition id and the file that holds it). This is the automated-check
// logic that fills the Heimdall CODE tab; the element text (CheckContent) is
// usually empty because the definition lives in the referenced file.
type CheckContentRef struct {
	Name string `xml:"name,attr"`
	Href string `xml:"href,attr"`
}

// checkPriority ranks XCCDF check systems. A rule can carry several <check>
// elements (SSG emits SCE + OVAL + OCIL for one rule); ranking lets us resolve
// to a single deterministic check instead of whichever the content author
// placed last in document order. Automated engines win over the manual
// questionnaire: OVAL > SCE > OCIL > anything else.
func checkPriority(system string) int {
	switch {
	case strings.Contains(system, "oval.mitre.org"):
		return 0
	case strings.Contains(system, "open-scap.org") || strings.Contains(system, "/SCE"):
		return 1
	case strings.Contains(system, "ocil"):
		return 2
	default:
		return 3
	}
}

// selectCheck picks the preferred <check> from a rule: the automated OVAL check
// when present, else SCE, else OCIL, else the first in document order (ties keep
// document order). Returns the zero Check when the rule has none. This replaces
// the former last-wins behavior where encoding/xml overwrote a single-valued
// field, making check_id an accident of author ordering.
func selectCheck(checks []Check) Check {
	best := Check{}
	bestPri := 1 << 30
	for i := range checks {
		if p := checkPriority(checks[i].System); p < bestPri {
			best, bestPri = checks[i], p
		}
	}
	return best
}

// checkCodeJSON is the JSON shape serialized into requirement.code: the
// automated-check logic (system + OVAL/SCE definition reference + any inline
// content). Field order and omitempty are chosen so json.MarshalIndent and the
// TypeScript twin's JSON.stringify emit byte-identical output.
type checkCodeJSON struct {
	System          string               `json:"system,omitempty"`
	CheckContentRef *checkContentRefJSON `json:"checkContentRef,omitempty"`
	CheckContent    string               `json:"checkContent,omitempty"`
}

type checkContentRefJSON struct {
	Name string `json:"name,omitempty"`
	Href string `json:"href,omitempty"`
}

// buildCheckCode renders a rule's selected <check> as the indented-JSON blob
// carried in requirement.code. Returns "" when the check is empty so the caller
// leaves code unset rather than fabricating one. HTML escaping is off to match
// the TypeScript twin's JSON.stringify byte-for-byte.
func buildCheckCode(check Check) string {
	content := strings.TrimSpace(check.CheckContent)
	if check.System == "" && check.CheckContentRef.Name == "" && check.CheckContentRef.Href == "" && content == "" {
		return ""
	}

	code := checkCodeJSON{System: check.System, CheckContent: content}
	if check.CheckContentRef.Name != "" || check.CheckContentRef.Href != "" {
		code.CheckContentRef = &checkContentRefJSON{
			Name: check.CheckContentRef.Name,
			Href: check.CheckContentRef.Href,
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(code); err != nil {
		return ""
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

// buildRefs converts a rule's <reference> elements into HDF references. A Dublin
// Core reference (publisher/identifier/type present) becomes a single-element
// object array carrying those attributes; a plain-text reference becomes a
// string. The href goes through appendWithHref. References that carry nothing
// are skipped rather than emitting an empty entry. Map keys are emitted in Go's
// alphabetical order so the output stays byte-identical to the TypeScript twin.
func buildRefs(refs []RuleReference) []hdf.Reference {
	var out []hdf.Reference
	for i := range refs {
		r := refs[i]
		text := strings.TrimSpace(r.Text)

		var ref hdf.Ref
		switch {
		case r.Publisher != "" || r.Identifier != "" || r.Type != "":
			m := map[string]interface{}{}
			if text != "" {
				m["text"] = text
			}
			if r.Publisher != "" {
				m["publisher"] = r.Publisher
			}
			if r.Identifier != "" {
				m["identifier"] = r.Identifier
			}
			if r.Type != "" {
				m["type"] = r.Type
			}
			ref.AnythingMapArray = []map[string]interface{}{m}
		case text != "":
			ref.String = &text
		}

		hasRef := ref.AnythingMapArray != nil || ref.String != nil
		if !hasRef && r.Href == "" {
			continue
		}

		reference := hdf.Reference{}
		if hasRef {
			refCopy := ref
			reference.Ref = &refCopy
		}
		out = appendWithHref(out, reference, r.Href)
	}
	return out
}

// appendWithHref puts an absolute href in reference.url. Any other href is kept
// verbatim as a ref: in place when the reference has no text, else in its own entry.
func appendWithHref(out []hdf.Reference, reference hdf.Reference, href string) []hdf.Reference {
	if href == "" {
		return append(out, reference)
	}
	carried := shared.ReferenceFor(href)
	switch {
	case carried.URL != nil:
		reference.URL = carried.URL
		return append(out, reference)
	case reference.Ref == nil:
		return append(out, carried)
	default:
		return append(out, reference, carried)
	}
}

// checkDescriptionData returns the text for the "check" description: the inline
// <check-content> when the content author embedded it, else the automated
// check's OVAL/SCE definition name (check-content-ref/@name), which SCAP content
// carries instead of inline logic. Empty when the check has neither.
func checkDescriptionData(check Check) string {
	if strings.TrimSpace(check.CheckContent) != "" {
		return hdfutil.StripHTMLTags(check.CheckContent)
	}
	return check.CheckContentRef.Name
}

// TestResult represents the XCCDF TestResult element containing scan results.
type TestResult struct {
	ID              string       `xml:"id,attr"`
	StartTime       string       `xml:"start-time,attr"`
	EndTime         string       `xml:"end-time,attr"`
	TestSystem      string       `xml:"test-system,attr"`
	Title           string       `xml:"title"`
	Target          string       `xml:"target"`
	TargetAddresses []string     `xml:"target-address"`
	TargetFacts     TargetFacts  `xml:"target-facts"`
	RuleResults     []RuleResult `xml:"rule-result"`
	Score           Score        `xml:"score"`
}

// TargetFacts holds key-value facts about the scan target.
type TargetFacts struct {
	Facts []Fact `xml:"fact"`
}

// Fact represents a single target fact.
type Fact struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

// RuleResult represents the result of evaluating a single rule.
type RuleResult struct {
	IDRef    string  `xml:"idref,attr"`
	Time     string  `xml:"time,attr"`
	Severity string  `xml:"severity,attr"`
	Version  string  `xml:"version,attr"`
	Weight   string  `xml:"weight,attr"`
	Result   string  `xml:"result"`
	Idents   []Ident `xml:"ident"`
	Check    Check   `xml:"check"`
}

// Score represents the XCCDF score element.
type Score struct {
	System  string `xml:"system,attr"`
	Maximum string `xml:"maximum,attr"`
	Value   string `xml:",chardata"`
}

// ---------------------------------------------------------------------------
// ARF 1.1 XML structs
// ---------------------------------------------------------------------------
// ARF struct tags keep their namespaces because ARF documents contain multiple
// schemas (ARF, SCAP, XCCDF, AI) where element name collisions are possible.

// AssetReportCollection is the root element of an ARF document.
type AssetReportCollection struct {
	XMLName        xml.Name          `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 asset-report-collection"`
	Relationships  ArfRelationships  `xml:"http://scap.nist.gov/schema/reporting-core/1.1 relationships"`
	ReportRequests ArfReportRequests `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 report-requests"`
	Assets         ArfAssets         `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 assets"`
	Reports        ArfReports        `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 reports"`
}

// ArfRelationships contains the core:relationships element.
type ArfRelationships struct {
	Relations []ArfRelationship `xml:"http://scap.nist.gov/schema/reporting-core/1.1 relationship"`
}

// ArfRelationship links reports to assets via type="...isAbout".
type ArfRelationship struct {
	Type    string   `xml:"type,attr"`
	Subject string   `xml:"subject,attr"`
	Refs    []string `xml:"http://scap.nist.gov/schema/reporting-core/1.1 ref"`
}

// ArfReportRequests contains the report-request elements.
type ArfReportRequests struct {
	Requests []ArfReportRequest `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 report-request"`
}

// ArfReportRequest contains the source data-stream-collection with benchmarks.
type ArfReportRequest struct {
	ID      string            `xml:"id,attr"`
	Content ArfRequestContent `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 content"`
}

// ArfRequestContent wraps the data-stream-collection inside a report-request.
type ArfRequestContent struct {
	DataStreamCollection DataStreamCollection `xml:"http://scap.nist.gov/schema/scap/source/1.2 data-stream-collection"`
}

// DataStreamCollection holds SCAP source components.
type DataStreamCollection struct {
	Components []DSComponent `xml:"http://scap.nist.gov/schema/scap/source/1.2 component"`
}

// DSComponent holds a single component that may contain a Benchmark.
// The Benchmark uses namespace-agnostic tag to match both 1.1 and 1.2,
// but within ARF the Benchmark is always XCCDF 1.2.
type DSComponent struct {
	ID        string    `xml:"id,attr"`
	Benchmark Benchmark `xml:"Benchmark"`
}

// ArfAssets contains the asset elements.
type ArfAssets struct {
	Assets []ArfAsset `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 asset"`
}

// ArfAsset represents a single ARF asset with computing device metadata.
type ArfAsset struct {
	ID              string          `xml:"id,attr"`
	ComputingDevice ComputingDevice `xml:"http://scap.nist.gov/schema/asset-identification/1.1 computing-device"`
}

// ComputingDevice holds network identity information about a scanned host.
type ComputingDevice struct {
	Connections ArfConnections `xml:"http://scap.nist.gov/schema/asset-identification/1.1 connections"`
	FQDN        string         `xml:"http://scap.nist.gov/schema/asset-identification/1.1 fqdn"`
	Hostname    string         `xml:"http://scap.nist.gov/schema/asset-identification/1.1 hostname"`
}

// ArfConnections contains the connection elements.
type ArfConnections struct {
	Connections []ArfConnection `xml:"http://scap.nist.gov/schema/asset-identification/1.1 connection"`
}

// ArfConnection holds an IP address or MAC address.
type ArfConnection struct {
	IPAddress  ArfIPAddress `xml:"http://scap.nist.gov/schema/asset-identification/1.1 ip-address"`
	MACAddress string       `xml:"http://scap.nist.gov/schema/asset-identification/1.1 mac-address"`
}

// ArfIPAddress holds either an IPv4 or IPv6 address.
type ArfIPAddress struct {
	IPv4 string `xml:"http://scap.nist.gov/schema/asset-identification/1.1 ip-v4"`
	IPv6 string `xml:"http://scap.nist.gov/schema/asset-identification/1.1 ip-v6"`
}

// ArfReports contains the report elements.
type ArfReports struct {
	Reports []ArfReport `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 report"`
}

// ArfReport wraps either an XCCDF TestResult or OVAL results.
type ArfReport struct {
	ID      string           `xml:"id,attr"`
	Content ArfReportContent `xml:"http://scap.nist.gov/schema/asset-reporting-format/1.1 content"`
}

// ArfReportContent holds the report payload. Only TestResult is populated
// for XCCDF reports; OVAL reports leave TestResult empty.
// Uses namespace-agnostic tag to match TestResult from both XCCDF 1.1 and 1.2.
type ArfReportContent struct {
	TestResult TestResult `xml:"TestResult"`
}

// ---------------------------------------------------------------------------
// xccdfSeverityToHDF maps XCCDF's severity vocabulary (unknown|info|low|medium|
// high) onto HDF's (critical|high|medium|low|informational). Casting the raw
// attribute straight to hdf.Severity emitted schema-invalid documents, since
// XCCDF "unknown" and "info" are not HDF severities.
//
// "unknown" states that severity was not determined. HDF cannot express that, so
// emit no severity at all rather than assert "informational", which would
// silently downgrade a rule whose severity is merely unstated.
func xccdfSeverityToHDF(severity string) *hdf.Severity {
	var s hdf.Severity
	switch strings.ToLower(severity) {
	case "high":
		s = hdf.SeverityHigh
	case "medium":
		s = hdf.SeverityMedium
	case "low":
		s = hdf.SeverityLow
	case "info":
		s = hdf.Informational
	default: // "unknown", empty, or anything unrecognised
		return nil
	}
	return &s
}

// Severity and status mappings
// ---------------------------------------------------------------------------

// severityToImpact was formerly a local map; now uses hdfutil.SeverityToImpact.
// XCCDF defines three severity levels (high, medium, low) which are all
// covered by the standard mapping. Default for unknown severity is 0.5.

// resultStatusMapping maps XCCDF result strings to HDF ResultStatus values.
var resultStatusMapping = map[string]hdf.ResultStatus{
	"pass":          hdf.Passed,
	"fail":          hdf.Failed,
	"error":         hdf.Error,
	"unknown":       hdf.Error,
	"notapplicable": hdf.NotApplicable,
	// No automated check is outstanding work, so it stays in the denominator.
	"notchecked": hdf.NotReviewed,
	// XCCDF 1.2 on @selected: an unselected Rule "does not contribute to
	// scoring". A benchmark's unselected tail runs to thousands of rules against
	// a few hundred selected, so scoring it would drag the published figure
	// toward zero for a posture that has not changed.
	"notselected": hdf.NotApplicable,
	// XCCDF 1.2: informational "is not a compliance category". HDF has no such
	// status, so this is the nearest one that keeps a non-verdict out of the
	// ratio, not a faithful model of the concept.
	"informational": hdf.NotApplicable,
	"fixed":         hdf.Passed,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

// ConvertXccdfResultsToHDF converts XCCDF (1.1 or 1.2) results or ARF 1.1
// XML to HDF Results format. The input must contain TestResult elements.
// For benchmark-only documents (no TestResult), use ConvertXccdfBenchmarkToHDF.
func ConvertXccdfResultsToHDF(input []byte, converterVersion string) (*hdf.HDFResults, error) {
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return nil, err
	}

	resultsChecksum := shared.InputChecksum(input)

	switch {
	case rootLocal == "Benchmark" && isXccdfNS(rootSpace):
		return convertBenchmarkResultsToHDF(input, converterVersion, resultsChecksum)
	case rootLocal == "asset-report-collection" && rootSpace == arfNS:
		return convertArfToHDF(input, converterVersion, resultsChecksum)
	default:
		return nil, fmt.Errorf("input is not an XCCDF or ARF document")
	}
}

// ConvertXccdfBenchmarkToHDF converts an XCCDF benchmark document (no TestResult)
// to HDF Baseline format. Supports both XCCDF 1.1 and 1.2 namespaces.
func ConvertXccdfBenchmarkToHDF(input []byte, converterVersion string) (*hdf.HDFBaseline, error) {
	benchmark, err := parseBenchmarkInput(input)
	if err != nil {
		return nil, err
	}
	return convertBenchmarkToBaseline(benchmark, input, converterVersion)
}

// parseBenchmarkInput applies the benchmark converter's guards and decodes a
// Benchmark that carries no TestResult. ConvertXccdfBenchmarkToHDF and
// ExpectedBenchmarkRequirementCount share it.
func parseBenchmarkInput(input []byte) (*Benchmark, error) {
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return nil, err
	}
	if rootLocal != "Benchmark" || !isXccdfNS(rootSpace) {
		return nil, fmt.Errorf("input is not an XCCDF Benchmark document")
	}

	benchmark, err := parseBenchmark(input)
	if err != nil {
		return nil, err
	}

	if benchmark.TestResult.ID != "" {
		return nil, fmt.Errorf("input contains TestResult elements — this is a results document, not a benchmark. Use 'xccdf-results' or 'xccdf' instead")
	}
	return benchmark, nil
}

// parseRoot applies the input guards every XCCDF entry point shares and peeks
// the root element that selects the document shape.
func parseRoot(input []byte) (local, space string, err error) {
	if len(input) == 0 {
		return "", "", fmt.Errorf("empty input")
	}
	if err := shared.ValidateXMLInput(input, 0); err != nil {
		return "", "", fmt.Errorf("xccdf: %w", err)
	}
	local, space = peekRootElement(input)
	return local, space, nil
}

// parseBenchmark decodes an XCCDF Benchmark document.
func parseBenchmark(input []byte) (*Benchmark, error) {
	var benchmark Benchmark
	if err := xml.Unmarshal(input, &benchmark); err != nil {
		return nil, fmt.Errorf("failed to parse XCCDF XML: %w", err)
	}
	return &benchmark, nil
}

// parseArf decodes an ARF asset-report-collection document.
func parseArf(input []byte) (*AssetReportCollection, error) {
	var arc AssetReportCollection
	if err := xml.Unmarshal(input, &arc); err != nil {
		return nil, fmt.Errorf("failed to parse ARF XML: %w", err)
	}
	return &arc, nil
}

// isXccdfReport reports whether an ARF report carries an XCCDF TestResult;
// other reports (e.g. OVAL) are skipped by the conversion and the count alike.
func isXccdfReport(report *ArfReport) bool {
	return report.Content.TestResult.ID != ""
}

// ruleResultCount is the results relation for one TestResult: one requirement
// per rule-result within the size limit, or one no-findings requirement.
func ruleResultCount(tr *TestResult) int {
	limited, _ := hdfutil.LimitSlice(tr.RuleResults, 0)
	if len(limited) == 0 {
		return 1
	}
	return len(limited)
}

// ExpectedRequirementCount states how many requirements the input must convert
// to through ConvertXccdfResultsToHDF: one per <rule-result> of the Benchmark's
// TestResult, or of every XCCDF report in an ARF (OVAL reports skipped), each
// within the size limit, with one no-findings requirement per TestResult that
// has none. Benchmarks without a TestResult are rejected, as the conversion
// rejects them.
func ExpectedRequirementCount(input []byte) (int, string, error) {
	const unit = "XCCDF rule-results"
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return 0, unit, err
	}
	switch {
	case rootLocal == "Benchmark" && isXccdfNS(rootSpace):
		benchmark, err := parseBenchmark(input)
		if err != nil {
			return 0, unit, err
		}
		if benchmark.TestResult.ID == "" {
			return 0, unit, fmt.Errorf("input has no TestResult elements — this is a benchmark. Use 'xccdf-benchmark' or 'xccdf' instead")
		}
		return ruleResultCount(&benchmark.TestResult), unit, nil
	case rootLocal == "asset-report-collection" && rootSpace == arfNS:
		arc, err := parseArf(input)
		if err != nil {
			return 0, unit, err
		}
		count, reports := 0, 0
		for i := range arc.Reports.Reports {
			report := &arc.Reports.Reports[i]
			if !isXccdfReport(report) {
				continue
			}
			reports++
			count += ruleResultCount(&report.Content.TestResult)
		}
		if reports == 0 {
			return 0, unit, fmt.Errorf("ARF document contains no XCCDF TestResult reports")
		}
		return count, unit, nil
	default:
		return 0, unit, fmt.Errorf("input is not an XCCDF or ARF document")
	}
}

// ExpectedBenchmarkRequirementCount states how many requirements the input must
// convert to through ConvertXccdfBenchmarkToHDF: one per <Rule> with an id, at
// any Group depth or at the Benchmark top level, with no size limit. The
// produced document is an HDF baseline whose requirements sit at the top level.
func ExpectedBenchmarkRequirementCount(input []byte) (int, string, error) {
	const unit = "XCCDF rules"
	benchmark, err := parseBenchmarkInput(input)
	if err != nil {
		return 0, unit, err
	}
	return len(collectRules(benchmark)), unit, nil
}

// ExpectedAutoDetectRequirementCount states how many requirements the input
// must convert to through ConvertXccdfToHDF, dispatching by root shape exactly
// as it does: ARF and Benchmark-with-TestResult follow the results relation,
// a Benchmark without one follows the benchmark relation.
func ExpectedAutoDetectRequirementCount(input []byte) (int, string, error) {
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return 0, "", err
	}
	switch {
	case rootLocal == "asset-report-collection" && rootSpace == arfNS:
		return ExpectedRequirementCount(input)
	case rootLocal == "Benchmark" && isXccdfNS(rootSpace):
		benchmark, err := parseBenchmark(input)
		if err != nil {
			return 0, "", err
		}
		if benchmark.TestResult.ID != "" {
			return ExpectedRequirementCount(input)
		}
		return ExpectedBenchmarkRequirementCount(input)
	default:
		return 0, "", fmt.Errorf("input is not an XCCDF or ARF document")
	}
}

// ConvertXccdfToHDF auto-detects whether the input is an XCCDF benchmark or
// results document (or ARF), and returns the appropriate JSON output.
// Returns (json, "baseline"|"results", error).
func ConvertXccdfToHDF(input []byte, converterVersion string) ([]byte, string, error) {
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return nil, "", err
	}

	switch {
	case rootLocal == "asset-report-collection" && rootSpace == arfNS:
		result, err := ConvertXccdfResultsToHDF(input, converterVersion)
		if err != nil {
			return nil, "", err
		}
		out, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			return nil, "", fmt.Errorf("failed to serialize HDF output: %w", err)
		}
		return out, "results", nil

	case rootLocal == "Benchmark" && isXccdfNS(rootSpace):
		benchmark, err := parseBenchmark(input)
		if err != nil {
			return nil, "", err
		}

		if benchmark.TestResult.ID != "" {
			// Has TestResult -> results
			result, err := ConvertXccdfResultsToHDF(input, converterVersion)
			if err != nil {
				return nil, "", err
			}
			out, err := json.MarshalIndent(result, "", "  ")
			if err != nil {
				return nil, "", fmt.Errorf("failed to serialize HDF output: %w", err)
			}
			return out, "results", nil
		}

		// No TestResult -> baseline
		baseline, err := convertBenchmarkToBaseline(benchmark, input, converterVersion)
		if err != nil {
			return nil, "", err
		}
		out, err := json.MarshalIndent(baseline, "", "  ")
		if err != nil {
			return nil, "", fmt.Errorf("failed to serialize HDF output: %w", err)
		}
		return out, "baseline", nil

	default:
		return nil, "", fmt.Errorf("input is not an XCCDF or ARF document")
	}
}

// ---------------------------------------------------------------------------
// Format detection
// ---------------------------------------------------------------------------

// peekRootElement reads the first XML start element from input and returns
// its local name and namespace. Returns empty strings on any parse error.
func peekRootElement(input []byte) (local, space string) {
	decoder := xml.NewDecoder(bytes.NewReader(input))
	for {
		tok, err := decoder.Token()
		if err != nil {
			return "", ""
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local, se.Name.Space
		}
	}
}

// ---------------------------------------------------------------------------
// XCCDF Benchmark results conversion (existing path)
// ---------------------------------------------------------------------------

func convertBenchmarkResultsToHDF(input []byte, converterVersion string, resultsChecksum *hdf.Checksum) (*hdf.HDFResults, error) {
	parsed, err := parseBenchmark(input)
	if err != nil {
		return nil, err
	}
	benchmark := *parsed

	if benchmark.TestResult.ID == "" {
		return nil, fmt.Errorf("input has no TestResult elements — this is a benchmark. Use 'xccdf-benchmark' or 'xccdf' instead")
	}

	ruleMap := buildRuleMap(&benchmark)
	groupMap := buildGroupMap(&benchmark)
	startTime, duration := calculateTiming(&benchmark.TestResult)

	limitedRuleResults := shared.LimitSliceWithWarning(benchmark.TestResult.RuleResults, 0, "rule result")
	var requirements []hdf.EvaluatedRequirement
	for i := range limitedRuleResults {
		rr := &limitedRuleResults[i]
		rule := ruleMap[rr.IDRef]
		group := groupMap[rr.IDRef]
		req := convertRuleResult(rr, rule, group, startTime)
		requirements = append(requirements, req)
	}

	if len(requirements) == 0 {
		target := xccdfTargetName(&benchmark.TestResult, benchmark.Title, benchmark.ID)
		requirements = []hdf.EvaluatedRequirement{
			shared.BuildNoFindingsRequirement(
				"xccdf-results-no-findings",
				fmt.Sprintf("XCCDF scanned %s and reported zero findings.", target),
				time.Now().UTC(),
			),
		}
	}

	toolVersion := parseCPEVersion(benchmark.TestResult.TestSystem)

	baselineName := benchmark.Title
	if baselineName == "" {
		baselineName = benchmark.ID
	}
	status := "loaded"
	baseline := hdf.EvaluatedBaseline{
		Name:            baselineName,
		Title:           hdfutil.Ptr(baselineName),
		Version:         hdfutil.Ptr(benchmark.Version),
		Status:          &status,
		Summary:         hdfutil.Ptr(hdfutil.StripHTMLTags(string(benchmark.Description))),
		ResultsChecksum: resultsChecksum,
		Requirements:    requirements,
	}

	target := buildTarget(&benchmark.TestResult)

	return shared.BuildHDFResults(shared.HDFResultsOptions{
		GeneratorName:    "xccdf-results-to-hdf",
		ConverterVersion: converterVersion,
		ToolName:         "XCCDF",
		ToolVersion:      toolVersion,
		ToolFormat:       "XCCDF",
		Baselines:        []hdf.EvaluatedBaseline{baseline},
		Components:       []hdf.Component{target},
		Timestamp:        &startTime,
		Statistics: &hdf.Statistics{
			Duration: &duration,
		},
	}), nil
}

// ---------------------------------------------------------------------------
// Benchmark-to-Baseline conversion
// ---------------------------------------------------------------------------

// benchmarkPassthrough gathers the benchmark-level facts the Baseline has no
// field for, flat under extensions.passthrough with the keys the CKL path
// uses. A missing or empty source leaves its key out.
func benchmarkPassthrough(b *Benchmark) map[string]any {
	ext := map[string]any{}
	if info := b.plainText("release-info"); info != "" {
		ext["releaseInfo"] = info
		if release, date, ok := parseReleaseInfo(info); ok {
			ext["benchmarkRelease"] = release
			ext["benchmarkDate"] = date
		}
	}
	status := b.currentStatus()
	setIfNotEmpty(ext, "benchmarkStatus", strings.TrimSpace(status.Value))
	setIfNotEmpty(ext, "benchmarkStatusDate", status.Date)
	var notices []map[string]any
	for _, n := range b.Notices {
		notices = append(notices, map[string]any{"id": n.ID, "text": hdfutil.StripHTML(proseFromInnerXML(n.Inner))})
	}
	if len(notices) > 0 {
		ext["notices"] = notices
	}
	for _, r := range b.References {
		if _, set := ext["publisher"]; !set {
			setIfNotEmpty(ext, "publisher", firstOf(r.Publishers))
		}
		if _, set := ext["source"]; !set {
			setIfNotEmpty(ext, "source", firstOf(r.Sources))
		}
	}
	var platforms []string
	for _, p := range b.Platforms {
		if p.IDRef != "" {
			platforms = append(platforms, p.IDRef)
		}
	}
	if len(platforms) > 0 {
		ext["platforms"] = platforms
	}
	var profiles []map[string]any
	if len(b.Profiles) > 0 {
		rules, groups := buildRuleMap(b), groupsByID(b)
		for i := range b.Profiles {
			p := &b.Profiles[i]
			profiles = append(profiles, map[string]any{"id": p.ID, "selectedRuleIds": selectedRequirementIDs(p, rules, groups), "title": firstOf(p.Titles)})
		}
	}
	if len(profiles) > 0 {
		ext["profiles"] = profiles
	}
	setIfNotEmpty(ext, "generatorVersion", b.plainText("generator"))
	setIfNotEmpty(ext, "conventionsVersion", b.plainText("conventionsVersion"))
	return ext
}

// selectedRequirementIDs resolves a Profile's selects to requirement ids: a
// Rule contributes its own id and a Group every rule it holds at any depth
// unless that rule or an inner group is deselected (XCCDF: selecting a Group
// selects its items): a group's rules, then its nested groups, each in
// document order. Ids are revision-free and deduplicated; an idref naming
// nothing is kept as given, revision-free.
func selectedRequirementIDs(p *Profile, rules map[string]*Rule, groups map[string]*Group) []string {
	out := []string{}
	// Deduplicated as ids are collected, not afterwards: a profile may name one
	// group in many selects, and expanding each into a shared slice first costs
	// selects x rules.
	seen := make(map[string]struct{}, len(p.Selects))
	add := func(id string) {
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	expanded := make(map[string]struct{}, len(p.Selects))
	for _, s := range p.Selects {
		switch {
		case isDeselected(s.Selected) || s.IDRef == "":
		case rules[s.IDRef] != nil:
			add(baselineRequirementID(rules[s.IDRef]))
		case groups[s.IDRef] != nil:
			if _, done := expanded[s.IDRef]; done {
				continue
			}
			expanded[s.IDRef] = struct{}{}
			appendGroupRequirementIDs(groups[s.IDRef], add)
		default:
			add(extractRuleID(s.IDRef))
		}
	}
	return out
}

// appendGroupRequirementIDs hands each selected rule id in the group, at any
// depth, to add. It walks rather than returning a slice so a group's ids are
// never materialized twice.
func appendGroupRequirementIDs(g *Group, add func(string)) {
	for i := range g.Rules {
		if !isDeselected(g.Rules[i].Selected) {
			add(baselineRequirementID(&g.Rules[i]))
		}
	}
	for i := range g.Groups {
		if !isDeselected(g.Groups[i].Selected) {
			appendGroupRequirementIDs(&g.Groups[i], add)
		}
	}
}

// groupsByID indexes every Group at any depth by its id.
func groupsByID(b *Benchmark) map[string]*Group {
	index := map[string]*Group{}
	var walk func(groups []Group)
	walk = func(groups []Group) {
		for i := range groups {
			index[groups[i].ID] = &groups[i]
			walk(groups[i].Groups)
		}
	}
	walk(b.Groups)
	return index
}

// baselineRequirementID is the requirement id a Rule becomes: the SV- id
// without its revision suffix, or the rule's version when it has no id.
func baselineRequirementID(rule *Rule) string {
	if id := extractRuleID(rule.ID); id != "" {
		return id
	}
	return rule.Version
}

// currentStatus is the benchmark's current status: the one with the latest
// date, or the last in document order when none is dated, as XCCDF defines it.
func (b *Benchmark) currentStatus() BenchmarkStatus {
	var current BenchmarkStatus
	for _, s := range b.Statuses {
		if s.Date > current.Date || (s.Date == "" && current.Date == "") {
			current = s
		}
	}
	return current
}

// firstOf is the first of several same-named elements (a Profile may carry one
// title per language, a reference one publisher per language); "" when none.
func firstOf(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}

// isDeselected reads an XCCDF selected attribute as xs:boolean: "false" or
// "0", trimmed; anything else, including absence, is selected.
func isDeselected(selected string) bool {
	switch strings.TrimSpace(selected) {
	case "false", "0":
		return true
	}
	return false
}

// plainText is the trimmed text of the plain-text element with the given id,
// found by id and never by position, or "".
func (b *Benchmark) plainText(id string) string {
	for _, p := range b.PlainTexts {
		if p.ID == id {
			return strings.TrimSpace(p.Text)
		}
	}
	return ""
}

// parseReleaseInfo splits DISA's "Release: 9 Benchmark Date: 01 Jul 2026" into
// the release and the date, as stig-parser does. Anything else is not parsed
// and the caller keeps the text verbatim.
func parseReleaseInfo(info string) (release, date string, ok bool) {
	before, after, found := strings.Cut(info, "Benchmark Date: ")
	if !found {
		return "", "", false
	}
	release = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(before), "Release:"))
	date = strings.TrimSpace(after)
	if release == "" || date == "" {
		return "", "", false
	}
	return release, date, true
}

func setIfNotEmpty(m map[string]any, key, val string) {
	if val != "" {
		m[key] = val
	}
}

func convertBenchmarkToBaseline(benchmark *Benchmark, input []byte, converterVersion string) (*hdf.HDFBaseline, error) {
	integrity := shared.InputIntegrity(input)

	var requirements []hdf.BaselineRequirement
	var groups []hdf.RequirementGroup

	// One RequirementGroup per XCCDF Group, carrying every rule found in it;
	// top-level rules (nil group) join no group.
	groupIndex := make(map[string]int)
	for _, gr := range collectRules(benchmark) {
		req := convertRuleToBaselineRequirement(gr.rule, gr.group)
		requirements = append(requirements, req)

		if gr.group == nil {
			continue
		}
		if idx, ok := groupIndex[gr.group.ID]; ok {
			groups[idx].Requirements = append(groups[idx].Requirements, req.ID)
			continue
		}
		groupIndex[gr.group.ID] = len(groups)
		groups = append(groups, hdf.RequirementGroup{
			ID:           gr.group.ID,
			Title:        hdfutil.Ptr(gr.group.Title),
			Requirements: []string{req.ID},
		})
	}

	baselineName := kebabCase(benchmark.ID)
	status := "loaded"

	baseline := &hdf.HDFBaseline{
		Name:         baselineName,
		Title:        hdfutil.Ptr(benchmark.Title),
		Version:      hdfutil.Ptr(benchmark.Version),
		Status:       &status,
		Summary:      hdfutil.Ptr(hdfutil.StripHTMLTags(string(benchmark.Description))),
		Integrity:    integrity,
		Requirements: requirements,
		Groups:       groups,
		Generator: &hdf.Generator{
			Name:    "xccdf-results-to-hdf",
			Version: converterVersion,
		},
	}
	if ext := benchmarkPassthrough(benchmark); len(ext) > 0 {
		baseline.Extensions = &hdf.Extensions{Passthrough: ext}
	}

	return baseline, nil
}

// convertRuleToBaselineRequirement converts a single XCCDF Rule into an HDF
// BaselineRequirement for benchmark-to-baseline conversion.
func convertRuleToBaselineRequirement(rule *Rule, group *Group) hdf.BaselineRequirement {
	id := baselineRequirementID(rule)

	severity := strings.ToLower(rule.Severity)
	impact := hdfutil.SeverityToImpact(severity, 0.5)

	descriptions := buildBaselineDescriptions(rule)
	tags := buildBaselineTags(rule, group)

	severityPtr := xccdfSeverityToHDF(rule.Severity)

	// A title-less rule gets no title at all: an empty string is junk, and
	// synthesizing one from the id would invent data. TS omits it too.
	var titlePtr *string
	if rule.Title != "" {
		titlePtr = hdfutil.Ptr(rule.Title)
	}

	return hdf.BaselineRequirement{
		ID:           id,
		Title:        titlePtr,
		Impact:       impact,
		Severity:     severityPtr,
		Descriptions: descriptions,
		Refs:         buildRefs(rule.References),
		Tags:         tags,
		ControlType:  shared.DeriveControlTypeFromTags(shared.NISTTagsFromMap(tags)),
	}
}

// buildBaselineDescriptions creates HDF Description entries for a baseline requirement.
func buildBaselineDescriptions(rule *Rule) []hdf.Description {
	return buildDescriptions(rule)
}

// buildBaselineTags constructs the tags map for a baseline requirement.
func buildBaselineTags(rule *Rule, group *Group) map[string]interface{} {
	tags := make(map[string]interface{})

	var cciIDs []string
	for _, ident := range rule.Idents {
		if isCCIIdent(ident) {
			cciIDs = append(cciIDs, ident.Value)
		}
	}
	cciIDs = dedup(cciIDs)

	if len(cciIDs) > 0 {
		tags["cci"] = cciIDs
		tags["nist"] = cci.CCIToNIST(cciIDs)
	} else {
		tags["nist"] = []string{}
	}

	// STIG-specific tags
	tags["rid"] = rule.ID
	tags["stig_id"] = rule.Version
	if rule.Severity != "" {
		tags["severity"] = strings.ToLower(rule.Severity)
	}
	if c := selectCheck(rule.Checks); c.System != "" {
		tags["check_id"] = c.System
	}
	if rule.Fixtext.Fixref != "" {
		tags["fix_id"] = rule.Fixtext.Fixref
	}
	if group != nil {
		tags["gid"] = group.ID
		tags["gtitle"] = group.Title
	}
	addDescriptionSubElementTags(tags, string(rule.Description))

	return tags
}

// DISA's description body is literal text with eleven labelled sub-elements
// (VulnDiscussion feeds the default description); these ten become tags. The
// severity guidance was spelled SecurityOverrideGuidance until 2012, so both
// spellings feed one tag; the current spelling wins when a rule carries both.
var descriptionSubElementTags = []struct{ element, tag string }{
	{"FalsePositives", "false_positives"},
	{"FalseNegatives", "false_negatives"},
	{"Mitigations", "mitigations"},
	{"SeverityOverrideGuidance", "severity_override_guidance"},
	{"SecurityOverrideGuidance", "severity_override_guidance"},
	{"PotentialImpacts", "potential_impacts"},
	{"ThirdPartyTools", "third_party_tools"},
	{"MitigationControl", "mitigation_control"},
	{"IAControls", "ia_controls"},
}

// addDescriptionSubElementTags emits one tag per non-empty DISA sub-element:
// strings for the elements above (the first non-empty occurrence of the first
// spelling that has one), a list for Responsibility (DISA repeats it), a bool
// for Documentable ("true"/"false"; anything else is not a boolean and is left
// out rather than guessed).
func addDescriptionSubElementTags(tags map[string]interface{}, desc string) {
	for _, s := range descriptionSubElementTags {
		if _, set := tags[s.tag]; set {
			continue
		}
		if vals := descriptionSubElementText(desc, s.element); len(vals) > 0 {
			tags[s.tag] = vals[0]
		}
	}
	if vals := descriptionSubElementText(desc, "Responsibility"); len(vals) > 0 {
		tags["responsibility"] = vals
	}
	if vals := descriptionSubElementText(desc, "Documentable"); len(vals) > 0 {
		switch vals[0] {
		case "true":
			tags["documentable"] = true
		case "false":
			tags["documentable"] = false
		}
	}
}

// descriptionSubElementText is every non-empty occurrence of <element> in
// document order, markup stripped the way the default description is.
func descriptionSubElementText(desc, element string) []string {
	var out []string
	for _, raw := range descriptionFieldValues(desc, element) {
		if v := strings.TrimSpace(hdfutil.StripHTML(raw)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// kebabCase converts a string like "MS_Windows_Server_2022_STIG" to
// "ms-windows-server-2022-stig".
func kebabCase(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "_", "-"))
}

// extractRuleID extracts the vulnerability ID from an XCCDF Rule ID.
// Handles two formats:
//   - Bare: "SV-254238r991589_rule" → "SV-254238"
//   - Qualified: "xccdf_mil.disa.stig_rule_SV-204393r603261_rule" → "SV-204393"
//
// The revision suffix (e.g. "r991589_rule") is stripped by splitting on the
// first lowercase 'r' after the SV- digits. Non-SV IDs are returned unchanged.
func extractRuleID(ruleID string) string {
	if ruleID == "" {
		return ""
	}

	// Check for embedded SV- in qualified XCCDF IDs (e.g. "xccdf_..._SV-12345r...")
	svIdx := strings.Index(strings.ToUpper(ruleID), "SV-")
	if svIdx < 0 {
		return ruleID
	}

	// Extract from "SV-" onward
	svPart := "SV-" + ruleID[svIdx+3:]

	// Strip revision suffix: split on first lowercase 'r' after digits
	digits := svPart[3:] // everything after "SV-"
	for i, ch := range digits {
		if ch == 'r' && i > 0 {
			return "SV-" + digits[:i]
		}
	}
	return svPart
}

// ---------------------------------------------------------------------------
// ARF conversion
// ---------------------------------------------------------------------------

func convertArfToHDF(input []byte, converterVersion string, resultsChecksum *hdf.Checksum) (*hdf.HDFResults, error) {
	arc, err := parseArf(input)
	if err != nil {
		return nil, err
	}

	// Find the Benchmark from data-stream-collection components
	benchmark := findBenchmarkInARF(arc)

	// Build rule map from Benchmark (if found)
	var ruleMap map[string]*Rule
	var groupMap map[string]*Group
	if benchmark != nil {
		ruleMap = buildRuleMap(benchmark)
		groupMap = buildGroupMap(benchmark)
	} else {
		ruleMap = make(map[string]*Rule)
		groupMap = make(map[string]*Group)
	}

	// Build asset metadata map: asset ID -> ArfAsset
	assetMap := make(map[string]*ArfAsset)
	for i := range arc.Assets.Assets {
		asset := &arc.Assets.Assets[i]
		assetMap[asset.ID] = asset
	}

	// Build relationship map: report ID -> asset IDs (isAbout relationships)
	reportToAssets := buildReportAssetMap(&arc.Relationships)

	// Process each report, collecting baselines and targets
	var baselines []hdf.EvaluatedBaseline
	var targets []hdf.Component
	var firstTimestamp time.Time
	var totalDuration float64
	var toolVersion string

	for i := range arc.Reports.Reports {
		report := &arc.Reports.Reports[i]

		// Skip non-XCCDF reports (e.g. OVAL)
		if !isXccdfReport(report) {
			continue
		}

		tr := &report.Content.TestResult
		startTime, duration := calculateTiming(tr)

		if firstTimestamp.IsZero() {
			firstTimestamp = startTime
		}
		if toolVersion == "" {
			toolVersion = parseCPEVersion(tr.TestSystem)
		}
		totalDuration += duration

		// Convert rule-results
		limitedARFRuleResults := shared.LimitSliceWithWarning(tr.RuleResults, 0, "rule result")
		var requirements []hdf.EvaluatedRequirement
		for j := range limitedARFRuleResults {
			rr := &limitedARFRuleResults[j]
			rule := ruleMap[rr.IDRef]
			group := groupMap[rr.IDRef]
			req := convertRuleResult(rr, rule, group, startTime)
			requirements = append(requirements, req)
		}

		// Baseline name from Benchmark title
		baselineName := ""
		if benchmark != nil {
			baselineName = benchmark.Title
			if baselineName == "" {
				baselineName = benchmark.ID
			}
		}
		if baselineName == "" {
			baselineName = tr.Title
			if baselineName == "" {
				baselineName = tr.ID
			}
		}

		if len(requirements) == 0 {
			var benchmarkTitle, benchmarkID string
			if benchmark != nil {
				benchmarkTitle = benchmark.Title
				benchmarkID = benchmark.ID
			}
			target := xccdfTargetName(tr, benchmarkTitle, benchmarkID)
			requirements = []hdf.EvaluatedRequirement{
				shared.BuildNoFindingsRequirement(
					"xccdf-results-no-findings",
					fmt.Sprintf("XCCDF scanned %s and reported zero findings.", target),
					time.Now().UTC(),
				),
			}
		}

		status := "loaded"
		baseline := hdf.EvaluatedBaseline{
			Name:            baselineName,
			Title:           hdfutil.Ptr(baselineName),
			Status:          &status,
			ResultsChecksum: resultsChecksum,
			Requirements:    requirements,
		}
		if benchmark != nil {
			baseline.Version = hdfutil.Ptr(benchmark.Version)
			baseline.Summary = hdfutil.Ptr(hdfutil.StripHTMLTags(string(benchmark.Description)))
		}
		baselines = append(baselines, baseline)

		// Build target from TestResult, then enrich with ARF asset metadata
		target := buildTarget(tr)
		if assetIDs, ok := reportToAssets[report.ID]; ok {
			for _, assetID := range assetIDs {
				if asset, found := assetMap[assetID]; found {
					enrichTargetWithAsset(&target, asset)
				}
			}
		}
		targets = append(targets, target)
	}

	if len(baselines) == 0 {
		return nil, fmt.Errorf("ARF document contains no XCCDF TestResult reports")
	}

	if firstTimestamp.IsZero() {
		firstTimestamp = time.Now().UTC()
	}

	return shared.BuildHDFResults(shared.HDFResultsOptions{
		GeneratorName:    "xccdf-results-to-hdf",
		ConverterVersion: converterVersion,
		ToolName:         "ARF",
		ToolVersion:      toolVersion,
		ToolFormat:       "ARF",
		Baselines:        baselines,
		Components:       targets,
		Timestamp:        &firstTimestamp,
		Statistics: &hdf.Statistics{
			Duration: &totalDuration,
		},
	}), nil
}

// findBenchmarkInARF locates the XCCDF Benchmark embedded in the ARF
// data-stream-collection components. Returns nil if no Benchmark is found.
func findBenchmarkInARF(arc *AssetReportCollection) *Benchmark {
	for i := range arc.ReportRequests.Requests {
		dsc := &arc.ReportRequests.Requests[i].Content.DataStreamCollection
		for j := range dsc.Components {
			comp := &dsc.Components[j]
			if comp.Benchmark.ID != "" {
				return &comp.Benchmark
			}
		}
	}
	return nil
}

// buildReportAssetMap extracts "isAbout" relationships linking report IDs
// to asset IDs.
func buildReportAssetMap(rels *ArfRelationships) map[string][]string {
	result := make(map[string][]string)
	for _, rel := range rels.Relations {
		if strings.Contains(rel.Type, "isAbout") {
			result[rel.Subject] = append(result[rel.Subject], rel.Refs...)
		}
	}
	return result
}

// enrichTargetWithAsset adds ARF asset metadata (FQDN, hostname, MAC, IP)
// to an HDF Target.
func enrichTargetWithAsset(target *hdf.Component, asset *ArfAsset) {
	cd := &asset.ComputingDevice

	if cd.FQDN != "" {
		target.FQDN = hdfutil.Ptr(cd.FQDN)
	}

	// Extract first non-loopback MAC address
	for _, conn := range cd.Connections.Connections {
		mac := conn.MACAddress
		if mac != "" && mac != "00:00:00:00:00:00" {
			target.MACAddress = hdfutil.Ptr(mac)
			break
		}
	}

	// If target has no IP yet, try ARF asset connections
	if target.IPAddress == nil {
		for _, conn := range cd.Connections.Connections {
			if conn.IPAddress.IPv4 != "" {
				target.IPAddress = hdfutil.Ptr(conn.IPAddress.IPv4)
				break
			}
			if conn.IPAddress.IPv6 != "" {
				target.IPAddress = hdfutil.Ptr(conn.IPAddress.IPv6)
				break
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Shared helpers (used by both Benchmark and ARF paths)
// ---------------------------------------------------------------------------

// buildRuleMap builds a lookup from rule ID to Rule definition, checking
// both Group/Rule and top-level Rules.
func buildRuleMap(benchmark *Benchmark) map[string]*Rule {
	ruleMap := make(map[string]*Rule)
	for _, gr := range flattenGroups(benchmark.Groups) {
		ruleMap[gr.rule.ID] = gr.rule
	}
	for i := range benchmark.Rules {
		rule := &benchmark.Rules[i]
		if rule.ID != "" {
			ruleMap[rule.ID] = rule
		}
	}
	return ruleMap
}

// buildGroupMap builds a lookup from rule ID to the Group that contains it, at
// any nesting depth. Top-level Benchmark rules have no Group and are absent from
// the map, so the results path emits gid/gtitle only for grouped rules — the
// same source-fidelity the baseline path already honors.
func buildGroupMap(benchmark *Benchmark) map[string]*Group {
	groupMap := make(map[string]*Group)
	for _, gr := range flattenGroups(benchmark.Groups) {
		groupMap[gr.rule.ID] = gr.group
	}
	return groupMap
}

// parseCPEVersion extracts the scanner version from an XCCDF TestResult
// @test-system value. Scanners populate it with a CPE 2.2 URI naming the tool
// that ran the benchmark, e.g. "cpe:/a:redhat:openscap:1.3.5" or
// "cpe:/a:spawar:scc:5.4.2", where the colon-separated fields after "cpe:/" are
// part, vendor, product, version. Returns the version field, or "" for a
// non-CPE or version-less value so tool.version stays unset rather than
// fabricated.
func parseCPEVersion(testSystem string) string {
	const prefix = "cpe:/"
	if !strings.HasPrefix(testSystem, prefix) {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(testSystem, prefix), ":")
	if len(parts) >= 4 {
		return parts[3]
	}
	return ""
}

// calculateTiming computes the start time and duration in seconds from the
// TestResult start-time and end-time attributes.
func calculateTiming(tr *TestResult) (time.Time, float64) {
	startTime := hdfutil.ParseTimestamp(tr.StartTime)
	endTime := hdfutil.ParseTimestamp(tr.EndTime)

	if startTime.IsZero() {
		startTime = time.Now().UTC()
	}

	var duration float64
	if !endTime.IsZero() && !startTime.IsZero() {
		duration = endTime.Sub(startTime).Seconds()
		if duration < 0 {
			duration = 0
		}
	}

	return startTime, duration
}

// convertRuleResult converts a single XCCDF rule-result into an HDF
// EvaluatedRequirement, enriching it with the Rule definition if available.
func convertRuleResult(rr *RuleResult, rule *Rule, group *Group, fallback time.Time) hdf.EvaluatedRequirement {
	id := determineID(rr, rule)
	title := determineTitle(rr, rule)
	impact := determineImpact(rr, rule)
	descriptions := buildDescriptions(rule)
	tags := buildTags(rr, rule, group)
	results := []hdf.RequirementResult{buildResult(rr, fallback)}

	req := hdf.EvaluatedRequirement{
		ID:           id,
		Title:        hdfutil.Ptr(title),
		Descriptions: descriptions,
		Impact:       impact,
		Severity:     determineSeverity(rr, rule),
		Tags:         tags,
		Results:      results,
		ControlType:  shared.DeriveControlTypeFromTags(shared.NISTTagsFromMap(tags)),
	}

	if rule != nil {
		if code := buildCheckCode(selectCheck(rule.Checks)); code != "" {
			req.Code = &code
		}
		if refs := buildRefs(rule.References); len(refs) > 0 {
			req.Refs = refs
		}
	}

	return req
}

// determineID returns the requirement ID. Prefers the Rule ID extracted
// as a vulnerability ID (e.g. "SV-254238" from "SV-254238r991589_rule"),
// falling back to the rule-result idref.
func determineID(rr *RuleResult, rule *Rule) string {
	if rule != nil && rule.ID != "" {
		return extractRuleID(rule.ID)
	}
	return rr.IDRef
}

// determineTitle returns the human-readable title from the Rule definition,
// or the idref if no Rule is available.
func determineTitle(rr *RuleResult, rule *Rule) string {
	if rule != nil && rule.Title != "" {
		return rule.Title
	}
	return rr.IDRef
}

// determineImpact maps the severity to a numeric impact. The rule-result
// severity is preferred, then the Rule severity. The disposition of a rule that
// was not applicable, not selected or purely informational is carried by its
// result STATUS; impact stays the severity the benchmark assigned, because a
// deselected high-severity rule is still a high-severity rule that simply was
// not evaluated.
func determineImpact(rr *RuleResult, rule *Rule) float64 {
	severity := strings.ToLower(rr.Severity)
	if severity == "" && rule != nil {
		severity = strings.ToLower(rule.Severity)
	}
	return hdfutil.SeverityToImpact(severity, 0.5)
}

// determineSeverity maps the XCCDF severity to an HDF severity enum, mirroring
// determineImpact's precedence: the rule-result @severity first, then the Rule
// definition's severity. Returns nil when neither carries a mappable severity
// (empty or "unknown"), so the field is omitted rather than fabricated — the
// same behavior as the baseline path's xccdfSeverityToHDF.
func determineSeverity(rr *RuleResult, rule *Rule) *hdf.Severity {
	severity := rr.Severity
	if severity == "" && rule != nil {
		severity = rule.Severity
	}
	return xccdfSeverityToHDF(severity)
}

// buildDescriptions creates HDF Description entries from the Rule definition.
func buildDescriptions(rule *Rule) []hdf.Description {
	var descriptions []hdf.Description

	if rule != nil && rule.Description != "" {
		descText := extractVulnDiscussion(string(rule.Description))
		descriptions = append(descriptions, hdf.Description{
			Label: "default",
			Data:  hdfutil.StripHTMLTags(descText),
		})
	} else {
		descriptions = append(descriptions, hdf.Description{
			Label: "default",
			Data:  "",
		})
	}

	if rule == nil {
		return descriptions
	}

	if data := checkDescriptionData(selectCheck(rule.Checks)); data != "" {
		descriptions = append(descriptions, hdf.Description{
			Label: "check",
			Data:  data,
		})
	}

	if fix := rule.Fixtext.Text(); fix != "" {
		descriptions = append(descriptions, hdf.Description{
			Label: "fix",
			Data:  hdfutil.StripHTMLTags(fix),
		})
	}

	if strings.TrimSpace(string(rule.Rationale)) != "" {
		descriptions = append(descriptions, hdf.Description{
			Label: "rationale",
			Data:  hdfutil.StripHTMLTags(string(rule.Rationale)),
		})
	}

	if strings.TrimSpace(string(rule.Warning)) != "" {
		descriptions = append(descriptions, hdf.Description{
			Label: "warning",
			Data:  hdfutil.StripHTMLTags(string(rule.Warning)),
		})
	}

	return descriptions
}

// extractVulnDiscussion extracts the text content from a <VulnDiscussion>
// XML element embedded in the description string. Returns the full string
// if no VulnDiscussion element is found.
func extractVulnDiscussion(desc string) string {
	if vals := descriptionFieldValues(desc, "VulnDiscussion"); len(vals) > 0 {
		return vals[0]
	}
	return desc
}

// descriptionFieldValues is the raw text inside every <element>…</element>
// pair of a DISA description, in document order. It splits on the literal
// tags and never parses: 209 of the current library's descriptions are not
// well-formed XML, and DISA's own stylesheet string-splits the same way.
func descriptionFieldValues(desc, element string) []string {
	openTag, closeTag := "<"+element+">", "</"+element+">"
	var vals []string
	for rest := desc; ; {
		start := strings.Index(rest, openTag)
		if start == -1 {
			return vals
		}
		rest = rest[start+len(openTag):]
		end := strings.Index(rest, closeTag)
		if end == -1 {
			return vals
		}
		vals = append(vals, rest[:end])
		rest = rest[end+len(closeTag):]
	}
}

// buildTags constructs the tags map from the rule-result and rule definition.
// It carries CCI/NIST plus the STIG rule/group identifiers the results path
// formerly dropped: stig_id, cce, legacy_id, gid, gtitle. Each key is emitted
// only when the source actually populates it, so a rule with no CCE/legacy ident
// or no enclosing Group leaves those keys unset rather than fabricating one.
func buildTags(rr *RuleResult, rule *Rule, group *Group) map[string]interface{} {
	tags := make(map[string]interface{})

	var cciIDs, cceIDs, legacyIDs []string
	for _, ident := range collectIdents(rr, rule) {
		switch {
		case isCCIIdent(ident):
			cciIDs = append(cciIDs, ident.Value)
		case isCCEIdent(ident):
			cceIDs = append(cceIDs, ident.Value)
		case isLegacyIdent(ident):
			legacyIDs = append(legacyIDs, ident.Value)
		}
	}

	cciIDs = dedup(cciIDs)
	cceIDs = dedup(cceIDs)
	legacyIDs = dedup(legacyIDs)

	if len(cciIDs) > 0 {
		tags["cci"] = cciIDs
		tags["nist"] = cci.CCIToNIST(cciIDs)
	} else {
		tags["nist"] = []string{}
	}

	if stigID := ruleVersion(rr, rule); stigID != "" {
		tags["stig_id"] = stigID
	}
	// CCE is single-valued per STIG rule; emit the first (deduped) value.
	if len(cceIDs) > 0 {
		tags["cce"] = cceIDs[0]
	}
	if len(legacyIDs) > 0 {
		tags["legacy_id"] = legacyIDs
	}
	if group != nil {
		tags["gid"] = group.ID
		tags["gtitle"] = group.Title
	}

	return tags
}

// ruleVersion returns the STIG ID (e.g. "RHEL-07-010010"), preferring the
// rule-result @version (the value from the actual evaluation) and falling back
// to the Rule definition's <version>. Returns "" when neither carries one.
func ruleVersion(rr *RuleResult, rule *Rule) string {
	if rr != nil && rr.Version != "" {
		return rr.Version
	}
	if rule != nil {
		return rule.Version
	}
	return ""
}

// collectIdents gathers idents from both the rule-result and the rule
// definition. The rule-result idents take priority since they come from
// the actual evaluation.
func collectIdents(rr *RuleResult, rule *Rule) []Ident {
	var idents []Ident
	if rr != nil {
		idents = append(idents, rr.Idents...)
	}
	if rule != nil {
		idents = append(idents, rule.Idents...)
	}
	return idents
}

// isCCIIdent checks whether an Ident's system attribute indicates a CCI.
func isCCIIdent(ident Ident) bool {
	return strings.Contains(strings.ToLower(ident.System), "cci")
}

// isCCEIdent checks whether an Ident is a CCE (e.g. system "http://cce.mitre.org").
// "cce" is distinct from the CCI system ("cci"), so the two never collide.
func isCCEIdent(ident Ident) bool {
	return strings.Contains(strings.ToLower(ident.System), "cce")
}

// isLegacyIdent checks whether an Ident is a legacy DISA V-/SV- identifier
// (system "http://cyber.mil/legacy").
func isLegacyIdent(ident Ident) bool {
	return strings.Contains(strings.ToLower(ident.System), "legacy")
}

// dedup returns a deduplicated copy of a string slice, preserving order.
func dedup(items []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	return result
}

// buildResult converts a rule-result into an HDF RequirementResult. The
// per-rule @time is preferred; when absent it falls back to the TestResult
// start-time (already defaulted to conversion time when that too is missing),
// keeping parity with the TypeScript converter.
func buildResult(rr *RuleResult, fallback time.Time) hdf.RequirementResult {
	status := mapResultStatus(rr.Result)

	startTime := hdfutil.ParseTimestamp(rr.Time)
	if startTime.IsZero() {
		startTime = fallback
	}

	return hdf.RequirementResult{
		Status:    status,
		CodeDesc:  fmt.Sprintf("XCCDF rule %s", rr.IDRef),
		StartTime: startTime,
	}
}

// mapResultStatus maps an XCCDF result string to an HDF ResultStatus.
func mapResultStatus(result string) hdf.ResultStatus {
	normalized := strings.ToLower(strings.TrimSpace(result))
	if status, ok := resultStatusMapping[normalized]; ok {
		return status
	}
	return hdf.Error
}

// xccdfTargetName picks the most specific identifier available for a
// no-findings codeDesc: TestResult target, then benchmark title, then
// benchmark ID, then a generic fallback.
func xccdfTargetName(tr *TestResult, benchmarkTitle, benchmarkID string) string {
	if tr != nil {
		if t := strings.TrimSpace(tr.Target); t != "" {
			return t
		}
		if t := strings.TrimSpace(tr.Title); t != "" {
			return t
		}
	}
	if t := strings.TrimSpace(benchmarkTitle); t != "" {
		return t
	}
	if t := strings.TrimSpace(benchmarkID); t != "" {
		return t
	}
	return "the target"
}

// buildTarget constructs an HDF Target from the TestResult metadata.
func buildTarget(tr *TestResult) hdf.Component {
	target := hdf.Component{
		Name: tr.Target,
		Type: hdf.Host,
	}

	// Use the first target-address as the IP address
	if len(tr.TargetAddresses) > 0 {
		target.IPAddress = hdfutil.Ptr(tr.TargetAddresses[0])
	}

	return target
}
