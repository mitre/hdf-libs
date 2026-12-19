package xccdf

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

// The values an Identity carries. They are written to extensions.passthrough
// as documentShape, xccdfVersion and benchmarkFamily.
const (
	ShapeBenchmark = "benchmark"
	ShapeResults   = "results"
	ShapeARF       = "arf"

	FamilyDISA    = "disa-stig"
	FamilyCIS     = "cis"
	FamilySSG     = "ssg"
	FamilyUnknown = "unknown"
)

// errBenchmarkHasNoResults is the results entry points' answer to a benchmark.
const errBenchmarkHasNoResults = "input has no TestResult elements — this is a benchmark. Use 'xccdf-benchmark' or 'xccdf' instead"

// errNotXccdf is returned for a document whose root is neither an XCCDF
// Benchmark nor an ARF asset-report-collection.
var errNotXccdf = errors.New("input is not an XCCDF or ARF document")

// The XCCDF 1.1.4 schema imports this CIS-hosted namespace for its own
// platform-definitions element, so any publisher's 1.1 document may use it.
const xccdf11PlatformNS = "http://www.cisecurity.org/xccdf/platform/0.2.3"

// Identity is what decides how an XCCDF document is read: its shape, its
// XCCDF version and the benchmark family that published it.
type Identity struct {
	Shape   string
	Version string
	Family  string
}

// extensions returns the document's extensions with the identity added to ext
// under the three passthrough keys; ext may be nil.
func (id Identity) extensions(ext map[string]any) *hdf.Extensions {
	if ext == nil {
		ext = map[string]any{}
	}
	ext["documentShape"] = id.Shape
	ext["xccdfVersion"] = id.Version
	ext["benchmarkFamily"] = id.Family
	return &hdf.Extensions{Passthrough: ext}
}

// familySignals are the facts the family rules read, gathered in one pass.
type familySignals struct {
	benchmarkID  string
	releaseInfo  bool
	vulnInRule   bool
	cisNamespace bool
	ssgUpdate    bool
}

// family applies the rules in their signed-off order. A document that
// satisfies more than one family's rule is an error, never a guess.
func (s familySignals) family() (string, error) {
	var matched []string
	if s.releaseInfo && s.vulnInRule {
		matched = append(matched, FamilyDISA)
	}
	if strings.HasPrefix(s.benchmarkID, "xccdf_org.cisecurity.benchmarks_") ||
		strings.HasPrefix(s.benchmarkID, "cis_") || s.cisNamespace {
		matched = append(matched, FamilyCIS)
	}
	if strings.HasPrefix(s.benchmarkID, "xccdf_org.ssgproject.content_") || s.ssgUpdate {
		matched = append(matched, FamilySSG)
	}
	switch len(matched) {
	case 0:
		return FamilyUnknown, nil
	case 1:
		return matched[0], nil
	}
	return "", fmt.Errorf("XCCDF document matches more than one benchmark family: %s", strings.Join(matched, ", "))
}

func xccdfVersionOf(ns string) string {
	switch ns {
	case xccdf11NS:
		return "1.1"
	case xccdf12NS:
		return "1.2"
	}
	return ""
}

// isCISNamespace reports a namespace CIS defines for its own benchmarks.
func isCISNamespace(ns string) bool {
	if ns == "" || ns == xccdf11PlatformNS {
		return false
	}
	u, err := url.Parse(ns)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "cisecurity.org" || strings.HasSuffix(host, ".cisecurity.org")
}

func attrValue(se xml.StartElement, local string) string {
	for _, a := range se.Attr {
		if a.Name.Space == "" && a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// usesCISNamespace reports an element or one of its attributes in a CIS
// namespace. A namespace declaration alone is not a use.
func usesCISNamespace(se xml.StartElement) bool {
	if isCISNamespace(se.Name.Space) {
		return true
	}
	for _, a := range se.Attr {
		if a.Name.Space != "xmlns" && a.Name.Local != "xmlns" && isCISNamespace(a.Name.Space) {
			return true
		}
	}
	return false
}

// identifyScan is the state of the single pass over the document.
type identifyScan struct {
	signals        familySignals
	depth          int
	benchmarkNS    string
	benchmarkDepth int // 0 until the Benchmark element is entered
	testResultNS   string
	childResult    bool
	rules          []bool // one per open element: is it a Rule of the Benchmark
	descDepth      int
	desc           strings.Builder
}

// isComplianceAsCodeURL reports a URL on github.com under the ComplianceAsCode
// organisation, the form SCAP Security Guide writes in version/@update.
func isComplianceAsCodeURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Hostname(), "github.com") {
		return false
	}
	return u.Path == "/ComplianceAsCode" || strings.HasPrefix(u.Path, "/ComplianceAsCode/")
}

func (s *identifyScan) inBenchmark() bool { return s.benchmarkDepth > 0 }

func (s *identifyScan) start(se xml.StartElement) {
	s.depth++
	parentIsRule := len(s.rules) > 0 && s.rules[len(s.rules)-1]
	s.rules = append(s.rules, s.inBenchmark() && se.Name.Space == s.benchmarkNS && se.Name.Local == "Rule")
	if isXccdfNS(se.Name.Space) && se.Name.Local == "TestResult" && s.testResultNS == "" {
		s.testResultNS = se.Name.Space
	}
	if !s.inBenchmark() {
		if se.Name.Local == "Benchmark" && isXccdfNS(se.Name.Space) && s.benchmarkNS == "" {
			s.benchmarkNS, s.benchmarkDepth = se.Name.Space, s.depth
			s.signals.benchmarkID = attrValue(se, "id")
		}
		return
	}
	if usesCISNamespace(se) {
		s.signals.cisNamespace = true
	}
	if s.descDepth > 0 && se.Name.Local == "VulnDiscussion" {
		s.signals.vulnInRule = true
	}
	if se.Name.Space != s.benchmarkNS {
		return
	}
	s.startXccdf(se, parentIsRule)
}

// startXccdf handles an element of the Benchmark's own namespace.
func (s *identifyScan) startXccdf(se xml.StartElement, parentIsRule bool) {
	child := s.depth == s.benchmarkDepth+1
	switch {
	case child && se.Name.Local == "TestResult":
		s.childResult = true
	case child && se.Name.Local == "plain-text" && attrValue(se, "id") == "release-info":
		s.signals.releaseInfo = true
	case child && se.Name.Local == "version":
		if isComplianceAsCodeURL(attrValue(se, "update")) {
			s.signals.ssgUpdate = true
		}
	case se.Name.Local == "description" && parentIsRule && s.descDepth == 0:
		s.descDepth = s.depth
		s.desc.Reset()
	}
}

func (s *identifyScan) text(data xml.CharData) {
	if s.descDepth > 0 && !s.signals.vulnInRule {
		s.desc.Write(data)
	}
}

func (s *identifyScan) end() {
	switch s.depth {
	case s.descDepth:
		if strings.Contains(s.desc.String(), "<VulnDiscussion>") {
			s.signals.vulnInRule = true
		}
		s.descDepth = 0
	case s.benchmarkDepth:
		s.benchmarkDepth = 0
	}
	s.rules = s.rules[:len(s.rules)-1]
	s.depth--
}

// isXccdfRoot reports whether a root element names a document this converter
// reads: an XCCDF Benchmark or an ARF asset-report-collection.
func isXccdfRoot(local, space string) bool {
	return (local == "Benchmark" && isXccdfNS(space)) || (local == "asset-report-collection" && space == arfNS)
}

// Identify reads a document's shape, XCCDF version and benchmark family in one
// pass, without converting it. Every entry point decides those three here.
func Identify(input []byte) (Identity, error) {
	rootLocal, rootSpace, err := parseRoot(input)
	if err != nil {
		return Identity{}, err
	}
	if !isXccdfRoot(rootLocal, rootSpace) {
		return Identity{}, errNotXccdf
	}

	scan := identifyScan{}
	decoder := xml.NewDecoder(bytes.NewReader(input))
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Identity{}, fmt.Errorf("failed to parse XCCDF XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			scan.start(t)
		case xml.CharData:
			scan.text(t)
		case xml.EndElement:
			scan.end()
		}
	}

	family, err := scan.signals.family()
	if err != nil {
		return Identity{}, err
	}
	id := Identity{Shape: ShapeBenchmark, Family: family, Version: xccdfVersionOf(scan.benchmarkNS)}
	switch {
	case rootLocal != "Benchmark":
		id.Shape = ShapeARF
		if id.Version == "" {
			id.Version = xccdfVersionOf(scan.testResultNS)
		}
	case scan.childResult:
		id.Shape = ShapeResults
	}
	return id, nil
}
