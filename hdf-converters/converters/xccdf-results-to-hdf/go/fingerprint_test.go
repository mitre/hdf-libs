package xccdf

import (
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
	"github.com/mitre/hdf-libs/hdf-converters/v3/registry/fptest"
)

func TestXccdfFingerprint(t *testing.T) {
	fptest.RunFingerprintTests(t, fptest.FingerprintSpec{
		ID:          "xccdf-results-to-hdf",
		Label:       "XCCDF/ARF",
		Direction:   registry.DirectionIngest,
		InputFamily: registry.FamilyXML,
		OutputType:  registry.OutputResults,
		Source:      "xccdf",
		Positive: []fptest.DetectionCase{
			{
				Name: "detects Benchmark root at confidence 1.0",
				Input: `<?xml version="1.0"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_benchmark_1">
  <status>accepted</status>
  <Rule id="rule_1"><title>Test Rule</title></Rule>
</Benchmark>`,
				Confidence: 1.0,
			},
			{
				Name: "detects namespaced Benchmark at confidence 1.0",
				Input: `<?xml version="1.0"?>
<xccdf:Benchmark xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2" id="xccdf_benchmark_1">
  <xccdf:status>accepted</xccdf:status>
</xccdf:Benchmark>`,
				Confidence: 1.0,
			},
			{
				Name: "detects asset-report-collection root at confidence 1.0",
				Input: `<?xml version="1.0"?>
<asset-report-collection xmlns="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <report-requests/>
  <assets/>
  <reports/>
</asset-report-collection>`,
				Confidence: 1.0,
			},
			{
				Name: "detects namespaced asset-report-collection at confidence 1.0",
				Input: `<?xml version="1.0"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1">
  <arf:report-requests/>
</arf:asset-report-collection>`,
				Confidence: 1.0,
			},
			{
				Name:       "detects a Benchmark after a DOCTYPE whose subset holds ]> in a comment",
				Input:      `<!DOCTYPE Benchmark [<!-- ]> -->]><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"/>`,
				Confidence: 1.0,
			},
			{
				Name:       "detects a Benchmark after a DOCTYPE whose subset holds ]> in a quoted literal",
				Input:      `<!DOCTYPE Benchmark [<!ATTLIST Benchmark note CDATA "]>">]><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"/>`,
				Confidence: 1.0,
			},
			{
				Name:       "detects a root with a non-ASCII attribute name XML allows",
				Input:      "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \u00E9tat=\"x\"/>",
				Confidence: 1.0,
			},
			{
				Name:       "detects a root whose attribute name has a combining mark after its first letter",
				Input:      "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" e\u0301tat=\"x\"/>",
				Confidence: 1.0,
			},
			{
				Name:       "detects a root whose attribute name starts with a letter from a stepped range",
				Input:      "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \u0abdx=\"x\"/>",
				Confidence: 1.0,
			},
			{
				Name:       "detects a root whose attribute name continues with a mark from a stepped range",
				Input:      "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" e\u05c4x=\"x\"/>",
				Confidence: 1.0,
			},
		},
		Negative: []fptest.DetectionCase{
			{
				Name: "does not match different XML format",
				Input: `<?xml version="1.0"?>
<FVDL xmlns="xmlns.fortify.com/schema/fvdl" version="1.12">
  <Build/>
</FVDL>`,
			},
			{Name: "does not match non-string input", Input: map[string]any{"Benchmark": true}},
			{
				Name:  "does not match a Benchmark outside the XCCDF namespaces",
				Input: `<Benchmark xmlns="http://example.test/not-xccdf" id="b"/>`,
			},
			{Name: "does not match a Benchmark in no namespace", Input: `<Benchmark id="b"/>`},
			{
				Name:  "does not match a root whose attribute name is not an XML name",
				Input: `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" 1bad="x"/>`,
			},
			{
				Name:  "does not match a root whose attribute name starts with a character XML names exclude",
				Input: "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \u00D7bad=\"x\"/>",
			},
			{
				Name:  "does not match a root whose attribute name starts with a character Go's XML names exclude",
				Input: "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \u0370bad=\"x\"/>",
			},
			{
				Name:  "does not match a root whose attribute name starts with a zero-width non-joiner",
				Input: "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \u200Cbad=\"x\"/>",
			},
			{
				Name:  "does not match a root whose attribute name continues with a mark Go's XML names exclude",
				Input: "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" e\u0346x=\"x\"/>",
			},
			{
				Name:  "does not match a root whose attribute name starts outside the Basic Multilingual Plane",
				Input: "<Benchmark xmlns=\"http://checklists.nist.gov/xccdf/1.2\" \U00010000bad=\"x\"/>",
			},
			{
				Name:  "does not match a root start tag that is not well-formed",
				Input: `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" junk id="b"/>`,
			},
			{
				Name:  "does not match an asset-report-collection outside the ARF namespace",
				Input: `<asset-report-collection xmlns="http://example.test/not-arf"/>`,
			},
		},
	})
}
