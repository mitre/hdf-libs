import { runFingerprintTests } from '../../../shared/typescript/fptest.js';
import { register, xccdfFingerprint } from './fingerprint.js';

runFingerprintTests({
  id: 'xccdf-results-to-hdf',
  label: 'XCCDF/ARF',
  direction: 'ingest',
  inputFamily: 'xml',
  outputType: 'results',
  source: 'xccdf',
  fingerprint: xccdfFingerprint,
  register,
  positive: [
    {
      name: 'detects XCCDF Benchmark XML at confidence 1.0',
      input: '<?xml version="1.0"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.1" id="xccdf_test"><title>Test Benchmark</title></Benchmark>',
      confidence: 1.0,
    },
    {
      name: 'detects ARF asset-report-collection XML at confidence 1.0',
      input: '<?xml version="1.0"?><asset-report-collection xmlns="http://scap.nist.gov/schema/asset-reporting-format/1.1"><report-requests/></asset-report-collection>',
      confidence: 1.0,
    },
    {
      name: 'detects XCCDF with namespace prefix (xccdf:Benchmark)',
      input: '<?xml version="1.0"?><xccdf:Benchmark xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2" id="test"><xccdf:title>Test</xccdf:title></xccdf:Benchmark>',
      confidence: 1.0,
    },
    {
      name: 'detects a Benchmark after a DOCTYPE whose subset holds ]> in a comment',
      input: '<!DOCTYPE Benchmark [<!-- ]> -->]><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"/>',
      confidence: 1.0,
    },
    {
      name: 'detects a Benchmark after a DOCTYPE whose subset holds ]> in a quoted literal',
      input: '<!DOCTYPE Benchmark [<!ATTLIST Benchmark note CDATA "]>">]><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="b"/>',
      confidence: 1.0,
    },
    {
      name: 'detects a root with a non-ASCII attribute name XML allows',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u00E9tat="x"/>',
      confidence: 1.0,
    },
    {
      name: 'detects a root whose attribute name has a combining mark after its first letter',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" e\u0301tat="x"/>',
      confidence: 1.0,
    },
    {
      name: 'detects a root whose attribute name starts with a letter from a stepped range',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u0abdx="x"/>',
      confidence: 1.0,
    },
    {
      name: 'detects a root whose attribute name continues with a mark from a stepped range',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" e\u05c4x="x"/>',
      confidence: 1.0,
    },
  ],
  negative: [
    { name: 'does not match XML with wrong root element', input: '<?xml version="1.0"?><testsuites><testsuite/></testsuites>', confidence: 0 },
    { name: 'does not match JSON input', input: JSON.stringify({ version: '2.1.0', runs: [] }), confidence: 0 },
    { name: 'does not match empty input', input: '', confidence: 0 },
    {
      name: 'does not match a Benchmark outside the XCCDF namespaces',
      input: '<Benchmark xmlns="http://example.test/not-xccdf" id="b"/>',
      confidence: 0,
    },
    { name: 'does not match a Benchmark in no namespace', input: '<Benchmark id="b"/>', confidence: 0 },
    {
      name: 'does not match a root whose attribute name is not an XML name',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" 1bad="x"/>',
      confidence: 0,
    },
    {
      name: 'does not match a root whose attribute name starts with a character XML names exclude',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u00D7bad="x"/>',
      confidence: 0,
    },
    {
      name: "does not match a root whose attribute name starts with a character Go's XML names exclude",
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u0370bad="x"/>',
      confidence: 0,
    },
    {
      name: 'does not match a root whose attribute name starts with a zero-width non-joiner',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u200Cbad="x"/>',
      confidence: 0,
    },
    {
      name: "does not match a root whose attribute name continues with a mark Go's XML names exclude",
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" e\u0346x="x"/>',
      confidence: 0,
    },
    {
      name: 'does not match a root whose attribute name starts outside the Basic Multilingual Plane',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" \u{10000}bad="x"/>',
      confidence: 0,
    },
    {
      name: 'does not match a root start tag that is not well-formed',
      input: '<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" junk id="b"/>',
      confidence: 0,
    },
    {
      name: 'does not match an asset-report-collection outside the ARF namespace',
      input: '<asset-report-collection xmlns="http://example.test/not-arf"/>',
      confidence: 0,
    },
  ],
});
