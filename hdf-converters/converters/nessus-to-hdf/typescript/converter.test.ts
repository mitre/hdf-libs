import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import { convertNessusToHdf } from './index.js';
import { TargetType } from '@mitre/hdf-schema';
import { assertRequirementCount, countXmlElements } from '../../../shared/typescript/anchor.js';
import { expectValidResults } from '../../../test/helpers/expectValidHdf.js';
import { serializeHdf } from '../../../shared/typescript/converterutil.js';
import { nessusScan, namedItem, el } from '../../../test/helpers/nessusInput.js';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures');

// Helper to find a requirement across all baselines
function findReqAcrossBaselines(result: Awaited<ReturnType<typeof convertNessusToHdf>>, id: string) {
  for (const baseline of result.baselines) {
    const req = baseline.requirements.find(r => r.id === id);
    if (req) return req;
  }
  return undefined;
}

describe('Nessus to HDF Converter', async () => {
  // Ground-truth anchor (input-derived count; see shared/typescript/anchor.ts).
  // Golden parity proves Go and TS agree, not that either is correct. Nessus
  // emits one requirement per <ReportItem>; assert that count derived
  // INDEPENDENTLY from the source, catching a silent under-extraction even when
  // both languages agree.
  it('emits one requirement per <ReportItem> (sample.nessus)', async () => {
    const input = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
    const result = await convertNessusToHdf(input);
    assertRequirementCount(
      result,
      countXmlElements(input, 'ReportItem'),
      'sample.nessus: one requirement per <ReportItem>',
    );
  });

  describe('convertNessusToHdf', async () => {
    it('should convert real Nessus scan to HDF format', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      expectValidResults(result);

      // Should return valid HDF Results
      expect(result).toBeDefined();
      expect(result.baselines).toBeDefined();
      expect(result.statistics).toBeDefined();
      expect(result.components).toBeDefined();
      expect(result.tool?.name).toBe('Nessus');
      expect(result.tool?.version).toBeUndefined();
      expect(result.tool?.format).toBeUndefined();
    });

    it('should create one baseline per report with correct metadata', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result.baselines).toHaveLength(3); // one per scanned host
      const baseline = result.baselines[0];

      expect(baseline.name).toBe('Nessus Basic Network Scan');
      expect(baseline.title).toBe('Nessus Basic Network Scan');
      expect(baseline.status).toBe('loaded');
    });

    it('should convert ReportItems to requirements', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      // Real scan has many requirements across 3 baselines (one per host)
      const totalReqs = result.baselines.reduce((sum, b) => sum + b.requirements.length, 0);
      expect(totalReqs).toBeGreaterThan(10);
    });

    it('should map Nessus fields to HDF requirement fields correctly', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      // Find SSL Certificate Cannot Be Trusted (plugin 51192, severity 2)
      const req = findReqAcrossBaselines(result, '51192');
      expect(req).toBeDefined();

      // Check title mapping (pluginName)
      expect(req!.title).toBe('SSL Certificate Cannot Be Trusted');

      // Check descriptions array has default description
      expect(req!.descriptions).toBeDefined();
      expect(req!.descriptions.length).toBeGreaterThan(0);
      const defaultDesc = req!.descriptions.find(d => d.label === 'default');
      expect(defaultDesc).toBeDefined();
      expect(defaultDesc?.data).toContain('Plugin Family: General');
      expect(defaultDesc?.data).toContain('Port: 8834');
      expect(defaultDesc?.data).toContain('Protocol: tcp');

      // Check fix description
      const fixDesc = req!.descriptions.find(d => d.label === 'fix');
      expect(fixDesc).toBeDefined();
      expect(fixDesc?.data).toContain('proper SSL certificate');
    });

    it('should map Nessus severity to HDF impact', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      // Severity 2 (Medium) should map to 0.5
      const req2 = findReqAcrossBaselines(result, '51192');
      expect(req2?.impact).toBe(0.5);

      // Severity 3 (High) should map to 0.7
      const req3 = findReqAcrossBaselines(result, '154345');
      expect(req3?.impact).toBe(0.7);
    });

    // Go parity: calculateImpact routes severity through the shared standard
    // map after the numeric/CAT aliases (hdfutil.SeverityToImpactWithAliases),
    // so a word severity like "medium" maps to 0.5 rather than the 0.0 default.
    it('should map a word severity through the shared standard map (Go parity)', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test Policy</policyName></Policy>
  <Report name="Word Severity Scan">
    <ReportHost name="host1">
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="medium" pluginID="99999" pluginName="Word Severity Plugin" pluginFamily="Misc">
        <description>plugin with a word severity</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      expect(findReqAcrossBaselines(result, '99999')?.impact).toBe(0.5);
    });

    it('should map Nessus plugin family to NIST tags using hdf-mappings', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '51192');

      // Should have tags object with nist array
      expect(req?.tags).toBeDefined();
      expect(req?.tags.nist).toBeDefined();
      expect(Array.isArray(req?.tags.nist)).toBe(true);
    });

    it('should include additional Nessus tags in requirement tags', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      // Use plugin 51192 (SSL Certificate Cannot Be Trusted)
      const req = findReqAcrossBaselines(result, '51192');

      expect(req?.tags.rid).toBe('51192');
      expect(req?.tags.risk_factor).toBe('Medium');
      expect(req?.tags.plugin_type).toBe('remote');
      expect(req?.tags.plugin_publication_date).toBe('2010/12/15');
      expect(req?.tags.fname).toBe('ssl_signed_certificate.nasl');
      expect(req?.tags.cvss_base_score).toBe('6.4');
    });

    it('preserves ACAS / Tenable.sc-shape fields (cvss3, IAVM xref, stig_severity)', async () => {
      // ACAS emits the same NessusClientData_v2 schema as standalone Nessus and
      // differs only by which optional fields are populated, so sample.nessus (a
      // real scan carrying them) is the standing ACAS regression guard. Plugin
      // 156888 (Oracle Java Jan-2022 CPU) has a CVSS v3 base score, an IAVA xref,
      // and a STIG CAT together. cvss3 is promoted to a tag + cvss[] entry; the
      // IAVM xref and stig_severity are preserved in the raw code blob (promoting
      // those two to first-class tags is tracked as separate follow-up work).
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '156888');

      expect(req?.tags.cvss3_base_score).toBe('5.3');
      expect(req?.cvss?.length).toBeGreaterThan(0);
      expect(req?.code).toContain('"stig_severity": "I"');
      expect(req?.code).toContain('IAVA:2022-A-0031');
    });

    it('should split whitespace-separated see_also URLs into one ref per URL', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      // Plugin 51192's see_also is "https://www.itu.int/rec/T-REC-X.509/en\nhttps://en.wikipedia.org/wiki/X.509"
      const req = findReqAcrossBaselines(result, '51192');

      expect(req?.refs).toBeDefined();
      expect(req?.refs?.length).toBe(2);
      const urls = req?.refs?.map(r => r.url) ?? [];
      expect(urls).toContain('https://www.itu.int/rec/T-REC-X.509/en');
      expect(urls).toContain('https://en.wikipedia.org/wiki/X.509');
      // Every emitted URL must be a single standalone URI (no embedded whitespace).
      urls.forEach(u => expect(u).toMatch(/^\S+$/));
    });

    it('should create requirement results with proper status mapping', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      // Use plugin 51192 (medium severity, non-compliance)
      const req = findReqAcrossBaselines(result, '51192');

      // Should have at least one result
      expect(req?.results).toBeDefined();
      expect(req!.results.length).toBeGreaterThan(0);

      const testResult = req!.results[0];

      // No compliance-result field means failed status
      expect(testResult.status).toBe('failed');

      // Should have code_desc
      expect(testResult.codeDesc).toBeDefined();
      expect(typeof testResult.codeDesc).toBe('string');

      // Should have message from plugin_output
      expect(testResult.message).toBeDefined();
      expect(testResult.message).toContain('certificate');

      // Should have start_time from HostProperties HOST_START tag
      expect(testResult.startTime).toBeDefined();
    });

    it('should include code as JSON stringified ReportItem', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '51192');

      expect(req?.code).toBeDefined();
      expect(typeof req?.code).toBe('string');

      // Should be valid JSON
      const parsedCode = JSON.parse(req!.code!);
      expect(parsedCode.pluginID).toBe('51192');
      expect(parsedCode.pluginName).toBe('SSL Certificate Cannot Be Trusted');
    });

    it('should create targets from ReportHosts', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result.components).toBeDefined();
      expect(result.components?.length).toBe(3);

      // Find the first host (10.0.0.3)
      const target = result.components!.find(t => t.name === '10.0.0.3');
      expect(target).toBeDefined();
      expect(target?.type).toBe(TargetType.Host);
      expect(target?.osName).toContain('Ubuntu');
      expect(target?.ipAddress).toBe('10.0.0.3');
      // The short hostname HostProperty is carried into the dedicated field.
      expect(target?.hostname).toBe('s');
      expect(target?.fqdn).toBe('DESKTOP-TEST001.localdomain');
    });

    it('leaves optional identity fields undefined when the host carries no properties', async () => {
      const nessusXml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Bare</policyName></Policy>
  <Report name="Bare" xmlns:cm="http://www.nessus.org/cm">
    <ReportHost name="bare-target">
      <HostProperties></HostProperties>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(nessusXml);
      const target = result.components!.find(t => t.name === 'bare-target');
      expect(target).toBeDefined();
      expect(target?.type).toBe(TargetType.Host);
      expect(target?.hostname).toBeUndefined();
      expect(target?.fqdn).toBeUndefined();
      expect(target?.ipAddress).toBeUndefined();
      expect(target?.osName).toBeUndefined();
      expect(target?.osVersion).toBeUndefined();
      expect(target?.macAddress).toBeUndefined();
    });

    it('should set generator metadata', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result.generator).toBeDefined();
      expect(result.generator?.name).toBe('nessus-to-hdf');
      expect(result.generator?.version).toBeDefined();
    });

    it('should calculate statistics', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result.statistics).toBeDefined();
      expect(result.statistics.duration).toBeGreaterThan(0);
    });

    it('should filter out empty refs', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'sample.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      // All refs should have url defined across all baselines
      for (const baseline of result.baselines) {
        baseline.requirements.forEach(req => {
          req.refs?.forEach(ref => {
            expect(ref.url).toBeDefined();
            expect(ref.url).not.toBe('');
          });
        });
      }
    });

    it('should synthesize a passed placeholder for a host with zero ReportItems', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'empty-host.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result.baselines).toHaveLength(1);
      const baseline = result.baselines[0];
      expect(baseline.requirements).toHaveLength(1);

      const req = baseline.requirements[0];
      expect(req.id).toBe('nessus-no-findings');
      expect(req.results[0].status).toBe('passed');
      expect(req.results[0].codeDesc).toContain('Nessus');
      expect(req.results[0].codeDesc).toContain('scanned');
      expect(req.results[0].codeDesc).toContain('cleanhost.example.com');
      expect(req.results[0].codeDesc).toContain('findings');
    });

    it('should populate epss and cwe from an EPSS-enriched ReportItem', async () => {
      // The static sample.nessus predates Nessus' EPSS output, so buildEpss is
      // never exercised by it. This inline NessusClientData_v2 carries the real
      // <epss_score>/<epss_percentile>/<cwe> element shape Nessus emits.
      const enriched = `<?xml version="1.0" ?>
<NessusClientData_v2>
  <Policy>
    <policyName>Enriched Scan</policyName>
  </Policy>
  <Report name="Enriched Scan">
    <ReportHost name="host-epss">
      <HostProperties>
        <tag name="HOST_START">Tue Mar 22 14:54:47 2022</tag>
        <tag name="host-ip">10.0.0.5</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="4" pluginID="999001" pluginName="Log4Shell" pluginFamily="Misc.">
        <cve>CVE-2021-44228</cve>
        <cvss_score_source>CVE-2021-44228</cvss_score_source>
        <cvss3_base_score>10.0</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</cvss3_vector>
        <cwe>CWE-502</cwe>
        <cwe>917</cwe>
        <epss_score>0.97431</epss_score>
        <epss_percentile>0.99962</epss_percentile>
        <description>Remote code execution via JNDI lookup.</description>
        <solution>Upgrade to a fixed release.</solution>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(enriched);
      const req = findReqAcrossBaselines(result, '999001');
      expect(req).toBeDefined();

      // epss — score, percentile, and date derived from HOST_START.
      expect(req?.epss?.score).toBeCloseTo(0.97431, 5);
      expect(req?.epss?.percentile).toBeCloseTo(0.99962, 5);
      expect(req?.epss?.date).toBe('2022-03-22');
      // cwe — CWE-prefixed and bare-numeric forms both normalize to CWE-N.
      expect(req?.cwe).toContain('CWE-502');
      expect(req?.cwe).toContain('CWE-917');
      // cvss
      expect(req?.cvss?.[0].baseScore).toBe(10.0);
    });
  });

  describe('Compliance Scan Conversion', async () => {
    it('should convert compliance scan to HDF format', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      expect(result).toBeDefined();
      expect(result.baselines).toBeDefined();
      expect(result.baselines).toHaveLength(1);
    });

    it('should extract ID from compliance-reference Vuln-ID field', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      // Should extract Vuln-ID from compliance-reference
      expect(req.id).toBe('V-71849');
    });

    it('should use compliance-check-name for title', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      expect(req.title).toContain('RHEL-07-010010');
      expect(req.title).toContain('Standard Mandatory DoD Notice');
    });

    it('should use compliance-info for default description', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      const defaultDesc = req.descriptions.find(d => d.label === 'default');
      expect(defaultDesc?.data).toContain('standardized and approved use notification');
    });

    it('should use compliance-solution for fix description', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      const fixDesc = req.descriptions.find(d => d.label === 'fix');
      expect(fixDesc?.data).toContain('Configure the operating system');
      expect(fixDesc?.data).toContain('dconf');
    });

    it('should map CAT levels to impact scores', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      // CAT I (High) = 0.7
      const catI = result.baselines[0].requirements.find(r => r.id === 'V-71971');
      expect(catI?.impact).toBe(0.7);

      // CAT II (Medium) = 0.5
      const catII = result.baselines[0].requirements.find(r => r.id === 'V-71849');
      expect(catII?.impact).toBe(0.5);

      // CAT III (Low) = 0.3
      const catIII = result.baselines[0].requirements.find(r => r.id === 'V-72083');
      expect(catIII?.impact).toBe(0.3);
    });

    it('should extract CCI from compliance-reference', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      expect(req.tags.cci).toBeDefined();
      expect(req.tags.cci).toContain('CCI-000366');
    });

    it('should map CCI to NIST controls using hdf-mappings', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      // CCI-000366 should map to NIST controls
      expect(req.tags.nist).toBeDefined();
      expect(Array.isArray(req.tags.nist)).toBe(true);
      expect(req.tags.nist.length).toBeGreaterThan(0);
      // CCI-000366 maps to CM-6 controls
      expect(req.tags.nist).toContain('CM-6 b');
    });

    it('should deduplicate NIST controls when mapping from CCI', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      // Verify no duplicates exist
      const nistTags = req.tags.nist;
      const uniqueNist = [...new Set(nistTags)];
      expect(nistTags.length).toBe(uniqueNist.length);
    });

    it('should extract STIG ID from compliance-reference', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      expect(req.tags.stig_id).toBe('RHEL-07-010010');
    });

    it('should extract Rule-ID as rid from compliance-reference', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      expect(req.tags.rid).toBe('SV-86473r2_rule');
    });

    it('should map compliance-result to HDF status', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);

      // PASSED -> passed
      const passed = result.baselines[0].requirements.find(r => r.id === 'V-72083');
      expect(passed?.results[0].status).toBe('passed');

      // FAILED -> failed
      const failed = result.baselines[0].requirements.find(r => r.id === 'V-71849');
      expect(failed?.results[0].status).toBe('failed');

      // WARNING -> notApplicable
      const warning = result.baselines[0].requirements.find(r => r.id === 'V-72095');
      expect(warning?.results[0].status).toBe('notApplicable');

      // ERROR -> error
      const error = result.baselines[0].requirements.find(r => r.id === 'V-72229');
      expect(error?.results[0].status).toBe('error');
    });

    it('should use compliance-actual-value for result message', async () => {
      const nessusXml = readFileSync(
        join(FIXTURES_DIR, 'input', 'compliance.nessus'),
        'utf-8'
      );

      const result = await convertNessusToHdf(nessusXml);
      const req = result.baselines[0].requirements[0];

      expect(req.results[0].message).toContain('banner-message-enable : not set');
    });
  });

  describe('Edge Cases', async () => {
    it('should handle missing optional fields gracefully', async () => {
      const minimalXml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="0" pluginID="1" pluginName="Test" pluginFamily="Test">
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(minimalXml);
      expect(result).toBeDefined();
      expect(result.baselines[0].version).toBeUndefined();
    });

    it('should handle ReportHost without HostProperties', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test">
    <ReportHost name="10.0.0.1">
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="0" pluginID="1" pluginName="Test" pluginFamily="Test">
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(xml);
      expect(result.components).toBeDefined();
    });

    it('should handle ReportHost without ReportItems', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(xml);
      expect(result.baselines[0].requirements).toHaveLength(1);
      expect(result.baselines[0].requirements[0].id).toBe('nessus-no-findings');
      expect(result.baselines[0].requirements[0].results[0].status).toBe('passed');
    });

    it('should handle ReportItem without see_also', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="0" pluginID="1" pluginName="Test" pluginFamily="Test">
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(xml);
      const req = result.baselines[0].requirements[0];
      expect(req.refs).toBeUndefined();
    });

    it('should handle compliance item without solution', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test" xmlns:cm="http://www.nessus.org/cm">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="2" pluginID="1" pluginName="Test" pluginFamily="Policy Compliance">
        <cm:compliance-reference>CCI|CCI-000001,CAT|II</cm:compliance-reference>
        <cm:compliance-check-name>Test Check</cm:compliance-check-name>
        <cm:compliance-info>Info</cm:compliance-info>
        <cm:compliance-result>FAILED</cm:compliance-result>
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(xml);
      const fixDesc = result.baselines[0].requirements[0].descriptions.find(d => d.label === 'fix');
      expect(fixDesc).toBeUndefined();
    });

    it('should handle compliance result without actual value', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test" xmlns:cm="http://www.nessus.org/cm">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="2" pluginID="1" pluginName="Test" pluginFamily="Policy Compliance">
        <cm:compliance-reference>CCI|CCI-000001,CAT|II</cm:compliance-reference>
        <cm:compliance-check-name>Test Check</cm:compliance-check-name>
        <cm:compliance-info>Info</cm:compliance-info>
        <cm:compliance-result>FAILED</cm:compliance-result>
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;

      const result = await convertNessusToHdf(xml);
      expect(result.baselines[0].requirements[0].results[0].message).toBeUndefined();
    });
  });

  describe('CVE-ecosystem structured fields', () => {
    // Plugin 156888 in sample.nessus carries full v3 base + temporal + v2
    // base + temporal vectors and score-source CVE-2022-21291.
    it('populates cvss[] for v3 + temporal vectors and keeps legacy tags', async () => {
      const nessusXml = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '156888');
      expect(req).toBeDefined();

      expect(req!.cvss).toBeDefined();
      expect(req!.cvss).toHaveLength(1);
      const c = req!.cvss![0];
      expect(c.version).toBe('3.0');
      expect(c.source).toBe('CVE-2022-21291');
      expect(c.baseVector).toBe('CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N');
      expect(c.baseScore).toBeCloseTo(5.3, 3);
      expect(c.baseSeverity).toBe('medium');
      // CVSS:3.0/ prefix must be stripped from temporal vector.
      expect(c.threatVector).toBe('E:U/RL:O/RC:C');
      expect(c.threatScore).toBeCloseTo(4.6, 3);
      // Temporal score is the post-threat-enrichment computed score.
      expect(c.computedScore).toBeCloseTo(4.6, 3);
      expect(c.computedSeverity).toBe('medium');

      // Legacy back-compat tags preserved for one release.
      expect(req!.tags.cvss3_base_score).toBe('5.3');
      expect(req!.tags.cvss_base_score).toBe('5.0');
    });

    // Plugin 10114 (ICMP Timestamp) has <cwe>200</cwe> + CVE-1999-0524 with
    // a 0.0 base score (CVSS "none" band).
    it('populates cwe[] in CWE-N format and cvss source for CVE findings', async () => {
      const nessusXml = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '10114');
      expect(req).toBeDefined();

      expect(req!.cwe).toEqual(['CWE-200']);

      expect(req!.cvss).toHaveLength(1);
      const c = req!.cvss![0];
      expect(c.source).toBe('CVE-1999-0524');
      expect(c.version).toBe('3.0');
      expect(c.baseVector).toBe('CVSS:3.0/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
      expect(c.baseScore).toBeCloseTo(0.0, 3);
      expect(c.baseSeverity).toBe('none');
      // No temporal data on this finding.
      expect(c.threatVector).toBeUndefined();
      expect(c.threatScore).toBeUndefined();
      expect(c.computedScore).toBeUndefined();
    });

    // Plugin 57582 (SSL Self-Signed Certificate) has v2 base score + vector
    // but no <cvss_score_source>, no <cve>. Should NOT emit cvss[] — that
    // field is reserved for CVE findings.
    it('does not emit cvss[] for non-CVE findings, only legacy tag', async () => {
      const nessusXml = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, '57582');
      expect(req).toBeDefined();

      expect(req!.cvss === undefined || req!.cvss!.length === 0).toBe(true);
      expect(req!.cwe === undefined || req!.cwe!.length === 0).toBe(true);
      // Legacy tag is still present.
      expect(req!.tags.cvss_base_score).toBe('6.4');
    });

    // Synthetic item with a 3.1 base vector and no base score: the shared
    // builder scores the vector.
    it('scores a CVE finding that carries a vector but no base score', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy>
    <policyName>Synthetic</policyName>
    <Preferences><ServerPreferences/></Preferences>
  </Policy>
  <Report name="Synthetic">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="443" svc_name="www" protocol="tcp" severity="4" pluginID="999998" pluginName="Synthetic Vector-Only Finding" pluginFamily="Misc.">
        <cvss_score_source>CVE-2024-99998</cvss_score_source>
        <cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</cvss3_vector>
        <description>Synthetic vector-only finding.</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const req = findReqAcrossBaselines(result, '999998');
      expect(req!.cvss).toHaveLength(1);
      expect(req!.cvss![0].version).toBe('3.1');
      expect(req!.cvss![0].baseScore).toBe(10);
      expect(req!.cvss![0].baseSeverity).toBe('critical');
    });

    // Synthetic v2-only ReportItem: the legacy CVSS v2 branch with the CVSS2#
    // prefix stripped, EPSS, and pipe-delimited multi-CWE input. Real Nessus
    // output occasionally lacks v3 fields for older plugins.
    it('handles v2-only CVE finding with EPSS, CVSS:3.1, multi-CWE', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy>
    <policyName>Synthetic</policyName>
    <Preferences><ServerPreferences/></Preferences>
  </Policy>
  <Report name="Synthetic">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="999999" pluginName="Synthetic V2-Only Finding" pluginFamily="Misc.">
        <cvss_base_score>9.8</cvss_base_score>
        <cvss_score_source>CVE-2024-99999</cvss_score_source>
        <cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss_vector>
        <cvss_temporal_score>8.5</cvss_temporal_score>
        <cvss_temporal_vector>CVSS2#E:F/RL:OF/RC:C</cvss_temporal_vector>
        <epss_score>0.91234</epss_score>
        <epss_percentile>0.98</epss_percentile>
        <cwe>79|89</cwe>
        <cwe>352</cwe>
        <description>Synthetic v2-only finding for branch coverage.</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const req = findReqAcrossBaselines(result, '999999');
      expect(req).toBeDefined();

      // v2-only branch fires when no cvss3_vector/cvss3_base_score present.
      expect(req!.cvss).toHaveLength(1);
      const c = req!.cvss![0];
      expect(c.version).toBe('2.0');
      expect(c.baseVector).toBe('AV:N/AC:L/Au:N/C:C/I:C/A:C'); // CVSS2# stripped
      expect(c.baseScore).toBeCloseTo(9.8, 3);
      // CVSS 2.0 has no critical rating: 9.8 is high.
      expect(c.baseSeverity).toBe('high');
      expect(c.threatVector).toBe('E:F/RL:OF/RC:C');
      expect(c.threatScore).toBeCloseTo(8.5, 3);
      expect(c.computedSeverity).toBe('high');

      // EPSS populated with both score + percentile; date derived from
      // host HOST_START.
      expect(req!.epss).toBeDefined();
      expect(req!.epss!.score).toBeCloseTo(0.91234, 4);
      expect(req!.epss!.percentile).toBeCloseTo(0.98, 3);
      expect(req!.epss!.date).toBe('2024-01-29');

      // CWE extraction from pipe-delimited + separate elements; deduped,
      // sorted, formatted as CWE-N.
      expect(req!.cwe).toEqual(['CWE-352', 'CWE-79', 'CWE-89']);
    });

    // CVSS:3.1 vector detection (real-world but absent from this fixture).
    it('detects CVSS:3.1 vector prefix', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>P</policyName><Preferences><ServerPreferences/></Preferences></Policy>
  <Report name="R">
    <ReportHost name="h">
      <HostProperties><tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag></HostProperties>
      <ReportItem port="0" svc_name="g" protocol="tcp" severity="3" pluginID="31" pluginName="V3.1" pluginFamily="X">
        <cvss3_base_score>7.5</cvss3_base_score>
        <cvss3_vector>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss3_vector>
        <cvss_score_source>CVE-2024-0003</cvss_score_source>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const req = findReqAcrossBaselines(result, '31');
      expect(req!.cvss![0].version).toBe('3.1');
      expect(req!.cvss![0].baseSeverity).toBe('high');
    });

    // Low-band severity (1.0-3.9) + ensures the 'low' switch case in
    // the shared cvssSeverityFromScore is exercised.
    it('maps low CVSS band to low severity', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>P</policyName><Preferences><ServerPreferences/></Preferences></Policy>
  <Report name="R">
    <ReportHost name="h">
      <HostProperties><tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag></HostProperties>
      <ReportItem port="0" svc_name="g" protocol="tcp" severity="1" pluginID="20" pluginName="Low" pluginFamily="X">
        <cvss3_base_score>2.5</cvss3_base_score>
        <cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L</cvss3_vector>
        <cvss_score_source>CVE-2024-0020</cvss_score_source>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const req = findReqAcrossBaselines(result, '20');
      expect(req!.cvss![0].baseSeverity).toBe('low');
    });

    // CVSS:4.0 prefix stripping (edge case in stripVersionPrefix).
    it('strips CVSS:4.0 prefix from temporal vector', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>P</policyName><Preferences><ServerPreferences/></Preferences></Policy>
  <Report name="R">
    <ReportHost name="h">
      <HostProperties><tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag></HostProperties>
      <ReportItem port="0" svc_name="g" protocol="tcp" severity="2" pluginID="40" pluginName="V4" pluginFamily="X">
        <cvss3_base_score>5.0</cvss3_base_score>
        <cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N</cvss3_vector>
        <cvss3_temporal_vector>CVSS:4.0/E:A</cvss3_temporal_vector>
        <cvss_score_source>CVE-2024-0004</cvss_score_source>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const req = findReqAcrossBaselines(result, '40');
      expect(req!.cvss![0].threatVector).toBe('E:A');
    });
  });

  describe('timestamp parse fallback', () => {
    it('falls back to conversion time when scan timestamps are unparseable', async () => {
      const xml = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8')
        .replace(/[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9]{1,2} [0-9:]{8} [0-9]{4}/g, 'not-a-date');
      const result = await convertNessusToHdf(xml);
      expectValidResults(result);
    });
  });

  describe('synopsis description', () => {
    it('carries the vulnerability synopsis as a "synopsis" description', async () => {
      const nessusXml = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
      const result = await convertNessusToHdf(nessusXml);
      // Plugin 10114 (ICMP Timestamp) has a synopsis in the source.
      const req = findReqAcrossBaselines(result, '10114');
      expect(req).toBeDefined();
      const syn = req!.descriptions.find(d => d.label === 'synopsis');
      expect(syn?.data).toBe('It is possible to determine the exact time set on the remote host.');
    });

    it('carries the compliance synopsis as a "synopsis" description', async () => {
      const nessusXml = readFileSync(join(FIXTURES_DIR, 'input', 'compliance.nessus'), 'utf-8');
      const result = await convertNessusToHdf(nessusXml);
      const req = findReqAcrossBaselines(result, 'V-71849');
      expect(req).toBeDefined();
      const syn = req!.descriptions.find(d => d.label === 'synopsis');
      expect(syn?.data).toBe('The remote Red Hat Enterprise Linux host does not comply with DISA STIG requirements.');
    });

    it('omits the synopsis description when the source has no synopsis element', async () => {
      const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test</policyName></Policy>
  <Report name="Test">
    <ReportHost name="10.0.0.1">
      <HostProperties>
        <tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>
      </HostProperties>
      <ReportItem port="0" svc_name="test" protocol="tcp" severity="0" pluginID="1" pluginName="Test" pluginFamily="Test">
        <description>Test</description>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
      const result = await convertNessusToHdf(xml);
      const syn = result.baselines[0].requirements[0].descriptions.find(d => d.label === 'synopsis');
      expect(syn).toBeUndefined();
    });
  });
});

// Twin of the Go converter's Unmapped*DefaultsToRemediationControls tests.
describe('Nessus unmapped NIST fallback', () => {
  it('defaults an unmapped plugin family to the remediation controls rather than an empty tag', async () => {
    const input = readFileSync(join(FIXTURES_DIR, 'input', 'sample.nessus'), 'utf-8');
    const result = await convertNessusToHdf(input);

    const byId = new Map<string, string[]>();
    for (const baseline of result.baselines) {
      for (const req of baseline.requirements) {
        const nist = req.tags.nist as string[] | undefined;
        expect(nist, `requirement ${req.id} carries no nist tag`).toBeDefined();
        expect(nist!.length, `requirement ${req.id} has an empty nist tag`).toBeGreaterThan(0);
        byId.set(req.id, nist!);
      }
    }

    // Plugins the table does not cover. Asserted by id rather than by counting
    // the fallback value, because 66334 (Patch Report) maps to the same pair on
    // its own and would make a count-based check pass for the wrong reason.
    for (const id of ['156000', '156888', '154345', '42255', '104410', '33850', '153953', '10663']) {
      expect(byId.get(id), `plugin ${id} is unmapped, so it takes the fallback`).toEqual(['SI-2', 'RA-5']);
    }
    // A plugin the table does cover keeps its own mapping.
    expect(byId.get('45590'), 'a mapped plugin is untouched by the fallback').toEqual(['CM-8']);
  });

  it('defaults an unmapped CCI to the remediation controls, so the compliance path falls back too', async () => {
    const input = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Audit</policyName></Policy>
  <Report name="Audit">
    <ReportHost name="host.example.com">
      <HostProperties><tag name="host-ip">10.0.0.1</tag></HostProperties>
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="2" pluginID="33814" pluginName="DISA STIG Compliance" pluginFamily="Policy Compliance">
        <cm:compliance-reference xmlns:cm="http://www.nessus.org/cm">CCI|CCI-999999,STIG-ID|XX-00-000000</cm:compliance-reference>
        <cm:compliance-check-name xmlns:cm="http://www.nessus.org/cm">A check with no mapped CCI</cm:compliance-check-name>
        <cm:compliance-result xmlns:cm="http://www.nessus.org/cm">FAILED</cm:compliance-result>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
    const result = await convertNessusToHdf(input);
    const req = result.baselines[0].requirements[0];
    expect(req.tags.cci).toEqual(['CCI-999999']);
    expect(req.tags.nist).toEqual(['SI-2', 'RA-5']);
  });

  it('leaves the no-findings placeholder untagged, since it is not an unmapped finding', async () => {
    const input = readFileSync(join(FIXTURES_DIR, 'input', 'empty-host.nessus'), 'utf-8');
    const result = await convertNessusToHdf(input);
    const req = result.baselines[0].requirements[0];
    expect(req.id).toBe('nessus-no-findings');
    expect(req.tags.nist).toBeUndefined();
  });
});

describe('XML input gate', () => {
  it('refuses an inline entity declaration with the Go twin\'s wording', async () => {
    const input = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "test">]><foo/>';
    await expect(convertNessusToHdf(input)).rejects.toThrow(
      new Error('nessus: XML input contains entity declarations which are not supported (potential entity expansion attack)'),
    );
  });
});

// The no-hosts input Go's TestConvertNessusToHDF_EmptyHosts converts.
const NO_HOSTS_XML = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy>
    <policyName>Empty Scan</policyName>
    <Preferences>
      <ServerPreferences></ServerPreferences>
    </Preferences>
  </Policy>
  <Report name="Empty Scan"></Report>
</NessusClientData_v2>`;

function hostXml(props: string): string {
  return '<?xml version="1.0"?><NessusClientData_v2><Policy><policyName>Scan</policyName>' +
    '<Preferences><ServerPreferences></ServerPreferences></Preferences></Policy>' +
    `<Report name="Scan"><ReportHost name="h"><HostProperties>${props}</HostProperties></ReportHost>` +
    '</Report></NessusClientData_v2>';
}

describe('report with no ReportHost', () => {
  it('converts as Go does: no baselines, no components, zero duration', async () => {
    const result = await convertNessusToHdf(NO_HOSTS_XML);
    expect(result.baselines).toEqual([]);
    expect(result.components).toEqual([]);
    expect(result.statistics.duration).toBe(0);
  });
});

describe('wall-clock timestamp fallback', () => {
  it('serializes to canonical trimmed-UTC RFC3339 when the report has no hosts', async () => {
    const doc = JSON.parse(serializeHdf(await convertNessusToHdf(NO_HOSTS_XML))) as { timestamp: string };
    expect(doc.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/);
  });
});

// Twin of the Go TestCalculateTiming_UnparseableEndFallsBackToStart.
describe('end-time fallback', () => {
  it.each([
    ['unparseable HOST_END', '<tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag><tag name="HOST_END">not a time</tag>'],
    ['unparseable HOST_START and HOST_END', '<tag name="HOST_START">not a time</tag><tag name="HOST_END">not a time</tag>'],
  ])('ends at the start time on %s, so duration is 0', async (_name, props) => {
    const result = await convertNessusToHdf(hostXml(props));
    expect(result.statistics.duration).toBe(0);
  });
});

// Go's decoder reads a missing element as an empty struct; these pin the same
// outcome as Go's TestConvertNessusToHDF_MissingReport / _MissingPolicy.
describe('document missing <Report>', () => {
  it('converts as Go does: no baselines, no components, zero duration', async () => {
    const result = await convertNessusToHdf('<?xml version="1.0"?><NessusClientData_v2>' +
      '<Policy><policyName>Scan</policyName></Policy></NessusClientData_v2>');
    expect(result.baselines).toEqual([]);
    expect(result.components).toEqual([]);
    expect(result.statistics.duration).toBe(0);
  });
});

describe('document missing <Policy>', () => {
  it('converts as Go does: an empty policy name and one no-findings baseline', async () => {
    const result = await convertNessusToHdf('<?xml version="1.0"?><NessusClientData_v2>' +
      '<Report name="Scan"><ReportHost name="h"><HostProperties>' +
      '<tag name="HOST_START">Mon Jan 29 10:00:00 2024</tag>' +
      '</HostProperties></ReportHost></Report></NessusClientData_v2>');
    expect(result.baselines).toHaveLength(1);
    expect(result.baselines[0]!.name).toBe('Nessus ');
    expect(result.baselines[0]!.requirements.map((r) => r.id)).toEqual(['nessus-no-findings']);
    expect(result.components).toHaveLength(1);
    expect(result.statistics.duration).toBe(0);
    expect(JSON.parse(serializeHdf(result)).timestamp).toBe('2024-01-29T10:00:00Z');
  });
});

// Shared with go/converter_test.go, the gitlab-vulnerabilities-to-hdf suites and
// its own TypeScript peer: computed scores that land where the 2.0 and 3.x
// severity scales differ.
interface ComputedSeverityCase {
  version: string;
  vector: string;
  baseScore: number;
  computedScore: number;
  computedSeverity: string;
  note: string;
}

const COMPUTED_SEVERITY_CASES = (
  JSON.parse(
    readFileSync(join(__dirname, '..', '..', '..', 'shared', 'cvss-computed-severity-cases.json'), 'utf-8'),
  ) as { cases: ComputedSeverityCase[] }
).cases;

describe('Nessus computed severity follows the entry version', () => {
  it('reads a populated shared table', () => {
    expect(COMPUTED_SEVERITY_CASES.length).toBeGreaterThan(0);
  });

  it.each(COMPUTED_SEVERITY_CASES)(
    'CVSS $version computed $computedScore is $computedSeverity ($note)',
    async (c) => {
      const result = await convertNessusToHdf(temporalScan(c));
      const req = findReqAcrossBaselines(result, '999997');
      expect(req!.cvss).toHaveLength(1);
      const entry = req!.cvss![0]!;
      expect(entry.version).toBe(c.version);
      expect(entry.computedScore).toBeCloseTo(c.computedScore, 9);
      expect(entry.computedSeverity).toBe(c.computedSeverity);
    },
  );
});

// The shared table both language suites read, so Go and TypeScript cannot drift
// on the same input. Go wrote NaN and failed the document's own serialization;
// TypeScript wrote 0, which is a real threat score and a real probability.
const nonFiniteCases = JSON.parse(
  readFileSync(
    join(__dirname, '..', '..', '..', 'shared', 'nessus-non-finite-cases.json'),
    'utf-8',
  ),
) as {
  temporalScore: {
    name: string;
    field: string;
    raw: string;
    expectPresent: boolean;
    expectScore?: number;
  }[];
  epss: {
    name: string;
    score: string;
    percentile: string;
    expectEntry: boolean;
    expectScore?: number;
    expectPercentile?: number;
  }[];
};

// The version-specific element names, and the vector that pairs with a
// temporal field, are the per-case logic the builder does not carry.
function temporalScan(c: ComputedSeverityCase): string {
  const [vectorEl, scoreEl, temporalEl] =
    c.version === '2.0'
      ? (['cvss_vector', 'cvss_base_score', 'cvss_temporal_score'] as const)
      : (['cvss3_vector', 'cvss3_base_score', 'cvss3_temporal_score'] as const);
  return nessusScan({
    items: [
      namedItem(
        '999997',
        'Synthetic Computed Severity Finding',
        'Misc.',
        el('cvss_score_source', 'CVE-2024-99997'),
        el(vectorEl, c.vector),
        el(scoreEl, String(c.baseScore)),
        el(temporalEl, String(c.computedScore)),
        el('description', 'Synthetic finding for the computed-severity scale.'),
      ),
    ],
  });
}

function rawTemporalScan(field: string, raw: string): string {
  const isV3 = field === 'cvss3_temporal_score';
  return nessusScan({
    items: [
      namedItem(
        '999995',
        'Synthetic Temporal',
        'General',
        el('cvss_score_source', 'CVE-2024-99995'),
        el(
          isV3 ? 'cvss3_vector' : 'cvss_vector',
          isV3
            ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
            : 'AV:N/AC:L/Au:N/C:P/I:P/A:P',
        ),
        el(field, raw),
        el('description', 'Synthetic finding carrying a temporal score.'),
      ),
    ],
  });
}

// An empty string omits the element, as a scan that never reported it would.
function epssScan(score: string, percentile: string): string {
  const els = [
    el('cvss_score_source', 'CVE-2024-99994'),
    el('cvss_base_score', '5.0'),
  ];
  if (score !== '') els.push(el('epss_score', score));
  if (percentile !== '') els.push(el('epss_percentile', percentile));
  els.push(el('description', 'Synthetic finding carrying EPSS members.'));
  return nessusScan({
    items: [namedItem('999994', 'Synthetic EPSS', 'General', ...els)],
  });
}

function epssDateScan(hostStart: string | null): string {
  return nessusScan({
    hostStart,
    items: [
      namedItem(
        '999993',
        'Synthetic EPSS Date',
        'General',
        el('cvss_score_source', 'CVE-2024-99993'),
        el('cvss_base_score', '5.0'),
        el('epss_score', '0.004'),
        el('epss_percentile', '0.42'),
        el('description', 'Synthetic finding carrying EPSS members.'),
      ),
    ],
  });
}

describe('non-finite numbers the scan reports', () => {
  it.each(nonFiniteCases.temporalScore)('temporal score: $name', async (c) => {
    const result = await convertNessusToHdf(
      rawTemporalScan(c.field, c.raw),
    );
    expect(() => JSON.stringify(result)).not.toThrow();
    const req = findReqAcrossBaselines(result, '999995');
    expect(req).toBeDefined();
    expect(req!.cvss).toHaveLength(1);
    const entry = req!.cvss![0]!;
    if (!c.expectPresent) {
      expect(entry.threatScore).toBeUndefined();
      expect(entry.computedScore).toBeUndefined();
      expect(entry.computedSeverity).toBeUndefined();
      return;
    }
    expect(entry.threatScore).toBeCloseTo(c.expectScore!, 9);
    expect(entry.computedScore).toBeCloseTo(c.expectScore!, 9);
    expect(entry.computedSeverity).toBeDefined();
  });

  it.each(nonFiniteCases.epss)('epss: $name', async (c) => {
    const result = await convertNessusToHdf(
      epssScan(c.score, c.percentile),
    );
    const req = findReqAcrossBaselines(result, '999994');
    expect(req).toBeDefined();
    if (!c.expectEntry) {
      expect(req!.epss).toBeUndefined();
      return;
    }
    expect(req!.epss).toBeDefined();
    expect(req!.epss!.score).toBeCloseTo(c.expectScore!, 9);
    expect(req!.epss!.percentile).toBeCloseTo(c.expectPercentile!, 9);
  });
});

// The shared table the Go suite reads too. TypeScript already omitted an entry
// with no publish date, so these pin the behavior Go has now been brought to;
// they could not be red here.
const EPSS_DATE_CASES = (
  JSON.parse(
    readFileSync(
      join(__dirname, '..', '..', '..', 'shared', 'nessus-epss-date-cases.json'),
      'utf-8',
    ),
  ) as {
    cases: {
      name: string;
      hostStart: string | null;
      expectEntry: boolean;
      expectDate?: string;
    }[];
  }
).cases;

describe('an EPSS entry needs a publish date', () => {
  it.each(EPSS_DATE_CASES)('$name', async (c) => {
    const result = await convertNessusToHdf(
      epssDateScan(c.hostStart),
    );
    const req = findReqAcrossBaselines(result, '999993');
    expect(req).toBeDefined();
    if (!c.expectEntry) {
      expect(req!.epss).toBeUndefined();
      return;
    }
    expect(req!.epss).toBeDefined();
    expect(req!.epss!.date).toBe(c.expectDate);
  });
});

// The peer of the Go metadata guard: the builder must not decide what the
// converter reads, so each converted case keeps the plugin name and family its
// input carried on main.
describe('a built case keeps its own plugin metadata', () => {
  it.each([
    {
      label: 'computed severity',
      scan: temporalScan({
        version: '2.0',
        vector: 'AV:N/AC:L/Au:N/C:P/I:P/A:P',
        baseScore: 6.8,
        computedScore: 6.1,
        computedSeverity: 'medium',
      } as ComputedSeverityCase),
      id: '999997',
      pluginName: 'Synthetic Computed Severity Finding',
      family: 'Misc.',
    },
    {
      label: 'raw temporal',
      scan: rawTemporalScan('cvss_temporal_score', '6.1'),
      id: '999995',
      pluginName: 'Synthetic Temporal',
      family: 'General',
    },
    {
      label: 'epss members',
      scan: epssScan('0.004', '0.42'),
      id: '999994',
      pluginName: 'Synthetic EPSS',
      family: 'General',
    },
    {
      label: 'epss date',
      scan: epssDateScan(null),
      id: '999993',
      pluginName: 'Synthetic EPSS Date',
      family: 'General',
    },
  ])('$label', async (c) => {
    expect(c.scan).toContain(`pluginName="${c.pluginName}"`);
    expect(c.scan).toContain(`pluginFamily="${c.family}"`);
    const result = await convertNessusToHdf(c.scan);
    const req = findReqAcrossBaselines(result, c.id);
    expect(req).toBeDefined();
    expect(req!.title).toBe(c.pluginName);
    expect(req!.descriptions?.[0]?.data).toContain(`Plugin Family: ${c.family}`);
  });
});

describe('nessus-to-hdf references', () => {
  it('carries a scheme-less see_also entry in ref and keeps an absolute one in url', async () => {
    const xml = `<?xml version="1.0"?>
<NessusClientData_v2>
  <Policy><policyName>Test Policy</policyName></Policy>
  <Report name="See Also Scan">
    <ReportHost name="host1">
      <ReportItem port="0" svc_name="general" protocol="tcp" severity="2" pluginID="99998" pluginName="See Also Plugin" pluginFamily="Misc">
        <description>plugin with a scheme-less see_also</description>
        <see_also>https://nvd.nist.gov/vuln/detail/CVE-2021-44228
access.redhat.com/downloads/content/package-browser</see_also>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`;
    const result = await convertNessusToHdf(xml);
    expect(findReqAcrossBaselines(result, '99998')?.refs).toStrictEqual([
      {url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228'},
      {ref: 'access.redhat.com/downloads/content/package-browser'},
    ]);
  });
});
