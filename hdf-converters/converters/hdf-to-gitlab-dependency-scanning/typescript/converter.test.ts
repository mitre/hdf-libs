// Mirrors go/golden_test.go and go/roundtrip_test.go: the Go goldens are the
// contract, so these assert the TypeScript peer writes the same bytes.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { writtenReport } from '../../../shared/typescript/gitlabreport-testing.js';
import { buildReport, SKIP_NO_SOURCE_TREE_LOCATION } from '../../../shared/typescript/gitlabreport.js';
import v1507 from '../schemas/dependency-scanning-report-format-15.0.7.json';
import { convertGitlabToHdf } from '../../gitlab-to-hdf/typescript/converter.js';
import { convertHdfToGitLabDependencyScanning } from './converter.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CONVERTERS = join(HERE, '..', '..');

// Real HDF this repository's importers produced from real inputs (see
// fixtures/provenance.txt), read in place.
// The last member marks an input whose source records no scan time; mirrors Go's
// unscanned, whose scan times are masked.
const CASES: Array<[string, string, number, Record<string, number>, boolean]> = [
  ['gitlab-qa-dependency-scanning', 'gitlab-to-hdf/fixtures/expected/gitlab-qa-dependency-scanning.hdf.json', 4, {}, false],
  ['deptrack-fpf', 'deptrack-to-hdf/fixtures/expected/fpf-default.json.hdf.json', 0, { [SKIP_NO_SOURCE_TREE_LOCATION]: 2 }, false],
  ['snyk-nodejs-goof-local', 'snyk-to-hdf/fixtures/expected/nodejs-goof-local.json.hdf.json', 27, {}, true],
  ['grype-directory-scan', 'grype-to-hdf/fixtures/expected/directory_scan.json.hdf.json', 6, {}, false],
  [
    'neuvector-mitre-heimdall2',
    'neuvector-to-hdf/fixtures/expected/neuvector-mitre-heimdall2.json.hdf.json',
    0,
    { [SKIP_NO_SOURCE_TREE_LOCATION]: 104 },
    true,
  ],
];

const SCAN_TIME = /"(start|end)_time": "[^"]*"/g;
const maskScanTimes = (text: string, unscanned: boolean): string =>
  unscanned ? text.replace(SCAN_TIME, '"$1_time": "masked"') : text;

describe('hdf-to-gitlab-dependency-scanning goldens (TS↔Go parity)', () => {
  it.each(CASES)('%s', async (golden, input, findings, skipped, unscanned) => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const out = await writtenReport(convertHdfToGitLabDependencyScanning(readFileSync(join(CONVERTERS, input), 'utf-8'), '1.0.0'), findings);
    expect((JSON.parse(out) as { vulnerabilities: unknown[] }).vulnerabilities).toHaveLength(findings);
    const want = readFileSync(join(HERE, '..', 'fixtures', 'expected', `${golden}.gl-dependency-scanning-report.json`), 'utf-8');
    expect(maskScanTimes(out, unscanned)).toBe(maskScanTimes(want, unscanned));
    const built = await buildReport(readFileSync(join(CONVERTERS, input), 'utf-8'), 'dependency_scanning', 'hdf-to-gitlab-dependency-scanning', '1.0.0', {}, v1507);
    expect(built.skipped).toEqual(skipped);
  });
});

describe('hdf-to-gitlab-dependency-scanning round trip', () => {
  it('reads, exports and reads GitLab\'s own report to the same HDF', async () => {
    const report = readFileSync(join(CONVERTERS, 'gitlab-to-hdf', 'fixtures', 'input', 'gitlab-qa-dependency-scanning.json'), 'utf-8');
    const withoutChecksums = (hdf: string): unknown => {
      const doc = JSON.parse(hdf) as { baselines: Array<Record<string, unknown>> };
      for (const b of doc.baselines) delete b.resultsChecksum;
      return doc;
    };
    const first = await convertGitlabToHdf(report, '1.0.0');
    const exported = await convertHdfToGitLabDependencyScanning(first, '1.0.0', { hdfDetails: true });
    const second = await convertGitlabToHdf(exported, '1.0.0');
    expect((JSON.parse(second) as { baselines: Array<{ requirements: unknown[] }> }).baselines[0]!.requirements).toHaveLength(4);
    expect(withoutChecksums(second)).toEqual(withoutChecksums(first));
    expect(await convertHdfToGitLabDependencyScanning(second, '1.0.0', { hdfDetails: true })).toBe(exported);
  });

  it("restores GitLab's own report's remediations without --gitlab-hdf-details", async () => {
    const report = readFileSync(join(CONVERTERS, 'gitlab-to-hdf', 'fixtures', 'input', 'gitlab-qa-dependency-scanning.json'), 'utf-8');
    const exported = await convertHdfToGitLabDependencyScanning(await convertGitlabToHdf(report, '1.0.0'), '1.0.0');
    const source = (JSON.parse(report) as { remediations: unknown[] }).remediations;
    expect(source).toHaveLength(1);
    expect((JSON.parse(exported) as { remediations: unknown[] }).remediations).toEqual(source);
  });
});

describe('hdf-to-gitlab-dependency-scanning CVSS round trip', () => {
  // A real GitLab report's cvss_vectors leave as they came, vendor and order kept,
  // less the forms the target version does not admit (CVSS 4.0 before 15.2.0).
  it.each([
    ['15.0.7', (v: string) => !v.startsWith('CVSS:4.0/')],
    ['15.1.4', (v: string) => !v.startsWith('CVSS:4.0/')],
    ['15.2.5', () => true],
  ] as const)('keeps each vector %s admits', async (version, admits) => {
    const report = readFileSync(join(CONVERTERS, 'gitlab-to-hdf', 'fixtures', 'input', 'gitlab-dependency-scanning-sbom.json'), 'utf-8');
    type Vuln = { id: string; cvss_vectors?: Array<{ vendor: string; vector: string }> };
    const input = (JSON.parse(report) as { vulnerabilities: Vuln[] }).vulnerabilities;
    const out = await convertHdfToGitLabDependencyScanning(await convertGitlabToHdf(report, '1.0.0'), '1.0.0', { version });
    const byId = new Map((JSON.parse(out) as { vulnerabilities: Vuln[] }).vulnerabilities.map((v) => [v.id, v.cvss_vectors]));
    expect(byId.size).toBe(input.length);
    for (const v of input) {
      const want = (v.cvss_vectors ?? []).filter((cv) => admits(cv.vector));
      expect(byId.get(v.id) ?? [], v.id).toEqual(want);
    }
  });
});
