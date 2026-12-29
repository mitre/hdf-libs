// Mirrors go/golden_test.go, go/roundtrip_test.go and go/converter_test.go: the
// Go goldens are the contract, so these assert the TypeScript peer writes the
// same bytes.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { writtenReport } from '../../../shared/typescript/gitlabreport-testing.js';
import { buildReport, SKIP_NO_IMAGE, VERSIONS } from '../../../shared/typescript/gitlabreport.js';
import v1507 from '../schemas/container-scanning-report-format-15.0.7.json';
import { convertGitlabToHdf } from '../../gitlab-to-hdf/typescript/converter.js';
import { convertHdfToGitLabContainerScanning } from './converter.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CONVERTERS = join(HERE, '..', '..');
const read = (path: string): string => readFileSync(join(CONVERTERS, path), 'utf-8');

type Obj = Record<string, unknown>;

// Real HDF this repository's importers produced from real inputs (see
// fixtures/provenance.txt), read in place.
const CASES: Array<[string, string, number, Record<string, number>]> = [
  ['grype-alpine', 'grype-to-hdf/fixtures/expected/anchore_grype.json.hdf.json', 89, {}],
  ['neuvector-rhel', 'neuvector-to-hdf/fixtures/expected/neuvector-mitre-heimdall2.json.hdf.json', 104, {}],
  ['grype-directory', 'grype-to-hdf/fixtures/expected/directory_scan.json.hdf.json', 0, { [SKIP_NO_IMAGE]: 6 }],
  ['gitlab-qa-container-scanning', 'gitlab-to-hdf/fixtures/expected/gitlab-qa-container-scanning.hdf.json', 8, {}],
];

describe('hdf-to-gitlab-container-scanning goldens (TS↔Go parity)', () => {
  it.each(CASES)('%s', async (golden, input, findings, skipped) => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const out = await writtenReport(convertHdfToGitLabContainerScanning(read(input), '1.0.0'), findings);
    expect((JSON.parse(out) as { vulnerabilities: unknown[] }).vulnerabilities).toHaveLength(findings);
    expect(out).toBe(readFileSync(join(HERE, '..', 'fixtures', 'expected', `${golden}.gl-container-scanning-report.json`), 'utf-8'));
    const built = await buildReport(read(input), 'container_scanning', 'hdf-to-gitlab-container-scanning', '1.0.0', {}, v1507);
    expect(built.skipped).toEqual(skipped);
  });
});

describe('hdf-to-gitlab-container-scanning', () => {
  it('names the only image and its operating system on every finding', async () => {
    const vulns = (JSON.parse(await convertHdfToGitLabContainerScanning(read(CASES[0]![1]), '1.0.0')) as { vulnerabilities: Obj[] }).vulnerabilities;
    for (const v of vulns) {
      expect((v.location as Obj).image).toBe('golang@sha256:3f8e3ad3e7c128d29ac3004ac8314967c5ddbfa5bfa7caa59b0de493fc01686a');
      expect((v.location as Obj).operating_system).toBe('alpine:3.11.3');
    }
    expect((vulns[0]!.location as Obj).dependency).toEqual({ package: { name: 'apk-tools' }, version: '2.10.4-r3' });
  });

  it('writes each supported version and refuses any other', async () => {
    const input = read(CASES[0]![1]);
    for (const version of VERSIONS) {
      expect((JSON.parse(await convertHdfToGitLabContainerScanning(input, '1.0.0', { version })) as Obj).version).toBe(version);
    }
    await expect(convertHdfToGitLabContainerScanning(input, '1.0.0', { version: '15.0.0' })).rejects.toThrow('supported: 15.0.7, 15.1.4, 15.2.5');
    await expect(convertHdfToGitLabContainerScanning('{"vulnerabilities":[]}', '1.0.0')).rejects.toThrow('hdf-to-gitlab-container-scanning');
  });
});

describe('hdf-to-gitlab-container-scanning round trip', () => {
  const report = read('gitlab-to-hdf/fixtures/input/gitlab-qa-container-scanning.json');

  it('reads, exports and reads GitLab\'s own report to the same HDF', async () => {
    const withoutChecksums = (hdf: string): unknown => {
      const doc = JSON.parse(hdf) as { baselines: Array<Record<string, unknown>> };
      for (const b of doc.baselines) delete b.resultsChecksum;
      return doc;
    };
    const first = await convertGitlabToHdf(report, '1.0.0');
    const exported = await convertHdfToGitLabContainerScanning(first, '1.0.0', { hdfDetails: true });
    const second = await convertGitlabToHdf(exported, '1.0.0');
    expect((JSON.parse(second) as { baselines: Array<{ requirements: unknown[] }> }).baselines[0]!.requirements).toHaveLength(8);
    expect(withoutChecksums(second)).toEqual(withoutChecksums(first));
    expect(await convertHdfToGitLabContainerScanning(second, '1.0.0', { hdfDetails: true })).toBe(exported);
  });

  it('restores GitLab\'s report from the records without details', async () => {
    const exported = JSON.parse(await convertHdfToGitLabContainerScanning(await convertGitlabToHdf(report, '1.0.0'), '1.0.0', { version: '15.2.5' })) as {
      scan: Obj;
      vulnerabilities: Obj[];
    };
    const original = JSON.parse(report) as { scan: Obj; vulnerabilities: Obj[] };
    expect(exported.scan).toEqual(original.scan);
    expect(exported.vulnerabilities).toHaveLength(original.vulnerabilities.length);
    original.vulnerabilities.forEach((v, i) => {
      for (const key of ['id', 'identifiers', 'links', 'location', 'severity']) expect(exported.vulnerabilities[i]![key]).toEqual(v[key]);
    });
  });

  it('gives back the current analyzer\'s report finding for finding, with no name', async () => {
    const current = read('gitlab-to-hdf/fixtures/input/gitlab-container-scanning-trivy-debian.json');
    const original = JSON.parse(current) as { scan: Obj; vulnerabilities: Obj[] };
    const hdf = await convertGitlabToHdf(current, '1.0.0');
    for (const version of VERSIONS) {
      const exported = JSON.parse(await convertHdfToGitLabContainerScanning(hdf, '1.0.0', { version })) as { scan: Obj; vulnerabilities: Obj[] };
      expect(exported.scan).toEqual(original.scan);
      expect(exported.vulnerabilities).toHaveLength(original.vulnerabilities.length);
      original.vulnerabilities.forEach((v, i) => {
        for (const key of ['id', 'identifiers', 'links', 'location', 'severity', 'details']) expect(exported.vulnerabilities[i]![key]).toEqual(v[key]);
        expect(exported.vulnerabilities[i]).not.toHaveProperty('name');
      });
    }
  });
});
