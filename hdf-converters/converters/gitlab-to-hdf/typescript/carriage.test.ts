// Mirrors go/roundtrip_carriage_test.go.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { HDFResults } from '@mitre/hdf-schema';
import ecosystems from '../go/ecosystems.json';
import { ecosystemTable } from './carriage.js';
import { convertGitlabToHdf } from './converter.js';

function dependencyReport(dependencyFiles: unknown, ...vulnerabilities: unknown[]): string {
  const report: Record<string, unknown> = {
    version: '15.0.7',
    scan: {
      type: 'dependency_scanning',
      status: 'success',
      start_time: '2020-01-02T03:04:05',
      end_time: '2020-01-02T03:05:05',
      scanner: { id: 'gemnasium', name: 'gemnasium', version: '3.10.7', vendor: { name: 'GitLab' } },
      analyzer: { id: 'gemnasium', name: 'gemnasium', version: '3.10.7', vendor: { name: 'GitLab' } },
    },
  };
  if (dependencyFiles !== undefined) report.dependency_files = dependencyFiles;
  report.vulnerabilities = vulnerabilities;
  return JSON.stringify(report);
}

function dependencyVuln(id: string, file: string, pkg: string, version: string): unknown {
  return {
    id,
    severity: 'High',
    identifiers: [{ type: 'cve', name: 'CVE-1', value: 'CVE-1' }],
    location: { file, dependency: { package: { name: pkg }, version } },
  };
}

async function convert(input: string): Promise<HDFResults> {
  return JSON.parse(await convertGitlabToHdf(input, 'test')) as HDFResults;
}

afterEach(() => vi.restoreAllMocks());

describe('affectedPackages', () => {
  it('names the ecosystem from the package manager, then the manifest, never by guessing', async () => {
    const input = dependencyReport(
      [
        { path: 'web/yarn.lock', package_manager: 'yarn', dependencies: [] },
        { path: 'composer.lock', package_manager: 'composer', dependencies: [] },
      ],
      dependencyVuln('a', 'web/yarn.lock', 'debug', '1.0.5'),
      dependencyVuln('b', 'api/Gemfile.lock', 'rack', '2.0.1'),
      dependencyVuln('c', 'composer.lock', 'symfony/http', '4.0'),
      dependencyVuln('d', 'node_modules/x/live.bundle.js', 'jquery', '3.3.1')
    );
    const reqs = (await convert(input)).baselines[0]!.requirements;
    expect(reqs.map((r) => r.affectedPackages)).toEqual([
      [{ name: 'debug', version: '1.0.5', ecosystem: 'npm', locations: [{ path: 'web/yarn.lock', context: 'sourceTree' }] }],
      [{ name: 'rack', version: '2.0.1', ecosystem: 'gem', locations: [{ path: 'api/Gemfile.lock', context: 'sourceTree' }] }],
      undefined,
      undefined,
    ]);
  });
});

describe('untrusted names', () => {
  it('finds no ecosystem for a name the tables do not hold, inherited ones included', async () => {
    const input = dependencyReport(
      [{ path: 'constructor', package_manager: 'toString', dependencies: [] }],
      dependencyVuln('a', 'constructor', 'x', '1'),
      dependencyVuln('b', 'lib/hasOwnProperty', 'y', '2')
    );
    const reqs = (await convert(input)).baselines[0]!.requirements;
    expect(reqs.map((r) => r.affectedPackages)).toEqual([undefined, undefined]);
  });
});

describe('passthrough', () => {
  it('carries the scan and dependency_files as GitLab wrote them', async () => {
    const files = [{ path: 'yarn.lock', package_manager: 'yarn', dependencies: [{ package: { name: 'debug' }, version: '1.0.5' }] }];
    const result = await convert(dependencyReport(files, dependencyVuln('a', 'yarn.lock', 'debug', '1.0.5')));
    const carried = (result.extensions?.passthrough as Record<string, Record<string, unknown>>).gitlab!;
    expect((carried.scan as Record<string, unknown>).start_time).toBe('2020-01-02T03:04:05');
    expect(carried.dependency_files).toEqual(files);
  });

  it("carries GitLab's premade report's remediations verbatim, diff included", async () => {
    const input = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'input', 'gitlab-qa-dependency-scanning.json'), 'utf8');
    const source = (JSON.parse(input) as { remediations: unknown[] }).remediations;
    expect(source).toHaveLength(1);
    const carried = ((await convert(input)).extensions?.passthrough as Record<string, Record<string, unknown>>).gitlab!;
    expect(carried.remediations).toEqual(source);
  });

  it('carries no remediations when the report has none', async () => {
    const result = await convert(dependencyReport(undefined, dependencyVuln('a', 'yarn.lock', 'debug', '1.0.5')));
    expect((result.extensions?.passthrough as Record<string, Record<string, unknown>>).gitlab).not.toHaveProperty('remediations');
  });

  it('is absent without a scan', async () => {
    expect((await convert('{"vulnerabilities":[]}')).extensions).toBeUndefined();
  });
});

describe('details["hdf"]', () => {
  const carriedVuln = (id: string, requirement: string) => ({
    id,
    severity: 'Low',
    identifiers: [{ type: 'x', name: 'x', value: 'x' }],
    location: { file: 'a.py', start_line: 3 },
    details: { hdf: { name: 'HDF requirement', type: 'code', lang: 'json', value: requirement } },
  });
  const requirement = JSON.stringify({
    id: 'RULE-1',
    title: 'Original title',
    impact: 0.95,
    tags: { nist: ['SI-10'] },
    descriptions: [{ label: 'default', data: 'what HDF said' }],
    results: [{ status: 'failed', codeDesc: 'x', startTime: '2024-03-01T10:00:00Z' }],
  });

  it('restores the carried requirement once', async () => {
    const input = JSON.stringify({ scan: { type: 'sast' }, vulnerabilities: [carriedVuln('v1', requirement), carriedVuln('v2', requirement)] });
    const reqs = (await convert(input)).baselines[0]!.requirements;
    expect(reqs).toHaveLength(1);
    expect(reqs[0]).toMatchObject({ id: 'RULE-1', title: 'Original title', impact: 0.95, tags: { nist: ['SI-10'] } });
  });

  it("attaches a later finding to the requirement restored before it, by primary identifier", async () => {
    const following = (id: string, requirementId: string) => ({
      id,
      severity: 'Low',
      identifiers: [{ type: 'hdf_requirement', name: requirementId, value: requirementId }],
      location: { file: 'b.py', start_line: 7 },
    });
    const input = JSON.stringify({
      scan: { type: 'sast' },
      vulnerabilities: [following('v0', 'RULE-1'), carriedVuln('v1', requirement), following('v2', 'RULE-1'), following('v3', 'OTHER')],
    });
    const reqs = (await convert(input)).baselines[0]!.requirements;
    expect(reqs.map((r) => r.id)).toEqual(['v0', 'RULE-1', 'v3']);
  });

  it('ignores an invalid requirement with a warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const input = JSON.stringify({
      scan: { type: 'sast' },
      vulnerabilities: [carriedVuln('v1', '{"id":"RULE-1","impact":"high"}'), carriedVuln('v2', 'not json')],
    });
    const reqs = (await convert(input)).baselines[0]!.requirements;
    expect(reqs.map((r) => r.id)).toEqual(['v1', 'v2']);
    expect(warn.mock.calls).toEqual([
      ['WARNING: gitlab-to-hdf: vulnerability "v1" carries a details["hdf"] requirement that is not valid HDF; mapped from the report instead'],
      ['WARNING: gitlab-to-hdf: vulnerability "v2" carries a details["hdf"] requirement that is not valid HDF; mapped from the report instead'],
    ]);
  });
});

describe('overrides in details["hdf"]', () => {
  const carriedVuln = (id: string, requirement: unknown) => ({
    id,
    severity: 'Low',
    identifiers: [{ type: 'x', name: 'x', value: 'x' }],
    location: { file: 'a.py', start_line: 3 },
    details: { hdf: { name: 'HDF requirement', type: 'code', lang: 'json', value: JSON.stringify(requirement) } },
  });
  const base = (id: string) => ({
    id,
    impact: 0.7,
    tags: {},
    descriptions: [{ label: 'default', data: 'd' }],
    results: [{ status: 'failed', codeDesc: 'x', startTime: '2024-03-01T10:00:00Z' }],
  });
  const overridden = (id: string) => ({
    ...base(id),
    statusOverrides: [
      {
        type: 'waiver',
        status: 'passed',
        reason: 'accepted',
        appliedAt: '2024-03-01T10:00:00Z',
        expiresAt: '2099-12-31T00:00:00Z',
        appliedBy: { type: 'simple', identifier: 'someone' },
      },
    ],
    disposition: 'waiver',
    effectiveStatus: 'passed',
    effectiveImpact: 0.7,
  });
  const report = (...vulnerabilities: unknown[]) => JSON.stringify({ scan: { type: 'sast' }, vulnerabilities });
  const withOptions = async (input: string, options: { trustReportOverrides?: boolean }) =>
    JSON.parse(await convertGitlabToHdf(input, 'test', options)) as HDFResults;

  it('drops them, naming them in one warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const reqs = (await convert(report(carriedVuln('v1', overridden('RULE-2')), carriedVuln('v2', overridden('RULE-3')), carriedVuln('v3', base('RULE-1')))))
      .baselines[0]!.requirements;
    expect(reqs).toHaveLength(3);
    for (const r of reqs.slice(0, 2)) {
      expect(r).not.toHaveProperty('statusOverrides');
      expect(r).not.toHaveProperty('disposition');
      expect(r).not.toHaveProperty('effectiveStatus');
      expect(r).not.toHaveProperty('effectiveImpact');
    }
    expect(reqs[0]?.impact).toBe(0.7);
    expect(warn.mock.calls).toEqual([
      [
        'WARNING: gitlab-to-hdf: dropped statusOverrides, disposition, effectiveStatus, effectiveImpact from 2 requirement(s) carried in details["hdf"]: ' +
          'a report is untrusted, and an override belongs in an HDF amendments document; --trust-report-overrides keeps them',
      ],
    ]);
  });

  it('names only the fields present', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    await convert(report(carriedVuln('v1', { ...base('RULE-4'), effectiveImpact: 0.2 })));
    expect(String(warn.mock.calls[0]?.[0])).toContain('dropped effectiveImpact from 1 requirement(s)');
  });

  it('warns about nothing when nothing is dropped', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    await convert(report(carriedVuln('v1', base('RULE-1'))));
    expect(warn).not.toHaveBeenCalled();
  });

  it('keeps them with trustReportOverrides', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const [r] = (await withOptions(report(carriedVuln('v1', overridden('RULE-2'))), { trustReportOverrides: true })).baselines[0]!.requirements;
    expect(r?.statusOverrides?.[0]?.reason).toBe('accepted');
    expect(r).toMatchObject({ disposition: 'waiver', effectiveStatus: 'passed', effectiveImpact: 0.7 });
    expect(warn).not.toHaveBeenCalled();
  });

  const riskAdjusted = (id: string) => ({
    ...base(id),
    impact: 0.5,
    statusOverrides: [
      {
        type: 'riskAdjustment',
        impact: { value: 0.3 },
        reason: 're-rated',
        appliedAt: '2024-03-01T10:00:00Z',
        expiresAt: '2099-12-31T00:00:00Z',
        appliedBy: { type: 'simple', identifier: 'someone' },
      },
    ],
    disposition: 'riskAdjustment',
    effectiveStatus: 'failed',
    effectiveImpact: 0.3,
  });

  it("drops an impact-only override and keeps the scanner's impact", async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const [r] = (await convert(report(carriedVuln('v1', riskAdjusted('RULE-6'))))).baselines[0]!.requirements;
    expect(r?.id).toBe('RULE-6');
    expect(r).not.toHaveProperty('statusOverrides');
    expect(r).not.toHaveProperty('disposition');
    expect(r).not.toHaveProperty('effectiveStatus');
    expect(r).not.toHaveProperty('effectiveImpact');
    expect(r?.impact).toBe(0.5);
    expect(String(warn.mock.calls[0]?.[0])).toContain(
      'dropped statusOverrides, disposition, effectiveStatus, effectiveImpact from 1 requirement(s)',
    );
  });

  it('keeps an impact-only override with trustReportOverrides', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const [r] = (await withOptions(report(carriedVuln('v1', riskAdjusted('RULE-6'))), { trustReportOverrides: true })).baselines[0]!
      .requirements;
    expect(r?.statusOverrides?.[0]?.impact).toEqual({ value: 0.3 });
    expect(r?.statusOverrides?.[0]).not.toHaveProperty('status');
    expect(r).toMatchObject({ impact: 0.5, effectiveImpact: 0.3 });
  });

  it('treats an impactOverrides key as not valid HDF: the schema has none', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const [r] = (await convert(report(carriedVuln('v1', { ...base('RULE-5'), impactOverrides: [] })))).baselines[0]!.requirements;
    expect(r?.id).toBe('v1');
    expect(String(warn.mock.calls[0]?.[0])).toContain('not valid HDF');
  });
});

// Mirrors Go's TestEcosystemTable_EveryValueIsAnHDFEcosystem.
describe('ecosystem table', () => {
  it('maps every package manager and manifest to an HDF ecosystem other than generic', () => {
    for (const table of [ecosystems.packageManagers, ecosystems.manifests]) {
      expect(() => ecosystemTable(table)).not.toThrow();
      expect([...ecosystemTable(table).values()]).not.toContain('generic');
    }
  });

  it('refuses a value that is not one, or is generic', () => {
    expect(() => ecosystemTable({ yarn: 'bogus' })).toThrow('gitlab-to-hdf: ecosystems.json: yarn maps to "bogus", not an HDF ecosystem other than generic');
    expect(() => ecosystemTable({ yarn: 'generic' })).toThrow('yarn maps to "generic"');
  });
});
