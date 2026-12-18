// Mirrors go/roundtrip_carriage_test.go.
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { HDFResults } from '@mitre/hdf-schema';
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
      [{ name: 'debug', version: '1.0.5', ecosystem: 'npm' }],
      [{ name: 'rack', version: '2.0.1', ecosystem: 'gem' }],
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
