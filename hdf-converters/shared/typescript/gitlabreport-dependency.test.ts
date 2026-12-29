// Mirrors shared/go/gitlabreport/dependency_test.go: the Dependency Scanning
// location from sourceTree package locations, the same cases and values.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { req, results } from '@mitre/hdf-schema/testhdf';
import type { EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import {
  EmptyReportError,
  SKIP_NO_PACKAGE,
  SKIP_NO_PACKAGE_VERSION,
  SKIP_NO_SOURCE_TREE_LOCATION,
  SKIP_NOT_A_FILE,
  VERSIONS,
  buildReport,
  exportReport,
  type Options,
} from './gitlabreport.js';
import ds1507 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.0.7.json';
import ds1514 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.1.4.json';
import ds1525 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.2.5.json';

type Obj = Record<string, unknown>;
const CONVERTER = 'hdf-to-gitlab-test';
const SCHEMAS = { '15.0.7': ds1507, '15.1.4': ds1514, '15.2.5': ds1525 };

afterEach(() => vi.restoreAllMocks());

function failed(id: string, extra: Obj = {}): EvaluatedRequirement {
  return { ...req(id, { status: 'failed' }), sourceLocation: { ref: 'src/app.py', line: 1 }, ...extra } as EvaluatedRequirement;
}

const inTree = (path: string): Obj => ({ path, context: 'sourceTree' });
const inImage = (path: string): Obj => ({ path, context: 'containerImage' });
const npm = (name: string, version: string, ...locations: Obj[]): Obj => ({
  name,
  version,
  ecosystem: 'npm',
  ...(locations.length > 0 ? { locations } : {}),
});
const dependencyOf = (name: string, version: string): Obj => ({ package: { name }, version });

async function vulns(document: HDFResults, options: Options = {}): Promise<Obj[]> {
  const out = await exportReport(JSON.stringify(document), 'dependency_scanning', CONVERTER, '9.9.9', options, SCHEMAS);
  return (JSON.parse(out) as { vulnerabilities: Obj[] }).vulnerabilities;
}

async function built(document: HDFResults): Promise<{ document: Obj; skipped: Record<string, number>; rerooted: number }> {
  return buildReport(JSON.stringify(document), 'dependency_scanning', CONVERTER, '', {}, ds1507);
}

describe('dependency scanning from package locations', () => {
  it('writes one finding per package and per sourceTree location, never an in-image path', async () => {
    const [lodash, lodashVersion] = ['lodash', '4.17.4'];
    const r = failed('CVE-2019-10744', {
      affectedPackages: [
        npm(lodash, lodashVersion, inTree('/builds/g/p/web/package-lock.json'), inImage('usr/lib/node_modules/lodash/package.json'), inTree('yarn.lock')),
      ],
    });
    for (const version of VERSIONS) {
      const v = await vulns(results(r), { version, projectRoot: '/builds/g/p' });
      expect(v).toHaveLength(2);
      expect(v[0]?.location).toEqual({ file: 'web/package-lock.json', dependency: dependencyOf(lodash, lodashVersion) });
      expect(v[1]?.location).toEqual({ file: 'yarn.lock', dependency: dependencyOf(lodash, lodashVersion) });
      expect(v[0]?.id).not.toBe(v[1]?.id);
    }
  });

  // Mirrors Go's TestDependencyScanning_EmptyRequirementIDIsSkippedAndCounted.
  it('skips and counts the findings of a requirement with an empty id, and writes the rest', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const v = await vulns(
      results(
        failed('', { affectedPackages: [npm('lodash', '4.17.4', inTree('package-lock.json'), inTree('yarn.lock'))] }),
        failed('KEEP', { affectedPackages: [npm('debug', '1.0.5', inTree('package-lock.json'))] })
      )
    );
    expect(v.map((x) => x.location)).toEqual([{ file: 'package-lock.json', dependency: dependencyOf('debug', '1.0.5') }]);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with no requirement id');
  });

  it('names the package as Container Scanning does, from the purl', async () => {
    const r = failed('R', { affectedPackages: [{ purl: 'pkg:npm/%40babel/traverse@7.22.5', locations: [inTree('package-lock.json')] }] });
    const v = await vulns(results(r));
    expect(v).toHaveLength(1);
    expect((v[0]?.location as Obj).dependency).toEqual(dependencyOf('@babel/traverse', '7.22.5'));
  });

  it('counts each package not written once, by reason', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const reqs = [
      failed('IMAGE', { affectedPackages: [npm('braces', '3.0.2', inImage('app/node_modules/braces/package.json'))] }),
      failed('NOLOCATION', { affectedPackages: [npm('debug', '1.0.5')] }),
      failed('NOPACKAGE'),
      failed('CPEONLY', { affectedPackages: [{ cpe: 'cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*', locations: [inTree('Dockerfile')] }] }),
      failed('URL', { affectedPackages: [npm('qs', '6.5.2', inTree('https://example.com/package-lock.json'))] }),
    ];
    const report = await built(results(...reqs));
    expect(report.document.vulnerabilities).toEqual([]);
    expect(report.skipped).toEqual({
      [SKIP_NO_SOURCE_TREE_LOCATION]: 2,
      [SKIP_NO_PACKAGE]: 1,
      [SKIP_NO_PACKAGE_VERSION]: 1,
      [SKIP_NOT_A_FILE]: 1,
    });
    const e: unknown = await vulns(results(...reqs)).then(() => undefined, (err: unknown) => err);
    expect(e).toBeInstanceOf(EmptyReportError);
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 5 failed finding(s) not written: 1 with a location that is not a file, ' +
        '1 with a package with no name or version, 2 with a package with no sourceTree location, 1 with no affected package (as with a license finding)'
    );
  });

  it('writes a repeated package once and names a repo-relative path in the warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const p = npm('jinja2', '2.10', inTree('/requirements.txt'));
    const r = failed('CVE-2019-10906', { affectedPackages: [p, p] });
    const report = await built(results(r));
    expect(report.document.vulnerabilities).toHaveLength(1);
    expect(report.rerooted).toBe(1);
    const v = await vulns(results(r));
    expect((v[0]?.location as Obj).file).toBe('requirements.txt');
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given'
    );
  });
});
