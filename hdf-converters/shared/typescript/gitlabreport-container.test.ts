// Mirrors shared/go/gitlabreport/container_test.go: the Container Scanning
// location, the same cases and the same expected values.
import { describe, expect, it } from 'vitest';
import { baseline, doc, req, results } from '@mitre/hdf-schema/testhdf';
import type { EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import {
  SKIP_AMBIGUOUS_IMAGE,
  SKIP_NO_ID,
  SKIP_NO_IMAGE,
  SKIP_NO_OPERATING_SYSTEM,
  SKIP_NO_PACKAGE,
  SKIP_NO_PACKAGE_VERSION,
  VERSIONS,
  buildReport,
  exportReport,
} from './gitlabreport.js';
import { compileSchema, schemaErrors } from './schema-compile.js';
import cs1507 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.0.7.json';
import cs1514 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.1.4.json';
import cs1525 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.2.5.json';

type Obj = Record<string, unknown>;
const CONVERTER = 'hdf-to-gitlab-test';
const SCHEMAS = { '15.0.7': cs1507, '15.1.4': cs1514, '15.2.5': cs1525 };

function failed(id: string, extra: Obj = {}): EvaluatedRequirement {
  return { ...req(id, { status: 'failed' }), sourceLocation: { ref: 'src/app.py', line: 1 }, ...extra } as EvaluatedRequirement;
}

function image(name: string, osName: string, osVersion: string, ...baselineRefs: string[]): Obj {
  const c: Obj = { name, type: 'containerImage' };
  if (osName !== '') c.osName = osName;
  if (osVersion !== '') c.osVersion = osVersion;
  if (baselineRefs.length > 0) c.baselineRefs = baselineRefs;
  return c;
}

const pkg = (name: string, version: string): Obj => ({ name, version, ecosystem: 'generic' });
const packages = (...p: Obj[]): Obj => ({ affectedPackages: p });

function withImages(document: HDFResults, ...components: Obj[]): HDFResults {
  return { ...document, components } as unknown as HDFResults;
}

async function build(document: HDFResults): Promise<{ found: Obj[]; skipped: Record<string, number> }> {
  const built = await buildReport(JSON.stringify(document), 'container_scanning', CONVERTER, '9.9.9', {}, cs1507);
  expect(schemaErrors(compileSchema(cs1507), built.document)).toBeNull();
  return { found: built.document.vulnerabilities as Obj[], skipped: built.skipped };
}

const locationOf = (v: Obj | undefined): Obj => v?.location as Obj;
const dependencyOf = (v: Obj | undefined): Obj => locationOf(v).dependency as Obj;

function record(content: string): (r: EvaluatedRequirement) => EvaluatedRequirement {
  return (r) => {
    const [first, ...rest] = r.results;
    const rawSourceRecord = { content, encoding: 'utf-8', mediaType: 'application/json', pointer: '/vulnerabilities/0' };
    return { ...r, results: [{ ...first, rawSourceRecord }, ...rest] } as EvaluatedRequirement;
  };
}

function fromGitLab(kind: string, ...reqs: EvaluatedRequirement[]): HDFResults {
  const document = results(...reqs);
  const tool = { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } };
  const scan = { type: kind, status: 'success', start_time: '2020-01-02T03:04:05', end_time: '2020-01-02T03:05:05', scanner: tool, analyzer: tool };
  document.extensions = { passthrough: { gitlab: { scan } } };
  return document;
}

const CONTAINER_RECORD = JSON.stringify({
  id: 'c1',
  identifiers: [{ type: 'cve', name: 'CVE-1', value: 'CVE-1' }],
  severity: 'High',
  location: { image: 'gl-img', operating_system: 'debian:9', dependency: { package: { name: 'glibc' }, version: '2.24' } },
});

describe('Container Scanning', () => {
  it('writes one finding per package on the only image, with osName:osVersion', async () => {
    const { found, skipped } = await build(withImages(results(failed('R', packages(pkg('glibc', '2.24'), pkg('perl', '5.24')))), image('registry.example/app:1', 'debian', '9')));
    expect(found).toHaveLength(2);
    expect(skipped).toEqual({});
    expect(locationOf(found[0])).toEqual({
      image: 'registry.example/app:1',
      operating_system: 'debian:9',
      dependency: { package: { name: 'glibc' }, version: '2.24' },
    });
    expect((dependencyOf(found[1]).package as Obj).name).toBe('perl');
  });

  it('keys the id on the image and the package', async () => {
    const { found } = await build(withImages(results(failed('R', packages(pkg('glibc', '2.24')))), image('img', 'debian', '9')));
    expect(found[0]?.id).toBe('dc567594-41d9-81cd-bedf-96f02a39bf56');
    const other = await build(withImages(results(failed('R', packages(pkg('glibc', '2.24')))), image('img2', 'debian', '9')));
    expect(other.found[0]?.id).not.toBe(found[0]?.id);
  });

  // Mirrors Go's TestContainer_EmptyRequirementIDIsSkippedAndCounted.
  it('skips and counts the packages of a requirement with an empty id, and writes the rest', async () => {
    const document = results(failed('', packages(pkg('glibc', '2.24'), pkg('perl', '5.24'))), failed('KEEP', packages(pkg('zlib', '1.2'))));
    const { found, skipped } = await build(withImages(document, image('img', 'debian', '9')));
    expect(found).toHaveLength(1);
    expect((dependencyOf(found[0]).package as Obj).name).toBe('zlib');
    expect(skipped).toEqual({ [SKIP_NO_ID]: 2 });
  });

  it('takes, of several images, the one whose baselineRefs names the baseline', async () => {
    const document = doc(baseline('a', failed('A', packages(pkg('x', '1')))), baseline('b', failed('B', packages(pkg('y', '2')))));
    const { found, skipped } = await build(withImages(document, image('img-a', 'alpine', '3.20', 'a'), image('img-b', 'rhel', '8.10', 'b')));
    expect(skipped).toEqual({});
    expect(found.map((v) => [locationOf(v).image, locationOf(v).operating_system])).toEqual([
      ['img-a', 'alpine:3.20'],
      ['img-b', 'rhel:8.10'],
    ]);
  });

  const missing: Array<[string, Obj[], string]> = [
    ['no image', [], SKIP_NO_IMAGE],
    ['an image with no name', [image('', 'debian', '9')], SKIP_NO_IMAGE],
    ['several, none for it', [image('a', 'd', '9'), image('b', 'd', '9')], SKIP_AMBIGUOUS_IMAGE],
    ['several, two for it', [image('a', 'd', '9', 'test'), image('b', 'd', '9', 'test')], SKIP_AMBIGUOUS_IMAGE],
    ['a host is not an image', [{ name: 'h', type: 'host' }], SKIP_NO_IMAGE],
    ['no osName', [image('a', '', '9')], SKIP_NO_OPERATING_SYSTEM],
    ['no osVersion', [image('a', 'debian', '')], SKIP_NO_OPERATING_SYSTEM],
  ];
  it.each(missing)('skips and counts every package with %s', async (_name, images, reason) => {
    const { found, skipped } = await build(withImages(results(failed('R', packages(pkg('x', '1'), pkg('y', '2')))), ...images));
    expect(found).toEqual([]);
    expect(skipped).toEqual({ [reason]: 2 });
  });

  it('takes the only image whatever its baselineRefs', async () => {
    const { found } = await build(withImages(results(failed('R', packages(pkg('x', '1'), pkg('y', '2')))), image('a', 'd', '9', 'elsewhere')));
    expect(found).toHaveLength(2);
  });

  it('skips and counts a package with no version, and a finding with no package', async () => {
    const cpeOnly = { cpe: 'cpe:2.3:a:x:x:1:*:*:*:*:*:*:*' };
    const { found, skipped } = await build(withImages(results(failed('R', packages(pkg('x', '1'), cpeOnly)), failed('S')), image('img', 'debian', '9')));
    expect(found).toHaveLength(1);
    expect(skipped).toEqual({ [SKIP_NO_PACKAGE_VERSION]: 1, [SKIP_NO_PACKAGE]: 1 });
  });

  it('skips and counts a package with a name but no version', async () => {
    const nameOnly = { name: 'perl', ecosystem: 'generic' };
    const { found, skipped } = await build(withImages(results(failed('R', packages(pkg('glibc', '2.24'), nameOnly))), image('img', 'debian', '9')));
    expect(found).toHaveLength(1);
    expect(dependencyOf(found[0])).toEqual({ package: { name: 'glibc' }, version: '2.24' });
    expect(skipped).toEqual({ [SKIP_NO_PACKAGE_VERSION]: 1 });
  });

  it('names a package by its purl and writes a repeat once', async () => {
    const purl = { purl: 'pkg:deb/debian/glibc@2.24?distro=debian-9' };
    const { found } = await build(withImages(results(failed('R', packages(purl, purl))), image('img', 'debian', '9')));
    expect(found).toHaveLength(1);
    expect(dependencyOf(found[0])).toEqual({ package: { name: 'glibc' }, version: '2.24' });
  });

  it.each([
    ['pkg:apk/alpine/apk-tools@2.10.4-r3?arch=x86_64', 'apk-tools'],
    ['pkg:deb/debian/glibc@2.24', 'glibc'],
    ['pkg:rpm/redhat/openssl@1.1.1k', 'openssl'],
    ['pkg:RPM/redhat/curl@7.61.1', 'curl'],
    ['pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', 'org.apache.logging.log4j/log4j-core'],
    ['pkg:npm/%40babel/core@7.0.0', '@babel/core'],
    ['pkg:apk/busybox@1.31.1', 'busybox'],
  ])('names %s as %s: an operating-system purl drops its namespace', async (purl, want) => {
    const { found } = await build(withImages(results(failed('R', packages({ purl }))), image('img', 'alpine', '3.11.3')));
    expect(found).toHaveLength(1);
    expect((dependencyOf(found[0]).package as Obj).name).toBe(want);
  });

  it('restores a GitLab Container Scanning record\'s own location', async () => {
    const { found, skipped } = await build(fromGitLab('container_scanning', record(CONTAINER_RECORD)(failed('R', packages(pkg('other', '9'))))));
    expect(skipped).toEqual({});
    expect(found).toHaveLength(1);
    expect(found[0]?.id).toBe('c1');
    expect(locationOf(found[0]).image).toBe('gl-img');
    expect(found[0]?.severity).toBe('High');
  });

  const unusable: Array<[string, Obj]> = [
    ['no image', { operating_system: 'd:9', dependency: { package: { name: 'g' }, version: '1' } }],
    ['no operating_system', { image: 'i', dependency: { package: { name: 'g' }, version: '1' } }],
    ['no version', { image: 'i', operating_system: 'd:9', dependency: { package: { name: 'g' } } }],
  ];
  it.each(unusable)('derives a finding whose record has %s', async (_name, location) => {
    const content = JSON.stringify({ id: 'c', identifiers: [{ type: 'cve', name: 'C', value: 'C' }], location });
    const { found, skipped } = await build(fromGitLab('container_scanning', record(content)(failed('R'))));
    expect(found).toEqual([]);
    expect(skipped).toEqual({ [SKIP_NO_PACKAGE]: 1 });
  });

  it('does not restore a SAST document\'s record', async () => {
    const sast = withImages(fromGitLab('sast', record(CONTAINER_RECORD)(failed('R', packages(pkg('x', '1'))))), image('img', 'debian', '9'));
    const { found } = await build(sast);
    expect(locationOf(found[0]).image).toBe('img');
  });

  it('writes no dependency_files at any version', async () => {
    const document = withImages(results(failed('R', packages(pkg('x', '1')))), image('img', 'debian', '9'));
    for (const version of VERSIONS) {
      const report = JSON.parse(await exportReport(JSON.stringify(document), 'container_scanning', CONVERTER, '9.9.9', { version }, SCHEMAS)) as Obj;
      expect(report).not.toHaveProperty('dependency_files');
      expect((report.scan as Obj).type).toBe('container_scanning');
    }
  });
});

describe('Container Scanning, a GitLab-origin record', () => {
  const named = JSON.stringify({ ...(JSON.parse(CONTAINER_RECORD) as Obj), name: 'Named' });
  const names: Array<[string, string, string, string | undefined]> = [
    ['no name, the id as title', 'c1', CONTAINER_RECORD, undefined],
    ['no name, a changed title', 'glibc on gl-img', CONTAINER_RECORD, 'glibc on gl-img'],
    ['named', 'Named', named, 'Named'],
  ];
  it.each(names)('writes the name GitLab would title it by: %s', async (_case, title, content, want) => {
    const { found } = await build(fromGitLab('container_scanning', record(content)(failed('R', { title }))));
    expect(found).toHaveLength(1);
    if (want === undefined) expect(found[0]).not.toHaveProperty('name');
    else expect(found[0]?.name).toBe(want);
  });

  it('restores its own details, without a details["hdf"] it carried', async () => {
    const vendor = { name: 'Vendor Status', type: 'text', value: 'affected' };
    const content = JSON.stringify({
      ...(JSON.parse(CONTAINER_RECORD) as Obj),
      details: { vendor_status: vendor, hdf: { name: 'HDF requirement', type: 'code', lang: 'json', value: '{}' } },
    });
    const document = fromGitLab('container_scanning', record(content)(failed('R')));
    const { found } = await build(document);
    expect(found[0]?.details).toEqual({ vendor_status: vendor });

    const report = JSON.parse(await exportReport(JSON.stringify(document), 'container_scanning', CONVERTER, '9.9.9', { hdfDetails: true }, SCHEMAS)) as Obj;
    const details = (report.vulnerabilities as Obj[])[0]?.details as Obj;
    expect(details.vendor_status).toEqual(vendor);
    expect((details.hdf as Obj).value).not.toBe('{}');
  });
});
