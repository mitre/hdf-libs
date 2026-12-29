// Mirrors shared/go/gitlabreport/report_test.go: the same cases, the same
// expected values, so the two builders are held to one contract.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { baseline, doc, req, results } from '@mitre/hdf-schema/testhdf';

const results_ = results;
import type { EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import {
  DEFAULT_VERSION,
  SKIP_NO_ID,
  EmptyReportError,
  VERSIONS,
  buildCodeQuality,
  buildReport,
  checkCodeQuality,
  exportCodeQuality,
  exportReport,
  packages,
  rfc3339,
  runDuration,
  slug,
  type Kind,
  type Options,
} from './gitlabreport.js';
import { asMap } from './exportmap.js';
import sast1507 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.0.7.json';
import sast1514 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.1.4.json';
import sast1525 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.2.5.json';
import ds1507 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.0.7.json';
import ds1514 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.1.4.json';
import ds1525 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.2.5.json';

type Obj = Record<string, unknown>;
const CONVERTER = 'hdf-to-gitlab-test';
const SCHEMAS: Record<Kind, Record<string, object>> = {
  sast: { '15.0.7': sast1507, '15.1.4': sast1514, '15.2.5': sast1525 },
  dependency_scanning: { '15.0.7': ds1507, '15.1.4': ds1514, '15.2.5': ds1525 },
};
const FAR_FUTURE = '2099-12-31T00:00:00Z';

async function exported(kind: Kind, document: HDFResults, options: Options = {}): Promise<Obj> {
  return JSON.parse(await exportReport(JSON.stringify(document), kind, CONVERTER, '9.9.9', options, SCHEMAS[kind])) as Obj;
}

async function vulns(kind: Kind, document: HDFResults, options: Options = {}): Promise<Obj[]> {
  return (await exported(kind, document, options)).vulnerabilities as Obj[];
}

/** The report an export of only unwritable open findings comes with. */
async function emptied(p: Promise<string>): Promise<Obj> {
  const e: unknown = await p.then(() => undefined, (err: unknown) => err);
  expect(e).toBeInstanceOf(EmptyReportError);
  return JSON.parse((e as EmptyReportError).output) as Obj;
}

async function emptyExported(kind: Kind, document: HDFResults, options: Options = {}): Promise<Obj> {
  return emptied(exportReport(JSON.stringify(document), kind, CONVERTER, '9.9.9', options, SCHEMAS[kind]));
}

function failed(id: string, extra: Partial<EvaluatedRequirement> & Obj = {}, opts: Parameters<typeof req>[1] = {}): EvaluatedRequirement {
  return { ...req(id, { status: 'failed', ...opts }), sourceLocation: { ref: 'src/app.py', line: 1 }, ...extra } as EvaluatedRequirement;
}

function at(ref: string, line: number): Obj {
  return { sourceLocation: { ref, line } };
}

/** ADR-0027 Decision 2's repository-path cases, shared with Go. */
interface RepoPathCase {
  name: string;
  ref: string;
  root: string;
  file?: string;
  moved?: boolean;
  reason?: string;
}
const table = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'gitlab-repo-path-cases.json'), 'utf-8')
) as { cases: RepoPathCase[] };

/** A GitLab vulnerability on the first result, as gitlab-to-hdf writes it. */
function record(content: string, extra: Obj = {}): (r: EvaluatedRequirement) => EvaluatedRequirement {
  return (r) => {
    const [first, ...rest] = r.results;
    const rawSourceRecord = { content, encoding: 'utf-8', mediaType: 'application/json', pointer: '/vulnerabilities/0', ...extra };
    return { ...r, results: [{ ...first, rawSourceRecord }, ...rest] } as EvaluatedRequirement;
  };
}

function gitlabScan(kind: Kind, start = '2020-01-02T03:04:05'): Obj {
  return {
    gitlab: {
      scan: {
        type: kind,
        status: 'success',
        start_time: start,
        end_time: '2020-01-02T03:05:05',
        scanner: { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } },
        analyzer: { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } },
      },
    },
  };
}

/** A document gitlab-to-hdf wrote from a report of type kind. */
function fromGitLab(kind: Kind, ...reqs: EvaluatedRequirement[]): HDFResults {
  const document = results(...reqs);
  document.extensions = { passthrough: gitlabScan(kind) };
  return document;
}

afterEach(() => vi.restoreAllMocks());


describe('export errors', () => {
  const input = JSON.stringify(results(failed('R')));
  it('never writes an invalid report', async () => {
    const broken = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      required: ['never'],
      properties: {
        vulnerabilities: {
          items: { properties: { cvss_vectors: { items: { oneOf: [{ properties: { vector: { pattern: '^x$', minLength: 1, maxLength: 2 } } }] } } } },
        },
      },
    };
    await expect(exportReport(input, 'sast', CONVERTER, '', {}, { '15.0.7': broken })).rejects.toThrow(
      "hdf-to-gitlab-test: the report does not validate against GitLab schema 15.0.7:\n  / must have required property 'never'"
    );
  });

  it('reports schema problems', async () => {
    await expect(exportReport(input, 'sast', CONVERTER, '', {}, {})).rejects.toThrow('no vendored schema for 15.0.7');
    await expect(exportReport(input, 'sast', CONVERTER, '', {}, { '15.0.7': {} })).rejects.toThrow(
      'reading the cvss_vectors patterns of schema 15.0.7: no cvss_vectors forms found'
    );
    await expect(exportReport('{}', 'sast', CONVERTER, '', {}, SCHEMAS.sast)).rejects.toThrow();
  });
});

describe('what is written', () => {
  it('skips a failure with no file, counted and warned', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const noFile = req('NOFILE', { status: 'failed' });
    expect(await vulns('sast', results(failed('R'), noFile, noFile))).toHaveLength(1);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with no file');
    const built = await buildReport(JSON.stringify(results(noFile)), 'sast', CONVERTER, '', {}, sast1507);
    expect(built.skipped).toEqual({ 'no file': 1 });
  });

  it('counts a skip per finding not written, even when the requirement wrote others', async () => {
    const results = ['a', 'b', 'c'].map((codeDesc) => ({ status: 'failed', codeDesc, startTime: '2020-01-01T00:00:00Z' }));
    const partial = {
      ...req('R', { status: 'failed' }),
      results,
      tags: {
        'sarif-results': [
          { location: { ref: 'a.py', region: { startLine: 3 } } },
          { location: { region: { startLine: 4 } } },
          { location: { region: { startLine: 5 } } },
        ],
      },
    } as EvaluatedRequirement;
    const built = await buildReport(JSON.stringify(results_(partial)), 'sast', CONVERTER, '', {}, sast1507);
    expect(built.document.vulnerabilities).toHaveLength(1);
    expect(built.skipped).toEqual({ 'no file': 2 });

    const twoPlaces = failed('D', {
      results: results.slice(0, 2),
      tags: { 'sarif-results': [{ location: { ref: 'package-lock.json' } }, { location: { ref: 'yarn.lock' } }] },
    });
    const ds = await buildReport(JSON.stringify(results_(twoPlaces)), 'dependency_scanning', CONVERTER, '', {}, ds1507);
    expect(ds.skipped).toEqual({ 'no affected package (as with a license finding)': 1 });
  });

  it('writes only requirements whose effective status is failed', async () => {
    const waived = failed('WAIVED', {
      statusOverrides: [
        {
          type: 'waiver',
          status: 'passed',
          reason: 'accepted',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    });
    const notReviewed = { ...req('NR'), ...at('a.py', 1) } as EvaluatedRequirement;
    const v = await vulns('sast', results(failed('R'), waived, notReviewed));
    expect(v.map((x) => x.name)).toEqual(['R']);
  });

  const overridden = (id: string, type: string, status: string | undefined, reason: string): EvaluatedRequirement =>
    failed(id, {
      statusOverrides: [
        {
          type,
          ...(status === undefined ? {} : { status }),
          reason,
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    });

  it('flags a false positive, omits and counts every other override that clears a failure', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const v = await vulns(
      'sast',
      results(
        overridden('FP', 'falsePositive', 'notApplicable', 'the input is a constant'),
        overridden('WAIVED', 'waiver', 'passed', 'accepted'),
        overridden('ATTESTED', 'attestation', 'passed', 'checked by hand'),
        overridden('INHERITED', 'inherited', 'passed', 'provider control'),
        overridden('OPREQ', 'operationalRequirement', undefined, 'needed'),
        overridden('POAM', 'poam', 'failed', 'fix scheduled')
      )
    );
    expect(v.map((x) => x.name)).toEqual(['FP', 'OPREQ', 'POAM']);
    expect(v[0]!.flags).toEqual([{ type: 'flagged-as-likely-false-positive', origin: 'hdf', description: 'the input is a constant' }]);
    expect(v[2]).not.toHaveProperty('flags');
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 1 with a waiver in force, 1 with an attestation in force, 1 with an inherited in force'
    );
  });

  it('counts no override that cleared a requirement with no finding to write', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const waived = results(overridden('WAIVED', 'waiver', 'passed', 'accepted'));
    const built = await buildReport(JSON.stringify(waived), 'dependency_scanning', CONVERTER, '', {}, ds1507);
    expect(built.skipped).toEqual({ 'no affected package (as with a license finding)': 1 });
    await vulns('dependency_scanning', waived);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no affected package (as with a license finding)');
  });

  it('describes a false positive with no reason', async () => {
    const v = await vulns('sast', results(overridden('FP', 'falsePositive', 'passed', '')));
    expect(v[0]!.flags).toEqual([{ type: 'flagged-as-likely-false-positive', origin: 'hdf', description: 'HDF falsePositive override' }]);
  });

  it('skips a location that is not a file: a URI scheme, but not a drive letter', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const v = await vulns(
      'sast',
      results(
        failed('URL', at('https://example.com/login', 0)),
        failed('HTTP', at('http://zero.webappsecurity.com/', 0)),
        failed('ARN', at('arn:aws:config:us-east-1:123456789012:config-rule/config-rule-7hytm9', 0)),
        failed('WINDOWS', at('C:\\src\\app.cs', 3)),
        failed('PLAIN', at('src/app.py', 4))
      )
    );
    expect(v.map((x) => x.name)).toEqual(['WINDOWS', 'PLAIN']);
    expect(v[0]!.location).toEqual({ file: 'src/app.cs', start_line: 3 });
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 3 with a location that is not a file');
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given'
    );
  });

  it("reads ScoutSuite's configuration paths as not files", async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const document = { ...results(failed('TRAIL', at('cloudtrail.regions.id.trails.id', 0))), generator: { name: 'scoutsuite-to-hdf', version: '1.0.0' } };
    expect((await emptyExported('sast', document)).vulnerabilities).toEqual([]);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with a location that is not a file');
  });

  it('writes every baseline, or the one named', async () => {
    const document = doc(baseline('site-a', failed('A')), baseline('site-b', failed('B')));
    expect(await vulns('sast', document)).toHaveLength(2);
    expect((await vulns('sast', document, { baseline: 'site-b' })).map((x) => x.name)).toEqual(['B']);
    await expect(exported('sast', document, { baseline: 'site-c' })).rejects.toThrow(
      'hdf-to-gitlab-test: no baseline named "site-c"; the document has: site-a, site-b'
    );
  });

  it('writes each supported version and refuses others', async () => {
    const document = results(failed('R'));
    for (const version of VERSIONS) expect((await exported('sast', document, { version })).version).toBe(version);
    expect((await exported('sast', document)).version).toBe(DEFAULT_VERSION);
    await expect(exported('sast', document, { version: '15.0.6' })).rejects.toThrow(
      'hdf-to-gitlab-test: unsupported GitLab report schema version "15.0.6"; supported: 15.0.7, 15.1.4, 15.2.5'
    );
  });
});

describe('scan', () => {
  it('names the tool as scanner and the exporter as analyzer', async () => {
    const document = results(failed('R'));
    document.tool = { name: 'SonarQube Server', version: '10.4' };
    const scan = (await exported('sast', document)).scan as Obj;
    expect(scan.scanner).toEqual({ id: 'sonarqube-server', name: 'SonarQube Server', version: '10.4', vendor: { name: 'MITRE' } });
    expect(scan.analyzer).toEqual({ id: 'hdf', name: 'hdf-to-gitlab-test', version: '9.9.9', vendor: { name: 'MITRE' } });
    expect(scan.type).toBe('sast');
    expect(scan.status).toBe('success');

    document.tool = { name: 'Snyk' };
    expect(((await exported('sast', document)).scan as Obj).scanner).toMatchObject({ version: 'unknown' });
    delete document.tool;
    expect(((await exported('sast', document)).scan as Obj).scanner).toEqual({
      id: 'testhdf',
      name: 'testhdf',
      version: '0.0.0',
      vendor: { name: 'MITRE' },
    });
    expect(slug('+++')).toBe('+++');
  });

  it('spans the results, else the timestamp', async () => {
    const timed = (startTime: string, runTime: number) => [{ status: 'failed', codeDesc: 'x', startTime, runTime }];
    const document = results(
      failed('A', { results: timed('2024-03-01T10:00:05Z', 2.5) }),
      failed('B', { results: timed('2024-03-01T09:59:00+01:00', 0) })
    );
    const scan = (await exported('sast', document)).scan as Obj;
    expect(scan.start_time).toBe('2024-03-01T08:59:00');
    expect(scan.end_time).toBe('2024-03-01T10:00:07');

    const empty = doc(baseline('b'));
    empty.timestamp = '2024-05-06T07:08:09Z';
    expect((await exported('sast', empty)).scan).toMatchObject({ start_time: '2024-05-06T07:08:09', end_time: '2024-05-06T07:08:09' });
    expect((await exported('sast', doc(baseline('b')))).scan).toMatchObject({
      start_time: '0001-01-01T00:00:00',
      end_time: '0001-01-01T00:00:00',
    });
  });
});

describe('severity', () => {
  const origin = '{"id":"abc","severity":"Info","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';
  const reScored = {
    statusOverrides: [
      {
        type: 'riskAdjustment',
        impact: { value: 0.95 },
        reason: 're-scored',
        appliedAt: '2020-01-01T00:00:00Z',
        expiresAt: FAR_FUTURE,
        appliedBy: { type: 'simple', identifier: 'test' },
      },
    ],
  };
  const cases: Array<[string, Obj, Parameters<typeof req>[1], string]> = [
    ['impact override in force wins', reScored, { impact: 0.3 }, 'Critical'],
    ['GitLab-origin severity next', {}, { impact: 0.7 }, 'Info'],
    ['structured severity next', {}, { impact: 0.3, severity: 'high' }, 'High'],
    ['unrated marker is Unknown', {}, { impact: 0.5, tags: { severity_rating: 'unrated' } }, 'Unknown'],
    ['impact 0.9 is Critical', {}, { impact: 0.9 }, 'Critical'],
    ['impact 0.7 is High', {}, { impact: 0.7 }, 'High'],
    ['impact 0.5 is Medium', {}, { impact: 0.5 }, 'Medium'],
    ['impact 0.3 is Low', {}, { impact: 0.3 }, 'Low'],
    ['impact 0 is Info', {}, { impact: 0 }, 'Info'],
  ];
  it.each(cases)('%s', async (name, extra, opts, want) => {
    const r = failed('R', extra, opts);
    const v = await vulns('sast', fromGitLab('sast', name === 'GitLab-origin severity next' ? record(origin)(r) : r));
    expect(v).toHaveLength(1);
    expect(v[0]?.severity).toBe(want);
  });
});

describe('untrusted severity', () => {
  it('ignores a GitLab-origin severity the scale does not hold, inherited names included', async () => {
    const origin = '{"id":"abc","severity":"constructor","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';
    const v = await vulns('sast', fromGitLab('sast', record(origin)(failed('R', {}, { impact: 0.7 }))));
    expect(v[0]?.severity).toBe('High');
  });
});

describe('identifiers and CVSS', () => {
  it('lists the requirement first, then CWE and CVE', async () => {
    const cvss = [
      { version: '3.1', source: 'CVE-2021-44228', baseVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
      { version: '3.1', source: 'CVE-2021-44228' },
      { version: '3.1', source: 'GHSA-jfh8-c2jp-5v3q' },
    ];
    const v = await vulns('sast', results(failed('RULE-9', { cvss }, { cwe: ['CWE-502'] })));
    expect(v[0]?.identifiers).toEqual([
      { type: 'hdf_requirement', name: 'RULE-9', value: 'RULE-9' },
      { type: 'cwe', name: 'CWE-502', value: '502' },
      { type: 'cve', name: 'CVE-2021-44228', value: 'CVE-2021-44228' },
    ]);
    expect(v[0]?.cvss_vectors).toEqual([{ vendor: 'unknown', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }]);
  });

  it('admits the vector forms each version admits', async () => {
    const v4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
    const v2 = 'AV:N/AC:L/Au:N/C:P/I:P/A:P';
    const cvss = [
      { version: '4.0', baseVector: v4 },
      { version: '2.0', baseVector: v2 },
      { version: '3.1', baseVector: 'not a vector' },
    ];
    const document = results(failed('R', { cvss }));
    expect((await vulns('sast', document, { version: '15.0.7' }))[0]?.cvss_vectors).toEqual([{ vendor: 'unknown', vector: v2 }]);
    expect((await vulns('sast', document, { version: '15.2.5' }))[0]?.cvss_vectors).toEqual([
      { vendor: 'unknown', vector: v4 },
      { vendor: 'unknown', vector: v2 },
    ]);
  });

  it('writes at most ten vectors', async () => {
    const cvss = Array.from({ length: 12 }, () => ({ version: '2.0', baseVector: 'AV:N/AC:L/Au:N/C:P/I:P/A:P' }));
    expect((await vulns('sast', results(failed('R', { cvss }))))[0]?.cvss_vectors).toHaveLength(10);
  });
});

describe('text fields and details', () => {
  it('caps name and solution at GitLab limits, keeping the full text in details', async () => {
    const long = 'é'.repeat(300);
    const v = await vulns('sast', results(failed('R', {}, { title: long, addDesc: [['fix', 'x'.repeat(7001)]] })), { hdfDetails: true });
    expect(v[0]?.name).toBe(`${'é'.repeat(254)}…`);
    expect(v[0]?.solution).toBe(`${'x'.repeat(6999)}…`);
    const carried = JSON.parse(((v[0]?.details as Obj).hdf as Obj).value as string) as Obj;
    expect(carried.title).toBe(long);
  });

  it('writes no details and no tracking unless asked', async () => {
    const v = await vulns('sast', results(failed('R'), failed('S')));
    expect(v).toHaveLength(2);
    for (const vuln of v) {
      expect(vuln).not.toHaveProperty('details');
      expect(vuln).not.toHaveProperty('tracking');
    }
  });

  it("carries a requirement once, on its first finding, and names it in each finding's primary identifier", async () => {
    const twoPlaces = failed('R', {
      results: [
        { status: 'failed', codeDesc: 'a', startTime: '2020-01-01T00:00:00Z' },
        { status: 'failed', codeDesc: 'b', startTime: '2020-01-01T00:00:00Z' },
      ],
      tags: { 'sarif-results': [{ location: { ref: 'a.py', line: 1 } }, { location: { ref: 'b.py', line: 2 } }] },
    });
    const v = await vulns('sast', results(twoPlaces, failed('S')), { hdfDetails: true });
    expect(v).toHaveLength(3);
    expect(v[0]).toHaveProperty('details');
    expect(v[1]).not.toHaveProperty('details');
    expect(v[2]).toHaveProperty('details');
    expect((v[1]!.identifiers as Obj[])[0]).toEqual({ type: 'hdf_requirement', name: 'R', value: 'R' });
  });

  it('carries the whole requirement canonically, byte for byte with Go', async () => {
    const v = await vulns('sast', results(failed('R', {}, { title: 'T' })), { hdfDetails: true });
    expect((v[0]?.details as Obj).hdf).toEqual({
      name: 'HDF requirement',
      type: 'code',
      lang: 'json',
      value:
        '{"descriptions":[{"data":"R","label":"default"}],"id":"R","impact":0,"results":[{"codeDesc":"R","startTime":"2020-01-01T00:00:00Z","status":"failed"}],"sourceLocation":{"line":1,"ref":"src/app.py"},"tags":{},"title":"T"}',
    });
  });

  it('gives the id Go gives', async () => {
    const v = await vulns('sast', doc(baseline('scan', failed('RULE-1', at('src/app.py', 12)))));
    expect(v[0]?.id).toBe('2fff0d44-7b29-82a7-acbd-64bd9b0143e9');
  });
});

describe('locations', () => {
  it('writes one finding per failed result location, without repeats', async () => {
    const r = failed('R', {
      results: ['failed', 'passed', 'failed', 'failed'].map((status, i) => ({
        status,
        codeDesc: String(i),
        startTime: '2020-01-01T00:00:00Z',
      })),
      tags: {
        'sarif-results': [
          { location: { ref: 'a.py', region: { startLine: 3, endLine: 5 } } },
          { location: { ref: 'b.py', region: { startLine: 9 } } },
          { location: { ref: 'c.py', region: { startLine: 7 } } },
          { location: { ref: 'c.py', region: { startLine: 7 } } },
        ],
      },
    });
    const v = await vulns('sast', results(r));
    expect(v.map((x) => x.location)).toEqual([
      { file: 'a.py', start_line: 3, end_line: 5 },
      { file: 'c.py', start_line: 7 },
    ]);
    expect(v[0]?.id).not.toBe(v[1]?.id);
  });

  it('takes end_line from the region tag', async () => {
    const v = await vulns('sast', results(failed('R', { ...at('a.py', 4), tags: { 'sarif-region': { endLine: 6 } } })));
    expect(v[0]?.location).toEqual({ file: 'a.py', start_line: 4, end_line: 6 });
  });
});

describe('dependency scanning', () => {
  it('never writes a manifest from a requirement sourceLocation', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const trivy = failed('CVE-2021-23337', {
      ...at('home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar', 0),
      affectedPackages: [{ name: 'lodash', version: '4.17.20', ecosystem: 'npm' }],
    });
    expect((await emptyExported('dependency_scanning', results(trivy, failed('R'), req('NOFILE', { status: 'failed' })))).vulnerabilities).toEqual([]);
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 3 failed finding(s) not written: 1 with a package with no sourceTree location, 2 with no affected package (as with a license finding)'
    );
  });

  it('writes dependency_files only at 15.0.7', async () => {
    const document = results(failed('R', { affectedPackages: [{ purl: 'pkg:pypi/django@1.11' }] }));
    expect((await emptyExported('dependency_scanning', document)).dependency_files).toEqual([]);
    expect(await emptyExported('dependency_scanning', document, { version: '15.1.4' })).not.toHaveProperty('dependency_files');
    const files = [{ path: 'requirements.txt', package_manager: 'pip', dependencies: [] }];
    document.extensions = { passthrough: { gitlab: { dependency_files: files } } };
    expect((await emptyExported('dependency_scanning', document)).dependency_files).toEqual(files);
  });
});

describe('GitLab origin', () => {
  it('restores the vulnerability and the scan', async () => {
    const origin = JSON.stringify({
      id: '8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001',
      severity: 'Unknown',
      identifiers: [{ type: 'gemnasium', name: 'Gemnasium-1', value: '1' }],
      location: { file: 'yarn.lock', dependency: { package: { name: 'debug' }, version: '1.0.5' } },
    });
    const scan = {
      type: 'dependency_scanning',
      status: 'success',
      start_time: '2020-01-02T03:04:05',
      end_time: '2020-01-02T03:05:05',
      scanner: { id: 'gemnasium', name: 'gemnasium', version: '3.10.7', vendor: { name: 'GitLab' } },
      analyzer: { id: 'gemnasium', name: 'gemnasium', version: '3.10.7', vendor: { name: 'GitLab' } },
    };
    const document = results(record(origin)(failed('8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001', {}, { impact: 0.5 })));
    document.extensions = { passthrough: { gitlab: { scan } } };
    const report = await exported('dependency_scanning', document);
    const v = report.vulnerabilities as Obj[];
    expect(v).toHaveLength(1);
    expect(v[0]).toMatchObject({
      id: '8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0001',
      severity: 'Unknown',
      identifiers: [{ type: 'gemnasium', name: 'Gemnasium-1', value: '1' }],
      location: { file: 'yarn.lock', dependency: { package: { name: 'debug' }, version: '1.0.5' } },
    });
    expect(report.scan).toMatchObject({ type: 'dependency_scanning', scanner: scan.scanner, start_time: '2020-01-02T03:04:05' });
  });

  it.each([
    ['not JSON', "describe file('x') do end"],
    ['invalid JSON', '{not json'],
    ['no identifiers', '{"id":"a","identifiers":[],"location":{"file":"a.py"}}'],
    ['no file', '{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{}}'],
    ['SAST record in DS', '{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}'],
  ])('skips a Dependency Scanning finding whose record is unusable: %s', async (_name, content) => {
    const r = record(content)(failed('R', { affectedPackages: [{ purl: 'pkg:npm/x@1' }] }));
    const built = await buildReport(JSON.stringify(fromGitLab('dependency_scanning', r)), 'dependency_scanning', CONVERTER, '', {}, ds1507);
    expect(built.document.vulnerabilities).toEqual([]);
    expect(built.skipped).toEqual({ 'a package with no sourceTree location': 1 });
  });

  const lowRecord = '{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';

  it('reads the record from results[].rawSourceRecord, never from code', async () => {
    expect((await vulns('sast', fromGitLab('sast', record(lowRecord)(failed('R')))))[0]?.id).toBe('o');
    expect((await vulns('sast', fromGitLab('sast', failed('R', {}, { code: lowRecord }))))[0]?.id).not.toBe('o');
  });

  it('restores the record\'s CVSS vectors with their vendor, filtered by the target version', async () => {
    const v31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const v40 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
    const origin = JSON.stringify({
      id: '8bcd5e3c-6f6e-4a39-a1ea-1b0a2c4f0002',
      identifiers: [{ type: 'cve', name: 'CVE-2023-41419', value: 'CVE-2023-41419' }],
      location: { file: 'requirements.txt', dependency: { package: { name: 'gevent' }, version: '1.2.2' } },
      cvss_vectors: [{ vendor: 'GitHub', vector: v40 }, { vendor: 'NVD', vector: v31 }],
    });
    const cvss = [{ version: '4.0', baseVector: v40 }, { version: '3.1', baseVector: v31 }];
    const document = fromGitLab('dependency_scanning', record(origin)(failed('R', { cvss })));
    for (const version of ['15.0.7', '15.1.4']) {
      expect((await vulns('dependency_scanning', document, { version }))[0]?.cvss_vectors, version).toEqual([{ vendor: 'NVD', vector: v31 }]);
    }
    expect((await vulns('dependency_scanning', document, { version: '15.2.5' }))[0]?.cvss_vectors).toEqual([
      { vendor: 'GitHub', vector: v40 },
      { vendor: 'NVD', vector: v31 },
    ]);
  });

  it('restores at most ten of the record\'s CVSS vectors', async () => {
    const origin = JSON.stringify({
      id: 'abc',
      identifiers: [{ type: 'x', name: 'x', value: 'x' }],
      location: { file: 'a.py' },
      cvss_vectors: Array.from({ length: 12 }, () => ({ vendor: 'NVD', vector: 'AV:N/AC:L/Au:N/C:P/I:P/A:P' })),
    });
    expect((await vulns('sast', fromGitLab('sast', record(origin)(failed('R')))))[0]?.cvss_vectors).toHaveLength(10);
  });

  it('falls back to the requirement\'s CVSS when the record carries no vectors', async () => {
    const v31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
    const origin = '{"id":"abc","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';
    const document = fromGitLab('sast', record(origin)(failed('R', { cvss: [{ version: '3.1', baseVector: v31 }] })));
    expect((await vulns('sast', document))[0]?.cvss_vectors).toEqual([{ vendor: 'unknown', vector: v31 }]);
  });

  it('restores a record only into its own report type, and the scan with it', async () => {
    const report = await exported('sast', fromGitLab('dependency_scanning', record(lowRecord)(failed('R'))));
    expect((report.vulnerabilities as Obj[])[0]?.id).not.toBe('o');
    expect(((report.scan as Obj).analyzer as Obj).id).toBe('hdf');
  });

  it("does not read another importer's rawSourceRecord as a GitLab record", async () => {
    expect((await vulns('sast', results(record(lowRecord)(failed('R')))))[0]?.id).not.toBe('o');
    const document = results(record(lowRecord)(failed('R')));
    document.extensions = { passthrough: { gitlab: { dependency_files: [] } } };
    expect((await vulns('sast', document))[0]?.id).not.toBe('o');
  });

  it.each([
    ['base64', { encoding: 'base64' }],
    ['not JSON', { mediaType: 'text/plain' }],
  ])('reads only a UTF-8 JSON record: %s', async (_name, extra) => {
    expect((await vulns('sast', fromGitLab('sast', record(lowRecord, extra)(failed('R')))))[0]?.id).not.toBe('o');
  });

  it('reads the first result carrying a record', async () => {
    const r = record(lowRecord)(failed('R'));
    const second = { ...r, results: [{ status: 'failed', codeDesc: 'first', startTime: '2020-01-01T00:00:00Z' }, ...r.results] } as EvaluatedRequirement;
    expect((await vulns('sast', fromGitLab('sast', second)))[0]?.id).toBe('o');
  });
});

// Mirrors the Go tests added after review #4's mutation run: each guards a
// behaviour no earlier test caught when removed.
describe('behaviours pinned after mutation testing', () => {
  it.each([
    ['empty id', '{"id":"","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}'],
    ['no identifiers', '{"id":"a","identifiers":[],"location":{"file":"a.py"}}'],
    ['no file', '{"id":"a","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"start_line":3}}'],
  ])('falls back from an unusable SAST origin: %s', async (_name, code) => {
    const v = await vulns('sast', results(failed('R', {}, { code })));
    expect(v).toHaveLength(1);
    expect(v[0]?.id).not.toBe('a');
    expect(v[0]?.location).toEqual({ file: 'src/app.py', start_line: 1 });
  });

  it('reads a CVE id whatever its case', async () => {
    const v = await vulns('sast', results(failed('R', { cvss: [{ version: '3.1', source: 'cve-2021-44228' }] })));
    expect(v[0]?.identifiers).toContainEqual({ type: 'cve', name: 'cve-2021-44228', value: 'cve-2021-44228' });
  });

  it('names the analyzer version unknown when none is set', async () => {
    const out = JSON.parse(await exportReport(JSON.stringify(results(failed('R'))), 'sast', CONVERTER, '', {}, SCHEMAS.sast)) as Obj;
    expect(((out.scan as Obj).analyzer as Obj).version).toBe('unknown');
  });

  // The GitLab-origin case is the one a missing raw gate would write, from its record.
  it('writes nothing for a requirement only an override failed (ADR-0027 Decision 2)', async () => {
    const failedByPoam = {
      statusOverrides: [
        {
          type: 'poam',
          status: 'failed',
          reason: 'tracked as a POA&M item',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    };
    const lowOrigin = '{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';
    for (const document of [
      results(failed('R', failedByPoam, { status: 'passed' })),
      fromGitLab('sast', record(lowOrigin)(failed('R', failedByPoam, { status: 'passed' }))),
    ]) {
      const built = await buildReport(JSON.stringify(document), 'sast', CONVERTER, '', {}, sast1507);
      expect(built.document.vulnerabilities).toEqual([]);
      expect(built.skipped).toEqual({});
    }
  });

  it("applies a form's length bounds, not only its pattern", async () => {
    const v = await vulns('sast', results(failed('R', { cvss: [{ version: '2.0', baseVector: 'AV:N' }] })));
    expect(v[0]).not.toHaveProperty('cvss_vectors');
  });

  it('writes the default description', async () => {
    const v = await vulns('sast', results(failed('R', {}, { desc: 'what is wrong' })));
    expect(v[0]?.description).toBe('what is wrong');
  });
});

// Mirrors the Go tests added after review #5's mutation run.
describe('behaviours pinned after the second mutation run', () => {
  it('names a package from its purl over a name field, keeping a version the purl lacks', async () => {
    const r = failed('R', {
      ...at('package-lock.json', 0),
      affectedPackages: [
        { name: 'wrong-name', version: '9.9.9', purl: 'pkg:npm/right-name@1.2.3' },
        { version: '2.0.0', purl: 'pkg:npm/versionless' },
      ],
    });
    const m = asMap(r);
    if (!m) throw new Error('the requirement is not an object');
    expect(packages(m)).toEqual([
      { name: 'right-name', version: '1.2.3' },
      { name: 'versionless', version: '2.0.0' },
    ]);
  });

  it('takes places only from failed results', async () => {
    const r = failed('R', {
      results: ['failed', 'notReviewed', 'passed'].map((status, i) => ({ status, codeDesc: String(i), startTime: '2020-01-01T00:00:00Z' })),
      tags: {
        'sarif-results': [
          { location: { ref: 'a.py', region: { startLine: 1 } } },
          { location: { ref: 'b.py', region: { startLine: 2 } } },
          { location: { ref: 'c.py', region: { startLine: 3 } } },
        ],
      },
    });
    expect((await vulns('sast', results(r))).map((x) => (x.location as Obj).file)).toEqual(['a.py']);
  });

  it('writes no start_line when there is no line', async () => {
    const v = await vulns('sast', results(failed('R', { sourceLocation: { ref: 'a.py' } })));
    expect(v[0]?.location).toEqual({ file: 'a.py' });
  });

  it('puts a re-score through the severity scale', async () => {
    const reScored = {
      statusOverrides: [
        {
          type: 'riskAdjustment',
          impact: { value: 0.5 },
          reason: 're-scored',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    };
    expect((await vulns('sast', results(failed('R', reScored, { impact: 0.9 }))))[0]?.severity).toBe('Medium');
  });

  it('sets the version and variant bits (a name whose raw hash has neither)', async () => {
    const v = await vulns('sast', doc(baseline('scan', failed('RULE-3', at('src/app.py', 12)))));
    expect(v[0]?.id).toBe('cdfe842f-e28c-81d8-bf9c-a502596dd386');
  });

  it('lists skip reasons sorted when they were met in sorted order too', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const r = failed('R', {
      results: ['failed', 'failed'].map((status, i) => ({ status, codeDesc: String(i), startTime: '2020-01-01T00:00:00Z' })),
      tags: { 'sarif-results': [{ location: { ref: 'https://example.com/a' } }, { location: { region: { startLine: 2 } } }] },
    });
    await emptyExported('sast', results(r));
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with a location that is not a file, 1 with no file'
    );
  });

  it('lists skip reasons sorted, whatever order they were met in', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const r = failed('R', {
      results: ['failed', 'failed'].map((status, i) => ({ status, codeDesc: String(i), startTime: '2020-01-01T00:00:00Z' })),
      tags: { 'sarif-results': [{ location: { region: { startLine: 2 } } }, { location: { ref: 'https://example.com/a' } }] },
    });
    await emptyExported('sast', results(r));
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with a location that is not a file, 1 with no file'
    );
  });
});

// Mirrors the Go tests added after review #6's mutation run.
describe('behaviours pinned after the third mutation run', () => {
  it('writes findings in document order across baselines', async () => {
    const v = await vulns('sast', doc(baseline('first', failed('A')), baseline('second', failed('B')), baseline('third', failed('C'))));
    expect(v.map((x) => x.name)).toEqual(['A', 'B', 'C']);
  });

  it('ends the scan at start plus the whole run time, fractions included', async () => {
    const document = results(failed('A', { results: [{ status: 'failed', codeDesc: 'x', startTime: '2024-03-01T10:00:05.7Z', runTime: 0.5 }] }));
    expect((await exported('sast', document)).scan).toMatchObject({ start_time: '2024-03-01T10:00:05', end_time: '2024-03-01T10:00:06' });
  });

  it('writes no dependency_files in a SAST report', async () => {
    expect(await exported('sast', results(failed('R')))).not.toHaveProperty('dependency_files');
  });

  it('ignores affected packages in a SAST report', async () => {
    const v = await vulns('sast', results(failed('R', { ...at('src/app.py', 4), affectedPackages: [{ purl: 'pkg:npm/lodash@4.17.20' }] })));
    expect(v.map((x) => x.location)).toEqual([{ file: 'src/app.py', start_line: 4 }]);
  });
});

// Mirrors the Go tests added after review #7's mutation run.
describe("behaviours pinned after review #7's mutation run", () => {
  const lowOrigin = '{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';

  it('warns about nothing when nothing was skipped', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    await exported('sast', results(failed('R')));
    expect(warn).not.toHaveBeenCalled();
  });

  it('warns about nothing when the report is rejected', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const broken = {
      $schema: 'http://json-schema.org/draft-07/schema#',
      type: 'object',
      required: ['never'],
      properties: {
        vulnerabilities: {
          items: { properties: { cvss_vectors: { items: { oneOf: [{ properties: { vector: { pattern: '^x$', minLength: 1, maxLength: 2 } } }] } } } },
        },
      },
    };
    await expect(
      exportReport(JSON.stringify(results(req('NOFILE', { status: 'failed' }))), 'sast', CONVERTER, '', {}, { '15.0.7': broken })
    ).rejects.toThrow();
    expect(warn).not.toHaveBeenCalled();
  });

  it('puts an override in force before the origin, and the origin before a structured severity', async () => {
    const reScored = {
      statusOverrides: [
        {
          type: 'riskAdjustment',
          impact: { value: 0.95 },
          reason: 're-scored',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    };
    expect((await vulns('sast', fromGitLab('sast', record(lowOrigin)(failed('R', reScored)))))[0]?.severity).toBe('Critical');
    expect((await vulns('sast', fromGitLab('sast', record(lowOrigin)(failed('R', {}, { severity: 'high' })))))[0]?.severity).toBe('Low');
  });

  it('writes one finding for an origin, whatever the locations or packages', async () => {
    const several = {
      results: ['failed', 'failed'].map((status, i) => ({ status, codeDesc: String(i), startTime: '2020-01-01T00:00:00Z' })),
      tags: { 'sarif-results': [{ location: { ref: 'b.py' } }, { location: { ref: 'c.py' } }] },
    };
    expect((await vulns('sast', fromGitLab('sast', record(lowOrigin)(failed('R', several))))).map((x) => x.id)).toEqual(['o']);
    const dsOrigin =
      '{"id":"d","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"yarn.lock","dependency":{"package":{"name":"debug"},"version":"1.0.5"}}}';
    const packages = { affectedPackages: [{ purl: 'pkg:npm/a@1' }, { purl: 'pkg:npm/b@2' }] };
    expect((await vulns('dependency_scanning', fromGitLab('dependency_scanning', record(dsOrigin)(failed('R', packages))))).map((x) => x.id)).toEqual(['d']);
  });

  it('keeps a name at exactly the limit, counted in code points', async () => {
    expect((await vulns('sast', results(failed('R', {}, { title: 'x'.repeat(255) }))))[0]?.name).toBe('x'.repeat(255));
    expect((await vulns('sast', results(failed('R', {}, { title: '𝒳'.repeat(255) }))))[0]?.name).toBe('𝒳'.repeat(255));
  });

  it('collapses and trims separators in the scanner id', () => {
    expect(slug('--Sonar  Qube--')).toBe('sonar-qube');
  });

  it('spans every timed result, passed ones included', async () => {
    const document = results(
      failed('A', { results: [{ status: 'failed', codeDesc: 'x', startTime: '2024-03-01T10:00:00Z' }] }),
      req('B', { results: [{ status: 'passed', codeDesc: 'y', startTime: '2024-03-01T09:00:00Z' }] })
    );
    expect(((await exported('sast', document)).scan as Obj).start_time).toBe('2024-03-01T09:00:00');
  });

  it("leaves HDF's zero time out of the scan span, as Go does", async () => {
    const r = failed('A', {
      results: [
        { status: 'failed', codeDesc: 'x', startTime: '0001-01-01T00:00:00Z' },
        { status: 'failed', codeDesc: 'y', startTime: '2024-03-01T10:00:00Z' },
      ],
    });
    expect(((await exported('sast', results(r))).scan as Obj).start_time).toBe('2024-03-01T10:00:00');
  });

  it('drops a vector longer than its form allows', async () => {
    const long = `CVSS:3.1/${'AV:N/'.repeat(30)}AV:N`;
    expect((await vulns('sast', results(failed('R', { cvss: [{ version: '3.1', baseVector: long }] }))))[0]).not.toHaveProperty('cvss_vectors');
  });

  it('keeps an unparseable carried time rather than inventing one, so the report is not written', async () => {
    const document = results(failed('R'));
    document.extensions = {
      passthrough: {
        gitlab: {
          scan: {
            type: 'sast',
            status: 'success',
            start_time: 'yesterday',
            end_time: '2020-01-02T03:05:05',
            scanner: { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } },
            analyzer: { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } },
          },
        },
      },
    };
    const built = await buildReport(JSON.stringify(document), 'sast', CONVERTER, '', {}, sast1507);
    expect((built.document.scan as Obj).start_time).toBe('yesterday');
    await expect(exported('sast', document)).rejects.toThrow('start_time');
  });

  it('dedupes CVE ids by their exact text', async () => {
    const cvss = [
      { version: '3.1', source: 'CVE-2021-1' },
      { version: '3.1', source: 'cve-2021-1' },
    ];
    expect((await vulns('sast', results(failed('R', { cvss }))))[0]?.identifiers).toHaveLength(3);
  });

  it('writes exactly the document keys, ending in one newline', async () => {
    const out = await exportReport(JSON.stringify(results(failed('R'))), 'sast', CONVERTER, '', {}, SCHEMAS.sast);
    expect(out.endsWith('}\n') && !out.endsWith('\n\n')).toBe(true);
    expect(Object.keys(JSON.parse(out) as Obj).sort()).toEqual(['scan', 'version', 'vulnerabilities']);
  });
});

describe('pinned after the end-to-end run of review #8', () => {
  const rawDoc = (results: string, extra = '') =>
    `{"generator":{"name":"g","version":"1"}${extra},"baselines":[{"name":"b","requirements":[{"id":"R","impact":0.5,"tags":{},` +
    `"descriptions":[{"label":"default","data":"d"}],"sourceLocation":{"ref":"a.py","line":1},"results":${results}}]}]}`;
  const scanOf = async (input: string) => (JSON.parse(await exportReport(input, 'sast', CONVERTER, '', {}, SCHEMAS.sast)) as { scan: Record<string, unknown> }).scan;
  const carried = (start: string) =>
    `,"extensions":{"passthrough":{"gitlab":{"scan":{"type":"sast","status":"success","start_time":"${start}","end_time":"2020-01-02T03:05:05",` +
    `"scanner":{"id":"s","name":"s","version":"1","vendor":{"name":"GitLab"}},"analyzer":{"id":"s","name":"s","version":"1","vendor":{"name":"GitLab"}}}}}}`;
  const one = '[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z"}]';

  it('truncates the end at the second boundary', async () => {
    const scan = await scanOf(rawDoc('[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:02.5Z","runTime":2.4999999999}]'));
    expect(scan.end_time).toBe('2024-03-01T10:00:04');
  });

  it('reads a lowercase t and z as a time', async () => {
    const scan = await scanOf(rawDoc('[{"status":"failed","codeDesc":"x","startTime":"2024-03-01t10:00:00z"}]', ',"timestamp":"2024-03-02T00:00:00Z"'));
    expect(scan.start_time).toBe('2024-03-01T10:00:00');
  });

  it.each(['2024-03-01', '2024-03-01T24:00:00Z', '2024-02-31T00:00:00Z', 'March 1, 2024'])('keeps a carried %s, so the schema refuses it', async (start) => {
    await expect(exportReport(rawDoc(one, carried(start)), 'sast', CONVERTER, '', {}, SCHEMAS.sast)).rejects.toThrow('start_time');
  });

  it.each(['0001-01-01T00:00:00', '0001-01-01T00:00:00Z'])('keeps a carried zero time %s', async (start) => {
    expect((await scanOf(rawDoc(one, carried(start)))).start_time).toBe('0001-01-01T00:00:00');
  });

  it('builds the scanner id from ASCII alone', () => {
    expect(slug('İstanbul Scanner')).toBe('stanbul-scanner');
    expect(slug('my_tool')).toBe('my-tool');
    expect(slug('--a b!!')).toBe('a-b');
  });

  it('starts the span at the earliest start, even when that result ends later', async () => {
    const scan = await scanOf(
      rawDoc('[{"status":"failed","codeDesc":"x","startTime":"2024-03-01T10:00:00Z","runTime":0},{"status":"failed","codeDesc":"y","startTime":"2024-03-01T09:59:00Z","runTime":120}]'),
    );
    expect([scan.start_time, scan.end_time]).toEqual(['2024-03-01T09:59:00', '2024-03-01T10:01:00']);
  });

  it('reads the RFC 3339 grammar and nothing else', () => {
    const iso = (s: string) => {
      const ns = rfc3339(s);
      return ns === undefined ? undefined : `${new Date(Number(ns / 1_000_000n)).toISOString().slice(0, 19)}.${String(ns % 1_000_000_000n).padStart(9, '0')}`;
    };
    expect(iso('2024-03-01T10:00:00Z')).toBe('2024-03-01T10:00:00.000000000');
    expect(iso('2024-03-01t10:00:00z')).toBe('2024-03-01T10:00:00.000000000');
    expect(iso('2024-03-01T10:00:00.1234567891Z')).toBe('2024-03-01T10:00:00.123456789');
    expect(iso('2024-03-01T10:00:00+23:59')).toBe('2024-02-29T10:01:00.000000000');
    expect(iso('2024-03-01T10:00:00-00:00')).toBe('2024-03-01T10:00:00.000000000');
    expect(iso('2024-02-29T10:00:00Z')).toBe('2024-02-29T10:00:00.000000000');
    expect(iso('0000-01-01T00:00:00Z')).toBe('0000-01-01T00:00:00.000000000');
    for (const s of ['', '2024-03-01', '2024-03-01T10:00:00', '2024-03-01 10:00:00Z', '2024-03-01T10:00:00+0000', '2024-03-01T10:00:00+24:00',
      '2024-03-01T10:00:00+23:60', '2023-02-29T10:00:00Z', '2024-04-31T10:00:00Z', '2024-03-01T23:59:60Z', '2024-03-01T24:00:00Z',
      '2024-13-01T00:00:00Z', '2024-00-01T00:00:00Z', '2024-03-00T00:00:00Z',
      '2024-03-32T00:00:00Z', '2024-03-01T10:60:00Z', 'Fri, 01 Mar 2024 10:00:00 GMT', ' 2024-03-01T10:00:00Z']) {
      expect(rfc3339(s), s).toBeUndefined();
    }
  });

  it('converts run time as Go does: truncated, saturating', () => {
    expect(runDuration(2.4999999999)).toBe(2499999999n);
    expect(runDuration(-1.5)).toBe(-1500000000n);
    expect(runDuration(1e300)).toBe(2n ** 63n - 1n);
    expect(runDuration(-1e300)).toBe(-(2n ** 63n));
    expect(runDuration(Number.NaN)).toBe(0n);
  });
});

describe('Code Quality', () => {
  const issuesOf = async (document: HDFResults, options: Options = {}) =>
    JSON.parse(await exportCodeQuality(JSON.stringify(document), CONVERTER, options)) as Obj[];
  const fingerprintOf = (...parts: string[]) => createHash('sha256').update(parts.join('\0')).digest('hex');
  const failedWith = (...msgs: string[]) =>
    msgs.map((m) => ({ status: 'failed', codeDesc: m, message: m, startTime: '2020-01-01T00:00:00Z' }));
  const carriedAt = (...locs: Obj[]) => ({ 'sarif-results': locs.map((location) => ({ location })) });
  const lines = (issue: Obj | undefined) => (issue?.location as Obj).lines as Obj;

  it('has a stable fingerprint that changes with the message', async () => {
    const document = results(failed('R', { results: failedWith('buffer overflow') }));
    const [first] = await issuesOf(document);
    const [second] = await issuesOf(document);
    expect(first?.fingerprint).toBe(fingerprintOf('test', 'R', 'src/app.py', 'buffer overflow', '0'));
    expect(second?.fingerprint).toBe(first?.fingerprint);
    const [changed] = await issuesOf(results(failed('R', { results: failedWith('buffer overrun') })));
    expect(changed?.fingerprint).not.toBe(first?.fingerprint);
  });

  it('takes its fields from the requirement', async () => {
    const r = failed('RULE-1', {
      results: failedWith('strcpy into a fixed buffer'),
      tags: carriedAt({ ref: 'src/copy.c', region: { startLine: 12, endLine: 14 } }),
    }, { title: 'Unchecked buffer' });
    expect(await issuesOf(results(r))).toEqual([
      {
        description: 'strcpy into a fixed buffer',
        check_name: 'RULE-1',
        fingerprint: fingerprintOf('test', 'RULE-1', 'src/copy.c', 'strcpy into a fixed buffer', '0'),
        severity: 'info',
        location: { path: 'src/copy.c', lines: { begin: 12, end: 14 } },
      },
    ]);
  });

  it('falls back to the title, then the id', async () => {
    const [titled] = await issuesOf(results(failed('R', {}, { title: 'Hard-coded password' })));
    expect(titled?.description).toBe('Hard-coded password');
    const [bare] = await issuesOf(results(failed('R')));
    expect(bare?.description).toBe('R');
    expect(lines(bare)).toEqual({ begin: 1 });
  });

  it('writes one issue per place and message', async () => {
    const at1 = { ref: 'x.go', region: { startLine: 1 } };
    const r = failed('R', { results: failedWith('a', 'a', 'b', 'a'), tags: carriedAt(at1, at1, at1, { ref: 'x.go', region: { startLine: 2 } }) });
    const got = await issuesOf(results(r));
    expect(got.map((i) => `${String(i.description)}@${String(lines(i).begin)}`)).toEqual(['a@1', 'b@1', 'a@2']);
  });

  it('keeps repeats in one file distinct, numbered in document order', async () => {
    const r = failed('R', {
      results: failedWith('a', 'a'),
      tags: carriedAt({ ref: 'x.go', region: { startLine: 3, endLine: 4 } }, { ref: 'x.go', region: { startLine: 7 } }),
    });
    const got = await issuesOf(results(r));
    expect(got.map((i) => i.fingerprint)).toEqual([fingerprintOf('test', 'R', 'x.go', 'a', '0'), fingerprintOf('test', 'R', 'x.go', 'a', '1')]);
  });

  it('keeps the fingerprint when the code moves', async () => {
    const [before] = await issuesOf(results(failed('R', { results: failedWith('a'), ...at('x.go', 5) })));
    const [after] = await issuesOf(results(failed('R', { results: failedWith('a'), ...at('x.go', 9) })));
    expect(after?.fingerprint).toBe(before?.fingerprint);
  });

  it('writes only effectively failed requirements', async () => {
    const waived = failed('WAIVED', {
      statusOverrides: [
        {
          type: 'waiver',
          status: 'passed',
          reason: 'accepted',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    });
    const notReviewed = { ...req('NR'), ...at('a.py', 1) } as EvaluatedRequirement;
    expect((await issuesOf(results(failed('R'), waived, notReviewed))).map((i) => i.check_name)).toEqual(['R']);
  });

  it('skips no file and no line, in one warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const noFile = { ...req('NOFILE', { status: 'failed' }) } as EvaluatedRequirement;
    const noLine = failed('NOLINE', { sourceLocation: { ref: 'pom.xml' } });
    expect(await issuesOf(results(failed('R'), noFile, noLine))).toHaveLength(1);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with no file, 1 with no line');
  });

  // Mirrors Go's TestCodeQuality_RepoPathCases.
  it.each(table.cases.map((c) => [c.name, c] as const))('writes the shared path case: %s', async (_name, c) => {
    const document = results(failed('R', at(c.ref, 5)));
    const built = await buildCodeQuality(JSON.stringify(document), CONVERTER, { projectRoot: c.root });
    if (c.reason !== undefined) {
      expect(built.issues).toEqual([]);
      expect(built.skipped).toEqual({ [c.reason]: 1 });
      return;
    }
    expect(built.issues.map((i) => (i.location as Obj).path)).toEqual([c.file]);
    expect(built.issues[0]?.fingerprint).toBe(fingerprintOf(document.baselines[0]!.name, 'R', c.file!, 'R', '0'));
    expect(built.skipped).toEqual({});
    expect(built.rerooted).toBe(c.moved === true ? 1 : 0);
  });

  // Mirrors Go's TestCodeQuality_EmptyRequirementIDIsSkippedAndCounted.
  it('skips and counts the issues of a requirement with an empty id, and writes the rest', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const got = await issuesOf(results(failed('', at('src/a.go', 1)), failed('KEEP', at('src/b.go', 2))));
    expect(got.map((i) => (i.location as Obj).path)).toEqual(['src/b.go']);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no requirement id');
  });

  const origin = '{"id":"abc","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}';
  const reScored = {
    statusOverrides: [
      {
        type: 'riskAdjustment',
        impact: { value: 0.95 },
        reason: 're-scored',
        appliedAt: '2020-01-01T00:00:00Z',
        expiresAt: FAR_FUTURE,
        appliedBy: { type: 'simple', identifier: 'test' },
      },
    ],
  };
  it.each<[string, Obj, Parameters<typeof req>[1], string]>([
    ['impact override in force wins', reScored, { impact: 0.3 }, 'blocker'],
    ['GitLab-origin severity next', {}, { impact: 0.9 }, 'minor'],
    ['structured severity next', {}, { impact: 0.3, severity: 'high' }, 'critical'],
    ['unrated marker is info', {}, { impact: 0.5, tags: { severity_rating: 'unrated' } }, 'info'],
    ['impact 1 is blocker', {}, { impact: 1 }, 'blocker'],
    ['impact 0.9 is blocker', {}, { impact: 0.9 }, 'blocker'],
    ['impact 0.8999 is critical', {}, { impact: 0.8999 }, 'critical'],
    ['impact 0.7 is critical', {}, { impact: 0.7 }, 'critical'],
    ['impact 0.6999 is major', {}, { impact: 0.6999 }, 'major'],
    ['impact 0.4 is major', {}, { impact: 0.4 }, 'major'],
    ['impact 0.3999 is minor', {}, { impact: 0.3999 }, 'minor'],
    ['impact 0.0001 is minor', {}, { impact: 0.0001 }, 'minor'],
    ['impact 0 is info', {}, { impact: 0 }, 'info'],
  ])('severity: %s', async (name, extra, opts, want) => {
    const r = failed('R', extra, opts);
    const got = await issuesOf(fromGitLab('sast', name === 'GitLab-origin severity next' ? record(origin)(r) : r));
    expect(got).toHaveLength(1);
    expect(got[0]?.severity).toBe(want);
  });

  const dependency =
    '{"id":"abc","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"go.sum","dependency":{"package":{"name":"p"},"version":"1"}}}';
  it.each<[string, () => HDFResults, string]>([
    ['a record from any GitLab security report', () => fromGitLab('dependency_scanning', record(dependency)(failed('R', {}, { impact: 0.9 }))), 'minor'],
    ['a record with no GitLab scan is not GitLab-origin', () => results(record(origin)(failed('R', {}, { impact: 0.9 }))), 'blocker'],
    ['the record left in code is not read', () => fromGitLab('sast', failed('R', {}, { impact: 0.9, code: origin })), 'blocker'],
  ])('severity from a GitLab-origin record only: %s', async (_name, build, want) => {
    const got = await issuesOf(build());
    expect(got).toHaveLength(1);
    expect(got[0]?.severity).toBe(want);
  });

  it('skips what is not a file and names a path written as repo-relative', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const got = await issuesOf(
      results(
        failed('URL', at('https://example.com/login', 1)),
        failed('ARN', at('arn:aws:config:us-east-1:123456789012:config-rule/config-rule-7hytm9', 1)),
        failed('ABS', at('/home/runner/work/x/src/a.py', 2))
      )
    );
    expect(got.map((i) => (i.location as Obj).path)).toEqual(['home/runner/work/x/src/a.py']);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with a location that is not a file');
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given'
    );
  });

  it("reads ScoutSuite's configuration paths as not files", async () => {
    const document = { ...results(failed('TRAIL', at('cloudtrail.regions.id.trails.id', 1))), generator: { name: 'scoutsuite-to-hdf', version: '1.0.0' } };
    expect(await emptied(exportCodeQuality(JSON.stringify(document), CONVERTER, {}))).toEqual([]);
  });

  it('writes one issue per path a ref joins with newlines', async () => {
    const got = await issuesOf(results(failed('R', at('BlabController.java\nIgnoreCommand.java\nIgnoreCommand.java', 9))));
    expect(got.map((i) => (i.location as Obj).path)).toEqual(['BlabController.java', 'IgnoreCommand.java']);
  });

  it('omits and counts every override that clears a failure, a false positive included', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const cleared = (id: string, type: string, status: string): EvaluatedRequirement =>
      failed(id, {
        statusOverrides: [
          { type, status, reason: 'r', appliedAt: '2020-01-01T00:00:00Z', expiresAt: FAR_FUTURE, appliedBy: { type: 'simple', identifier: 'test' } },
        ],
      });
    const got = await issuesOf(results(cleared('FP', 'falsePositive', 'notApplicable'), cleared('WAIVED', 'waiver', 'passed'), cleared('POAM', 'poam', 'failed')));
    expect(got.map((i) => i.check_name)).toEqual(['POAM']);
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with a falsePositive in force, 1 with a waiver in force'
    );
  });

  // As SAST counts: skip reasons first, then the override, once per distinct place.
  it.each<[string, Obj, Record<string, number>]>([
    [
      'two distinct places',
      { results: failedWith('a', 'a'), tags: carriedAt({ ref: 'x.go', region: { startLine: 1 } }, { ref: 'x.go', region: { startLine: 2 } }) },
      { 'a waiver in force': 2 },
    ],
    ['an exact repeat', at('x.go\nx.go', 1), { 'a waiver in force': 1 }],
    ['no file', { sourceLocation: undefined }, { 'no file': 1 }],
  ])('counts a cleared requirement once per distinct place: %s', async (_name, extra, want) => {
    const waived = failed('WAIVED', {
      ...extra,
      statusOverrides: [
        { type: 'waiver', status: 'passed', reason: 'accepted', appliedAt: '2020-01-01T00:00:00Z', expiresAt: FAR_FUTURE, appliedBy: { type: 'simple', identifier: 'test' } },
      ],
    });
    const report = await buildCodeQuality(JSON.stringify(results(waived)), CONVERTER, {});
    expect(report.issues).toEqual([]);
    expect(report.skipped).toEqual(want);
  });

  it('writes every baseline, or the one named', async () => {
    const document = doc(baseline('site-a', failed('A')), baseline('site-b', failed('B')));
    expect(await issuesOf(document)).toHaveLength(2);
    const one = await issuesOf(document, { baseline: 'site-b' });
    expect(one.map((i) => i.fingerprint)).toEqual([fingerprintOf('site-b', 'B', 'src/app.py', 'B', '0')]);
    await expect(issuesOf(document, { baseline: 'site-c' })).rejects.toThrow(
      'hdf-to-gitlab-test: no baseline named "site-c"; the document has: site-a, site-b'
    );
  });

  it('has no schema versions', async () => {
    await expect(issuesOf(results(failed('R')), { version: '15.0.7' })).rejects.toThrow(
      'hdf-to-gitlab-test: GitLab Code Quality has no schema versions; drop "@15.0.7"'
    );
  });

  it('writes an empty report as an empty array', async () => {
    expect(await exportCodeQuality(JSON.stringify(results(req('NR'))), CONVERTER, {})).toBe('[]\n');
  });

  it('encodes sorted, indented JSON', async () => {
    expect(await exportCodeQuality(JSON.stringify(results(failed('R'))), CONVERTER, {})).toBe(`[
  {
    "check_name": "R",
    "description": "R",
    "fingerprint": "${fingerprintOf('test', 'R', 'src/app.py', 'R', '0')}",
    "location": {
      "lines": {
        "begin": 1
      },
      "path": "src/app.py"
    },
    "severity": "info"
  }
]
`);
  });

  it('rejects input that is not HDF results', async () => {
    await expect(exportCodeQuality('{"baselines":"x"}', CONVERTER, {})).rejects.toThrow();
  });

  const atLines = (start: unknown, end?: unknown) =>
    carriedAt({ ref: 'a.go', region: end === undefined ? { startLine: start } : { startLine: start, endLine: end } });

  it.each([1.5, 0, -3, 2 ** 53, 1e21, 2 ** 63])('treats line %s as no line, as Go does', async (start) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    expect(await emptied(exportCodeQuality(JSON.stringify(results(failed('R', { tags: atLines(start) }))), CONVERTER, {}))).toEqual([]);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no line');
  });

  it('writes the largest line both languages hold', async () => {
    const [issue] = await issuesOf(results(failed('R', { tags: atLines(2 ** 53 - 1) })));
    expect(lines(issue)).toEqual({ begin: 2 ** 53 - 1 });
  });

  it.each([4.5, 0, 2 ** 53])('leaves out end line %s', async (end) => {
    const [issue] = await issuesOf(results(failed('R', { tags: atLines(3, end) })));
    expect(lines(issue)).toEqual({ begin: 3 });
  });

  describe('checkCodeQuality: the documented field table', () => {
    const valid = (): Obj => ({
      description: 'd',
      check_name: 'c',
      fingerprint: 'f',
      severity: 'major',
      location: { path: 'a.py', lines: { begin: 3 } },
    });
    const loc = (i: Obj) => i.location as Obj;

    it('accepts a valid issue, an end line, and an empty report', () => {
      expect(() => checkCodeQuality([valid()])).not.toThrow();
      expect(() => checkCodeQuality([])).not.toThrow();
      const withEnd = valid();
      (loc(withEnd).lines as Obj).end = 5;
      expect(() => checkCodeQuality([withEnd])).not.toThrow();
    });

    it.each<[string, (i: Obj) => unknown]>([
      ['issue 0 is not an object', () => 'x'],
      ['issue 0: description must be a non-empty string', (i) => ({ ...i, description: '' })],
      ['issue 0: check_name must be a non-empty string', (i) => { delete i.check_name; return i; }],
      ['issue 0: fingerprint must be a non-empty string', (i) => ({ ...i, fingerprint: 1 })],
      ['issue 0: severity "Major" is not one of info, minor, major, critical, blocker', (i) => ({ ...i, severity: 'Major' })],
      ['issue 0: location must be an object', (i) => ({ ...i, location: 'a.py' })],
      ['issue 0: location.path must be a non-empty string', (i) => { delete loc(i).path; return i; }],
      ['issue 0: location.path "./a.py" must not start with ./', (i) => { loc(i).path = './a.py'; return i; }],
      ['issue 0: location.lines must be an object', (i) => { delete loc(i).lines; return i; }],
      ['issue 0: location.lines.begin must be an integer', (i) => { loc(i).lines = { begin: 1.5 }; return i; }],
      ['issue 0: location.lines.end must be an integer', (i) => { loc(i).lines = { begin: 1, end: '2' }; return i; }],
    ])('%s', (want, mutate) => {
      expect(() => checkCodeQuality([mutate(valid())])).toThrow(want);
    });
  });
});

// Mirrors Go's TestLinks_*; the pattern guard over the shared schemas is Go's.
describe('links', () => {
  it('writes one link per refs URL the schema admits, in order, without repeats', async () => {
    const r = failed('R', {
      refs: [
        { url: 'https://example.com/a' },
        { url: 'ftp://example.com/b' },
        { url: 'https://example.com/a' },
        { url: 'mailto:security@example.com' },
        { url: 'https://\rexample.com/d' },
        { uri: 'urn:example:c' },
      ],
    });
    const v = await vulns('sast', results(r));
    expect(v[0]?.links).toEqual([{ url: 'https://example.com/a' }, { url: 'ftp://example.com/b' }]);
  });

  it('writes no links when no ref has a URL', async () => {
    const v = await vulns('sast', results(failed('R', { refs: [{ uri: 'urn:example:c' }] })));
    expect(v[0]).not.toHaveProperty('links');
  });

  it("keeps a GitLab-origin record's own links, names included, over the refs", async () => {
    const origin =
      '{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"},' +
      '"links":[{"name":"Advisory","url":"https://example.com/advisory"}]}';
    const r = record(origin)(failed('R', { refs: [{ url: 'https://example.com/other' }] }));
    const v = await vulns('sast', fromGitLab('sast', r));
    expect(v[0]?.links).toEqual([{ name: 'Advisory', url: 'https://example.com/advisory' }]);
  });
});

// Mirrors Go's TestFlags_*.
describe('flags', () => {
  const flaggedOrigin =
    '{"id":"o","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"},' +
    '"flags":[{"type":"flagged-as-likely-false-positive","origin":"vet","description":"VET post-analyzer"}]}';
  const vetFlag = { type: 'flagged-as-likely-false-positive', origin: 'vet', description: 'VET post-analyzer' };

  it("keeps a GitLab-origin record's own flags", async () => {
    const v = await vulns('sast', fromGitLab('sast', record(flaggedOrigin)(failed('R'))));
    expect(v[0]?.flags).toEqual([vetFlag]);
  });

  it("adds an HDF false positive's flag after the record's, not over them", async () => {
    const fp = failed('R', {
      statusOverrides: [
        {
          type: 'falsePositive',
          status: 'notApplicable',
          reason: 'the input is a constant',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    });
    const v = await vulns('sast', fromGitLab('sast', record(flaggedOrigin)(fp)));
    expect(v[0]?.flags).toEqual([vetFlag, { type: 'flagged-as-likely-false-positive', origin: 'hdf', description: 'the input is a constant' }]);
  });
});

// Mirrors Go's TestSAST_* for ADR-0027 Decision 2's repository paths.
describe('repository paths', () => {
  const fileOf = (v: Obj | undefined) => (v?.location as Obj).file;

  it('reads the shared case table', () => {
    expect(table.cases.length).toBeGreaterThan(0);
  });

  // Mirrors Go's TestSAST_RepoPathCases.
  it.each(table.cases.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const built = await buildReport(
      JSON.stringify(results(failed('R', at(c.ref, 1)))),
      'sast',
      CONVERTER,
      '',
      { projectRoot: c.root },
      SCHEMAS.sast[DEFAULT_VERSION]!
    );
    const list = built.document.vulnerabilities as Obj[];
    if (c.reason !== undefined) {
      expect(list).toEqual([]);
      expect(built.skipped).toEqual({ [c.reason]: 1 });
      return;
    }
    expect(list.map(fileOf)).toEqual([c.file]);
    expect(built.skipped).toEqual({});
    expect(built.rerooted).toBe(c.moved === true ? 1 : 0);
  });

  // Mirrors Go's TestSAST_RerootWarningNamesTheRoot.
  it('names the root in the reroot warning', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    await vulns(
      'sast',
      results(failed('IN', at('/builds/group/project/lib/db.py', 4)), failed('OUT', at('/opt/x.go', 6)), failed('WIN', at('D:\\src\\App.cs', 7))),
      { projectRoot: '/builds/group/project/' }
    );
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 2 finding(s) not under the project root /builds/group/project, written as repo-relative'
    );
  });

  it('writes an absolute path as repo-relative when no project root is given', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const v = await vulns('sast', results(failed('R', at('file:///home/runner/work/x/src/app.js', 1))));
    expect(fileOf(v[0])).toBe('home/runner/work/x/src/app.js');
    expect(warn).toHaveBeenCalledWith(
      'WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given'
    );
  });

  it('writes one finding per path a ref joins with newlines', async () => {
    const v = await vulns('sast', results(failed('R', at('BlabController.java\nIgnoreCommand.java\nIgnoreCommand.java', 9))));
    expect(v.map(fileOf)).toEqual(['BlabController.java', 'IgnoreCommand.java']);
    expect(v[0]?.id).not.toBe(v[1]?.id);
  });
});

// Mirrors Go's TestOverrides_StillFailingIsWrittenAtTheEffectiveImpact.
it('writes a failure an override leaves in place at the effective impact', async () => {
  const poam = failed(
    'POAM',
    {
      statusOverrides: [
        {
          type: 'poam',
          status: 'failed',
          impact: { value: 0.95 },
          reason: 'fix scheduled',
          appliedAt: '2020-01-01T00:00:00Z',
          expiresAt: FAR_FUTURE,
          appliedBy: { type: 'simple', identifier: 'test' },
        },
      ],
    },
    { impact: 0.3 }
  );
  const v = await vulns('sast', results(poam));
  expect(v.map((x) => x.severity)).toEqual(['Critical']);
  expect(v[0]).not.toHaveProperty('flags');
});

// Mirrors Go's TestSAST_EndLineIsPartOfTheID.
it('gives two ranges starting on one line two ids', async () => {
  const two = failed('R', {
    results: [
      { status: 'failed', codeDesc: 'a', startTime: '2026-01-01T00:00:00Z' },
      { status: 'failed', codeDesc: 'b', startTime: '2026-01-01T00:00:00Z' },
    ],
    tags: {
      'sarif-results': [
        { location: { ref: 'src/a.go', region: { startLine: 10, endLine: 10 } } },
        { location: { ref: 'src/a.go', region: { startLine: 10, endLine: 14 } } },
      ],
    },
  });
  const v = await vulns('sast', results(two));
  expect(v).toHaveLength(2);
  expect(v[0]?.id).not.toBe(v[1]?.id);
});

// Mirrors Go's TestSAST_EmptyRequirementIDIsSkippedAndCounted.
it('skips and counts the findings of a requirement with an empty id, and writes the rest', async () => {
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  const v = await vulns('sast', results(failed('', at('src/a.go', 1)), failed('KEEP', at('src/b.go', 2))));
  expect(v.map((x) => (x.location as Obj).file)).toEqual(['src/b.go']);
  expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no requirement id');
});

// Mirrors TestLocations_*TheirOwn* and TestCodeQuality_*TheirOwn* in Go.
describe("a result's own location", () => {
  const UNLOCATED = "WARNING: hdf-to-gitlab-test: 2 failed result(s) carry no location of their own and were not written again at their requirement's location";
  const failedAt = (...locs: Array<Obj | undefined>) =>
    locs.map((sourceLocation, i) => ({
      status: 'failed',
      codeDesc: `m${i + 1}`,
      message: `m${i + 1}`,
      startTime: '2020-01-01T00:00:00Z',
      ...(sourceLocation ? { sourceLocation } : {}),
    }));
  const waiver = {
    statusOverrides: [
      { type: 'waiver', status: 'passed', reason: 'accepted', appliedAt: '2020-01-01T00:00:00Z', expiresAt: FAR_FUTURE, appliedBy: { type: 'simple', identifier: 'test' } },
    ],
  };
  const sastOf = (r: EvaluatedRequirement) => buildReport(JSON.stringify(results(r)), 'sast', CONVERTER, '', {}, sast1507);
  const three = () => failedAt({ ref: 'src/a.ts', line: 7 }, { ref: 'src/b.ts', line: 9 }, { ref: 'src/c.ts', line: 11 });

  it('writes a SAST finding at each', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const v = await vulns('sast', results(failed('R', { ...at('src/a.ts', 7), results: three() })));
    expect(v.map((x) => x.location)).toEqual([
      { file: 'src/a.ts', start_line: 7 },
      { file: 'src/b.ts', start_line: 9 },
      { file: 'src/c.ts', start_line: 11 },
    ]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("writes the requirement's location once for SAST results without their own", async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const r = failed('R', { ...at('src/a.ts', 7), results: failedAt(undefined, undefined, undefined) });
    const built = await sastOf(r);
    expect(built.document.vulnerabilities).toHaveLength(1);
    expect(built.unlocated).toBe(2);
    expect(built.skipped).toEqual({});
    await vulns('sast', results(r));
    expect(warn).toHaveBeenCalledWith(UNLOCATED);
  });

  it('counts only the results without their own, never one alone or an omitted one', async () => {
    const mixed = await sastOf(failed('R', { ...at('src/a.ts', 7), results: failedAt(undefined, { ref: 'src/b.ts', line: 9 }, undefined, { ref: 'src/c.ts', line: 11 }) }));
    expect((mixed.document.vulnerabilities as Obj[]).map((x) => (x.location as Obj).file)).toEqual(['src/a.ts', 'src/b.ts', 'src/c.ts']);
    expect(mixed.unlocated).toBe(1);
    expect((await sastOf(failed('ONE', { ...at('src/a.ts', 7), results: failedAt(undefined) }))).unlocated).toBe(0);
    expect((await sastOf(failed('WAIVED', { ...waiver, results: failedAt(undefined, undefined) }))).unlocated).toBe(0);
  });

  it('writes a Code Quality issue at each', async () => {
    const got = JSON.parse(await exportCodeQuality(JSON.stringify(results(failed('R', { ...at('src/a.ts', 7), results: three() }))), CONVERTER, {})) as Obj[];
    expect(got.map((i) => [(i.location as Obj).path, i.description])).toEqual([
      ['src/a.ts', 'm1'],
      ['src/b.ts', 'm2'],
      ['src/c.ts', 'm3'],
    ]);
  });

  it("writes the requirement's location once for Code Quality results without their own", async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const input = JSON.stringify(results(failed('R', { ...at('src/a.ts', 7), results: failedAt(undefined, undefined, undefined) })));
    const got = JSON.parse(await exportCodeQuality(input, CONVERTER, {})) as Obj[];
    expect(got.map((i) => i.description)).toEqual(['m1']);
    expect(warn).toHaveBeenCalledWith(UNLOCATED);
    const waived = JSON.stringify(results(failed('WAIVED', { ...waiver, results: failedAt(undefined, undefined) })));
    expect((await buildCodeQuality(waived, CONVERTER, {})).unlocated).toBe(0);
    const noId = await buildCodeQuality(JSON.stringify(results(failed('', { ...at('src/a.ts', 7), results: failedAt(undefined, undefined, undefined) }))), CONVERTER, {});
    expect(noId.skipped).toEqual({ [SKIP_NO_ID]: 1 });
    expect(noId.unlocated).toBe(0);
  });

  it('skips a Code Quality result whose own location has no line, never line 1', async () => {
    const input = JSON.stringify(results(failed('R', { ...at('src/a.ts', 7), results: failedAt({ ref: 'src/a.ts', line: 7 }, { ref: 'src/b.ts' }) })));
    const report = await buildCodeQuality(input, CONVERTER, {});
    expect(report.issues).toHaveLength(1);
    expect(report.skipped).toEqual({ 'no line': 1 });
    expect(report.unlocated).toBe(0);
  });
});
