/** Mirrors go/gitlabreport/outcome_test.go. */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { baseline, doc, req, results } from '@mitre/hdf-schema/testhdf';
import type { EvaluatedBaseline, EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import { EmptyReportError, exportCodeQuality, exportReport, type Kind, type Options } from './gitlabreport.js';
import sast1507 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.0.7.json';
import ds1507 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.0.7.json';

type Obj = Record<string, unknown>;
const CONVERTER = 'hdf-to-gitlab-test';
const SCHEMAS: Partial<Record<Kind, Record<string, object>>> = { sast: { '15.0.7': sast1507 }, dependency_scanning: { '15.0.7': ds1507 } };

afterEach(() => vi.restoreAllMocks());

function quiet(): ReturnType<typeof vi.spyOn> {
  return vi.spyOn(console, 'warn').mockImplementation(() => undefined);
}

function failed(id: string, extra: Obj = {}): EvaluatedRequirement {
  return { ...req(id, { status: 'failed' }), sourceLocation: { ref: 'src/app.py', line: 1 }, ...extra } as EvaluatedRequirement;
}

function overridden(id: string, type: string, extra: Obj = {}): EvaluatedRequirement {
  return failed(id, {
    statusOverrides: [{ type, status: 'passed', reason: 'accepted', appliedAt: '2020-01-01T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z',
      appliedBy: { type: 'simple', identifier: 'test' } }],
    ...extra,
  });
}

function run(kind: Kind, document: HDFResults, options: Options = {}): Promise<string> {
  return exportReport(JSON.stringify(document), kind, CONVERTER, '9.9.9', options, SCHEMAS[kind]!);
}

async function emptyOf(p: Promise<string>): Promise<EmptyReportError> {
  const e: unknown = await p.then(() => undefined, (err: unknown) => err);
  expect(e).toBeInstanceOf(EmptyReportError);
  return e as EmptyReportError;
}

describe('an export that writes nothing', () => {
  it('throws EmptyReportError with the report when every open failed finding was unwritable', async () => {
    quiet();
    const e = await emptyOf(run('dependency_scanning', results(failed('A'), failed('B')), { version: '15.0.7' }));
    expect(e.unwritable).toBe(2);
    expect(e.message).toBe('hdf-to-gitlab-test: no finding was written, but 2 failed finding(s) that no override '
      + 'leaves out could not be written: '
      + 'the report is empty, which does not mean they are fixed');
    expect((JSON.parse(e.output) as Obj).vulnerabilities).toEqual([]);
  });

  it('is no error when nothing failed or an override cleared it', async () => {
    quiet();
    const waivedWithoutFile = { ...overridden('W', 'waiver'), sourceLocation: undefined } as EvaluatedRequirement;
    const cases: HDFResults[] = [
      results(req('P', { status: 'passed' })),
      results(overridden('W', 'waiver')),
      results(waivedWithoutFile),
      results(failed('A'), failed('B', { sourceLocation: { ref: '', line: 0 } })),
      doc(baseline('b')),
    ];
    for (const document of cases) await expect(run('sast', document, { version: '15.0.7' })).resolves.toContain('"vulnerabilities"');
  });

  it('applies to Code Quality, where a falsePositive clears too', async () => {
    quiet();
    const noLine = failed('A', { sourceLocation: { ref: 'a.py' } });
    const e = await emptyOf(exportCodeQuality(JSON.stringify(results(noLine)), CONVERTER, {}));
    expect(e.unwritable).toBe(1);
    expect(JSON.parse(e.output)).toEqual([]);
    for (const type of ['waiver', 'falsePositive']) {
      const cleared = overridden('C', type, { sourceLocation: { ref: 'a.py' } });
      await expect(exportCodeQuality(JSON.stringify(results(cleared)), CONVERTER, {})).resolves.toBe('[]\n');
    }
  });
});

function reportTypeBaseline(name: string, reportType: string, ...reqs: EvaluatedRequirement[]): EvaluatedBaseline {
  return { ...baseline(name, ...reqs), extensions: { passthrough: { gitlab: { reportType } } } };
}

function vulnerabilityReport(): HDFResults {
  const dep = failed('DEP', { affectedPackages: [{ name: 'idna', version: '3.13', ecosystem: 'npm', locations: [{ path: 'package-lock.json', context: 'sourceTree' }] }] });
  return doc(
    reportTypeBaseline('GitLab Vulnerability Report: Dependency Scanning', 'DEPENDENCY_SCANNING', dep),
    reportTypeBaseline('GitLab Vulnerability Report: SAST', 'SAST', failed('CODE')),
    reportTypeBaseline('GitLab Vulnerability Report: Secret Detection', 'SECRET_DETECTION', failed('SECRET')),
    baseline('unmarked', failed('OTHER')),
  );
}

async function ids(kind: Kind, options: Options = {}): Promise<string[]> {
  const report = JSON.parse(await run(kind, vulnerabilityReport(), { version: '15.0.7', ...options })) as { vulnerabilities: Array<{ identifiers: Obj[] }> };
  return report.vulnerabilities.flatMap((v) => v.identifiers.filter((i) => i.type === 'hdf_requirement').map((i) => String(i.value)));
}

describe('report-type selection', () => {
  it('takes only the baseline of its own report type, and one with none', async () => {
    const warn = quiet();
    expect(await ids('sast')).toEqual(['CODE', 'OTHER']);
    expect(warn).toHaveBeenCalledWith('WARNING: hdf-to-gitlab-test: 2 baseline(s) of other GitLab report types left out: '
      + 'GitLab Vulnerability Report: Dependency Scanning, GitLab Vulnerability Report: Secret Detection');
    expect(await ids('dependency_scanning')).toEqual(['DEP']);
  });

  it('takes an explicit baseline whatever its report type', async () => {
    quiet();
    expect(await ids('sast', { baseline: 'GitLab Vulnerability Report: Secret Detection' })).toEqual(['SECRET']);
  });
});
