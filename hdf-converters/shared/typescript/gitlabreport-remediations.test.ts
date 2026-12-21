// Mirrors shared/go/gitlabreport/remediations_test.go: a carried remediation is
// restored, never derived (ADR-0027 §5).
import { describe, expect, it } from 'vitest';
import { req, results } from '@mitre/hdf-schema/testhdf';
import type { EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import { EmptyReportError, VERSIONS, exportReport, type Kind } from './gitlabreport.js';
import sast1507 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.0.7.json';
import sast1514 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.1.4.json';
import sast1525 from '../../converters/hdf-to-gitlab-sast/schemas/sast-report-format-15.2.5.json';
import ds1507 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.0.7.json';
import ds1514 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.1.4.json';
import ds1525 from '../../converters/hdf-to-gitlab-dependency-scanning/schemas/dependency-scanning-report-format-15.2.5.json';
import cs1507 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.0.7.json';
import cs1514 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.1.4.json';
import cs1525 from '../../converters/hdf-to-gitlab-container-scanning/schemas/container-scanning-report-format-15.2.5.json';

type Obj = Record<string, unknown>;
const CONVERTER = 'hdf-to-gitlab-test';
const SCHEMAS: Record<Kind, Record<string, object>> = {
  sast: { '15.0.7': sast1507, '15.1.4': sast1514, '15.2.5': sast1525 },
  dependency_scanning: { '15.0.7': ds1507, '15.1.4': ds1514, '15.2.5': ds1525 },
  container_scanning: { '15.0.7': cs1507, '15.1.4': cs1514, '15.2.5': cs1525 },
};
const DS: Kind = 'dependency_scanning';
const LEGACY_CVE = 'yarn.lock:saml2-js:gemnasium:9952e574-7b5b-46fa-a270-aeb694198a98';

async function exported(kind: Kind, document: HDFResults, version?: string): Promise<Obj> {
  return JSON.parse(await exportReport(JSON.stringify(document), kind, CONVERTER, '9.9.9', { version }, SCHEMAS[kind])) as Obj;
}

/** A GitLab vulnerability of kind's report, with the legacy cve key when set. */
function originFor(kind: Kind, id: string, cve = ''): string {
  const v: Obj = {
    id,
    severity: 'High',
    identifiers: [{ type: 'cve', name: 'CVE-2017-11429', value: 'CVE-2017-11429' }],
  };
  const dependency = { package: { name: 'saml2-js' }, version: '1.1.0' };
  const locations: Record<Kind, Obj> = {
    sast: { file: 'app.py', start_line: 3 },
    dependency_scanning: { file: 'yarn.lock', dependency },
    container_scanning: { image: 'registry.example/app:1', operating_system: 'debian:9', dependency },
  };
  v.location = locations[kind];
  if (cve !== '') v.cve = cve;
  return JSON.stringify(v);
}

function failed(id: string, content: string, extra: Obj = {}): EvaluatedRequirement {
  const r = { ...req(id, { status: 'failed' }), sourceLocation: { ref: 'src/app.py', line: 1 }, ...extra } as EvaluatedRequirement;
  const [first, ...rest] = r.results;
  const rawSourceRecord = { content, encoding: 'utf-8', mediaType: 'application/json', pointer: '/vulnerabilities/0' };
  return { ...r, results: [{ ...first, rawSourceRecord }, ...rest] } as EvaluatedRequirement;
}

function fromGitLab(kind: Kind, ...reqs: EvaluatedRequirement[]): HDFResults {
  const document = results(...reqs);
  const tool = { id: 's', name: 's', version: '1', vendor: { name: 'GitLab' } };
  const scan = { type: kind, status: 'success', start_time: '2020-01-02T03:04:05', end_time: '2020-01-02T03:05:05', scanner: tool, analyzer: tool };
  document.extensions = { passthrough: { gitlab: { scan } } };
  return document;
}

function carrying(document: HDFResults, ...remediations: unknown[]): HDFResults {
  ((document.extensions!.passthrough as Obj).gitlab as Obj).remediations = remediations;
  return document;
}

const remediation = (summary: string, ...fixes: Obj[]): Obj => ({ fixes, summary, diff: 'ZGlmZiAtLWdpdCBh' });

const waived = (id: string, content: string): EvaluatedRequirement =>
  failed(id, content, {
    statusOverrides: [
      {
        type: 'waiver',
        status: 'passed',
        reason: 'accepted',
        appliedAt: '2020-01-01T00:00:00Z',
        expiresAt: '2099-12-31T00:00:00Z',
        appliedBy: { type: 'simple', identifier: 'test' },
      },
    ],
  });

describe('remediations', () => {
  const byId = remediation('Upgrade by id', { id: 'written-1' });
  const byCve = remediation('Upgrade by cve', { id: 'elsewhere', cve: LEGACY_CVE });
  const unnamed = remediation('Upgrade nothing here', { id: 'absent', cve: 'absent' });
  const unwritten = remediation('Upgrade the waived', { id: 'waived-1' });
  const kinds: Kind[] = ['sast', 'dependency_scanning', 'container_scanning'];
  const cases = kinds.flatMap((kind) => VERSIONS.map((version) => [kind, version] as const));

  it.each(cases)('restores, for %s %s, those whose fixes name a written finding', async (kind, version) => {
    const document = carrying(
      fromGitLab(
        kind,
        failed('A', originFor(kind, 'written-1')),
        failed('B', originFor(kind, 'written-2', LEGACY_CVE)),
        waived('WAIVED', originFor(kind, 'waived-1'))
      ),
      unwritten,
      byId,
      unnamed,
      byCve
    );
    expect((await exported(kind, document, version)).remediations).toEqual([byId, byCve]);
  });

  it.each(['CVE-2017-11429', '9952e574-7b5b-46fa-a270-aeb694198a98', LEGACY_CVE.toUpperCase()])(
    'matches the legacy cve key exactly, never parsed (%s)',
    async (cve) => {
      const document = carrying(fromGitLab(DS, failed('A', originFor(DS, 'a', LEGACY_CVE))), remediation('s', { id: 'x', cve }));
      expect((await exported(DS, document)).remediations).toEqual([]);
    }
  );

  it('names nothing by an empty fix id or cve', async () => {
    const document = carrying(fromGitLab(DS, failed('A', originFor(DS, 'a'))), remediation('s', { id: '', cve: '' }), 'not an object', remediation('t'));
    expect((await exported(DS, document)).remediations).toEqual([]);
  });

  it('is restored only into its own report type, never from a document gitlab-to-hdf did not write', async () => {
    const document = carrying(fromGitLab(DS, failed('A', originFor('sast', 'a'))), remediation('s', { id: 'a' }));
    expect(await exported('sast', document)).not.toHaveProperty('remediations');
    const other = results(failed('A', originFor(DS, 'a')));
    other.extensions = { passthrough: { gitlab: { remediations: [remediation('s', { id: 'a' })] } } };
    const e: unknown = await exported(DS, other).then(() => undefined, (err: unknown) => err);
    expect(e).toBeInstanceOf(EmptyReportError);
    expect(JSON.parse((e as EmptyReportError).output)).not.toHaveProperty('remediations');
  });

  it("never derives one from HDF's fix text: absent with none carried, empty with none named", async () => {
    const descriptions = [
      { label: 'default', data: 'd' },
      { label: 'fix', data: 'Upgrade saml2-js' },
    ];
    const fixed = (): EvaluatedRequirement => failed('A', originFor(DS, 'a'), { descriptions });
    expect(await exported(DS, fromGitLab(DS, fixed()))).not.toHaveProperty('remediations');
    expect((await exported(DS, carrying(fromGitLab(DS, fixed()), remediation('s', { id: 'b' })))).remediations).toEqual([]);
    expect((await exported(DS, carrying(fromGitLab(DS, fixed())))).remediations).toEqual([]);
  });
});
