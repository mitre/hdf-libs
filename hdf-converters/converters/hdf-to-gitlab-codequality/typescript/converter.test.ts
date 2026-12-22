// Mirrors go/golden_test.go and go/converter_test.go: the Go goldens are the
// contract, so these assert the TypeScript peer writes the same bytes.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { writtenReport } from '../../../shared/typescript/gitlabreport-testing.js';
import { doc, baseline, req } from '@mitre/hdf-schema/testhdf';
import type { EvaluatedRequirement } from '@mitre/hdf-schema';
import { checkCodeQuality } from '../../../shared/typescript/gitlabreport.js';
import { convertHdfToGitLabCodeQuality } from './converter.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CONVERTERS = join(HERE, '..', '..');

// Real HDF this repository's importers produced from real inputs (see
// fixtures/provenance.txt), read in place. [golden, input, issues, warning]
const CASES: Array<[string, string, number, string | undefined]> = [
  ['flawfinder-sarif', 'sarif-to-hdf/fixtures/expected/sarif_input.sarif.hdf.json', 73, undefined],
  ['gitlab-qa-sast', 'gitlab-to-hdf/fixtures/expected/gitlab-qa-sast.hdf.json', 8, undefined],
  [
    'hadolint-real',
    'hadolint-to-hdf/fixtures/expected/real.json.hdf.json',
    3,
    "WARNING: hdf-to-gitlab-codequality: 1 failed result(s) carry no location of their own and were not written again at their requirement's location",
  ],
  [
    'gitlab-qa-dependency-scanning',
    'gitlab-to-hdf/fixtures/expected/gitlab-qa-dependency-scanning.hdf.json',
    0,
    'WARNING: hdf-to-gitlab-codequality: 4 failed finding(s) not written: 4 with no line',
  ],
  [
    'nikto-web',
    'nikto-to-hdf/fixtures/expected/zero.webappsecurity.json.hdf.json',
    0,
    'WARNING: hdf-to-gitlab-codequality: 14 failed finding(s) not written: 14 with no file',
  ],
];

const golden = (name: string): string =>
  readFileSync(join(HERE, '..', 'fixtures', 'expected', `${name}.gl-code-quality-report.json`), 'utf-8');

describe('hdf-to-gitlab-codequality goldens (TS↔Go parity)', () => {
  it.each(CASES)('%s', async (name, input, issues, warning) => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const out = await writtenReport(convertHdfToGitLabCodeQuality(readFileSync(join(CONVERTERS, input), 'utf-8')), issues);
    expect(JSON.parse(out) as unknown[]).toHaveLength(issues);
    expect(out).toBe(golden(name));
    if (warning) expect(warn).toHaveBeenCalledWith(warning);
    else expect(warn).not.toHaveBeenCalled();
  });

  it.each(CASES)('%s meets the documented field table', (name) => {
    expect(() => checkCodeQuality(JSON.parse(golden(name)) as unknown[])).not.toThrow();
  });
});

describe('hdf-to-gitlab-codequality', () => {
  const failedAt = (id: string, message: string): EvaluatedRequirement =>
    ({
      ...req(id),
      sourceLocation: { ref: 'src/app.py', line: 12 },
      results: [{ status: 'failed', codeDesc: message, message, startTime: '2020-01-01T00:00:00Z' }],
    }) as EvaluatedRequirement;

  it('has a stable fingerprint that changes with the message', async () => {
    const document = JSON.stringify(doc(baseline('scan', failedAt('RULE-1', 'tainted input reaches exec'), req('RULE-2', { status: 'passed' }))));
    const first = JSON.parse(await convertHdfToGitLabCodeQuality(document)) as Array<Record<string, unknown>>;
    expect(first).toHaveLength(1);
    expect(first[0]?.fingerprint).toBe('6330b581fb47ce35b124d8231dbd8bc947312df9e3e4a796a677fd717a12e542');
    expect(await convertHdfToGitLabCodeQuality(document)).toBe(await convertHdfToGitLabCodeQuality(document));
    const changed = JSON.parse(
      await convertHdfToGitLabCodeQuality(JSON.stringify(doc(baseline('scan', failedAt('RULE-1', 'tainted input reaches system')))))
    ) as Array<Record<string, unknown>>;
    expect(changed[0]?.fingerprint).not.toBe(first[0]?.fingerprint);
  });

  it('refuses a schema version', async () => {
    await expect(convertHdfToGitLabCodeQuality(JSON.stringify(doc(baseline('scan'))), { version: '15.0.7' })).rejects.toThrow(
      'hdf-to-gitlab-codequality: GitLab Code Quality has no schema versions; drop "@15.0.7"'
    );
  });
});
