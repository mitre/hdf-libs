// Mirrors go/golden_test.go and go/roundtrip_test.go: the Go goldens are the
// contract, so these assert the TypeScript peer writes the same bytes.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { writtenReport } from '../../../shared/typescript/gitlabreport-testing.js';
import { buildReport, SKIP_NO_FILE } from '../../../shared/typescript/gitlabreport.js';
import v1507 from '../schemas/sast-report-format-15.0.7.json';
import { convertGitlabToHdf } from '../../gitlab-to-hdf/typescript/converter.js';
import { convertHdfToGitLabSast } from './converter.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const CONVERTERS = join(HERE, '..', '..');

// Real HDF this repository's importers produced from real inputs (see
// fixtures/provenance.txt), read in place.
const CASES: Array<[string, string, number, Record<string, number>]> = [
  ['flawfinder-sarif', 'sarif-to-hdf/fixtures/expected/sarif_input.sarif.hdf.json', 73, {}],
  ['nikto-web', 'nikto-to-hdf/fixtures/expected/zero.webappsecurity.json.hdf.json', 0, { [SKIP_NO_FILE]: 14 }],
  ['gitlab-qa-sast', 'gitlab-to-hdf/fixtures/expected/gitlab-qa-sast.hdf.json', 8, {}],
];

describe('hdf-to-gitlab-sast goldens (TS↔Go parity)', () => {
  it.each(CASES)('%s', async (golden, input, findings, skipped) => {
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const out = await writtenReport(convertHdfToGitLabSast(readFileSync(join(CONVERTERS, input), 'utf-8'), '1.0.0'), findings);
    expect((JSON.parse(out) as { vulnerabilities: unknown[] }).vulnerabilities).toHaveLength(findings);
    expect(out).toBe(readFileSync(join(HERE, '..', 'fixtures', 'expected', `${golden}.gl-sast-report.json`), 'utf-8'));
    const built = await buildReport(readFileSync(join(CONVERTERS, input), 'utf-8'), 'sast', 'hdf-to-gitlab-sast', '1.0.0', {}, v1507);
    expect(built.skipped).toEqual(skipped);
  });
});

describe('hdf-to-gitlab-sast round trip', () => {
  it('reads, exports and reads GitLab\'s own report to the same HDF', async () => {
    const report = readFileSync(join(CONVERTERS, 'gitlab-to-hdf', 'fixtures', 'input', 'gitlab-qa-sast.json'), 'utf-8');
    const withoutChecksums = (hdf: string): unknown => {
      const doc = JSON.parse(hdf) as { baselines: Array<Record<string, unknown>> };
      for (const b of doc.baselines) delete b.resultsChecksum;
      return doc;
    };
    const first = await convertGitlabToHdf(report, '1.0.0');
    const exported = await convertHdfToGitLabSast(first, '1.0.0', { hdfDetails: true });
    const second = await convertGitlabToHdf(exported, '1.0.0');
    expect((JSON.parse(second) as { baselines: Array<{ requirements: unknown[] }> }).baselines[0]!.requirements).toHaveLength(8);
    expect(withoutChecksums(second)).toEqual(withoutChecksums(first));
    expect(await convertHdfToGitLabSast(second, '1.0.0', { hdfDetails: true })).toBe(exported);
  });
});
