import {readFileSync} from 'fs';
import {dirname, join} from 'path';
import {fileURLToPath} from 'url';
import {describe, expect, it} from 'vitest';
import type {HDFResults} from '@mitre/hdf-schema';
import {convertGitlabToHdf, cvssFromVectors} from './converter.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURE = join(__dirname, '..', 'fixtures', 'input', 'gitlab-dependency-scanning-sbom.json');

interface Vuln {
  id: string;
  identifiers: Array<{type: string; value: string}>;
  cvss_vectors?: Array<{vendor: string; vector: string}>;
}

// The version a GitLab cvss_vectors entry names: its CVSS: prefix, or 2.0 for
// the prefix-less form the schema admits only for CVSS 2.0.
function expectedCvssVersion(vector: string): string {
  if (vector.startsWith('CVSS:4.0/')) return '4.0';
  if (vector.startsWith('CVSS:3.1/')) return '3.1';
  if (vector.startsWith('CVSS:3.0/')) return '3.0';
  if (!vector.startsWith('CVSS:')) return '2.0';
  throw new Error(`vector form not in the fixture's set: ${vector}`);
}

describe('GitLab cvss_vectors', () => {
  it('carries every vector of every vulnerability, in order, with the CVE as source', async () => {
    const input = readFileSync(FIXTURE, 'utf-8');
    const report = JSON.parse(input) as {vulnerabilities: Vuln[]};
    const hdf = JSON.parse(await convertGitlabToHdf(input)) as HDFResults;
    const byId = new Map(hdf.baselines[0].requirements.map((r) => [r.id, r]));

    let withVectors = 0;
    let without = 0;
    for (const v of report.vulnerabilities) {
      const req = byId.get(v.id);
      expect(req, v.id).toBeDefined();
      const vectors = v.cvss_vectors ?? [];
      if (vectors.length === 0) {
        without++;
        expect(req?.cvss, v.id).toBeUndefined();
        continue;
      }
      withVectors++;
      const cve = v.identifiers.find((i) => i.type === 'cve')?.value;
      expect(req?.cvss, v.id).toHaveLength(vectors.length);
      vectors.forEach((cv, i) => {
        const got = req?.cvss?.[i];
        expect(got?.baseVector, `${v.id} cvss[${i}]`).toBe(cv.vector);
        expect(got?.version, `${v.id} cvss[${i}]`).toBe(expectedCvssVersion(cv.vector));
        expect(got?.baseScore, `${v.id} cvss[${i}] scores from its vector`).toBeTypeOf('number');
        expect(got?.source, `${v.id} cvss[${i}] source is the CVE, not the vendor`).toBe(cve);
      });
    }
    expect(withVectors).toBeGreaterThan(0);
    expect(without).toBeGreaterThan(0);
  });

  it('keeps a vector that does not score', () => {
    const got = cvssFromVectors([{vendor: 'NVD', vector: 'CVSS:3.1/AV:N'}], 'CVE-2018-1000656');
    expect(got).toHaveLength(1);
    expect(got?.[0].baseVector).toBe('CVSS:3.1/AV:N');
    expect(got?.[0].baseScore).toBeUndefined();
    expect(got?.[0].baseSeverity).toBeUndefined();
  });
});
