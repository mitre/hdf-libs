import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import type { HDFResults } from '@mitre/hdf-schema';
import { convertGitlabToHdf } from './converter.js';

// Mirrors go/locations_test.go.
describe('affectedPackages locations', () => {
  // gitlab-qa-dependency-scanning.json names each finding's manifest in
  // location.file: "package.json" for mixin-deep, "yarn.lock" for debug and
  // saml2-js. jquery's "node_modules/webpack-dev-server/client/live.bundle.js"
  // names no ecosystem, so it has no package to carry a location on.
  it('carries location.file as a sourceTree location', async () => {
    const input = readFileSync(join(__dirname, '..', 'fixtures', 'input', 'gitlab-qa-dependency-scanning.json'), 'utf-8');
    const doc = JSON.parse(await convertGitlabToHdf(input, 'test')) as HDFResults;
    const reqs = doc.baselines[0]!.requirements;
    const inTree = (path: string): unknown => [{ path, context: 'sourceTree' }];
    expect(reqs.map((r) => r.affectedPackages?.[0]?.locations)).toEqual([
      inTree('package.json'),
      undefined,
      inTree('yarn.lock'),
      inTree('yarn.lock'),
    ]);
    expect(reqs[1]!.affectedPackages).toBeUndefined();
  });

  // No fixture has a Dependency Scanning finding with an empty location.file, so
  // the case is debug's yarn.lock entry from gitlab-qa-dependency-scanning.json
  // with its file emptied: no package and no empty-path location is written.
  it('writes no location for an empty file', async () => {
    const report = JSON.parse(readFileSync(join(__dirname, '..', 'fixtures', 'input', 'gitlab-qa-dependency-scanning.json'), 'utf-8')) as {
      vulnerabilities: Array<{ location: { file: string } }>;
    };
    const debug = report.vulnerabilities[2]!;
    expect(debug.location.file).toBe('yarn.lock');
    debug.location.file = '';
    report.vulnerabilities = [debug];
    const doc = JSON.parse(await convertGitlabToHdf(JSON.stringify(report), 'test')) as HDFResults;
    expect(doc.baselines[0]!.requirements).toHaveLength(1);
    expect(doc.baselines[0]!.requirements[0]!.affectedPackages).toBeUndefined();
  });
});
