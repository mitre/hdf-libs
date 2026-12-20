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
});
