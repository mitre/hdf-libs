import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { convertNeuvectorToHdf } from './converter.js';
import type { HDFResults } from '@mitre/hdf-schema';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures', 'input');
const IN_IMAGE = 'containerImage';

describe('neuvector affectedPackages locations', () => {
  // neuvector-mitre-heimdall2.json reports CVE-2024-4068 on braces 3.0.2 twice, at
  // two paths inside the image; the duplicate's location joins the first.
  // CVE-2023-37920 on ca-certificates has an empty file_name.
  it('carries a non-empty file_name as a containerImage location', async () => {
    const input = readFileSync(join(FIXTURES_DIR, 'neuvector-mitre-heimdall2.json'), 'utf-8');
    const hdf = JSON.parse(await convertNeuvectorToHdf(input)) as HDFResults;
    const reqs = hdf.baselines[0]!.requirements;
    const braces = reqs.find((r) => r.id === 'CVE-2024-4068/braces/3.0.2');
    expect(braces?.affectedPackages?.[0]?.locations).toEqual([
      { path: 'app/apps/backend/node_modules/braces/package.json', context: IN_IMAGE },
      { path: 'usr/lib/node_modules/nodemon/node_modules/braces/package.json', context: IN_IMAGE },
    ]);
    const caCerts = reqs.find((r) => r.id === 'CVE-2023-37920/ca-certificates/2023.2.60_v7.0.306-80.0.el8_8');
    expect(caCerts?.affectedPackages).toHaveLength(1);
    expect(caCerts?.affectedPackages?.[0]?.locations).toBeUndefined();
  });

  // No fixture repeats an entry at the same file_name, so the case is built from
  // neuvector-mitre-heimdall2.json's first braces entry, listed twice.
  it('writes a repeated file_name once', async () => {
    const scan = JSON.parse(readFileSync(join(FIXTURES_DIR, 'neuvector-mitre-heimdall2.json'), 'utf-8')) as {
      report: { vulnerabilities: Array<{ package_name: string; file_name: string }> };
    };
    const braces = scan.report.vulnerabilities.find((v) => v.package_name === 'braces')!;
    scan.report.vulnerabilities = [braces, braces];
    const hdf = JSON.parse(await convertNeuvectorToHdf(JSON.stringify(scan))) as HDFResults;
    expect(hdf.baselines[0]!.requirements).toHaveLength(1);
    expect(hdf.baselines[0]!.requirements[0]!.affectedPackages?.[0]?.locations).toEqual([
      { path: braces.file_name, context: IN_IMAGE },
    ]);
  });
});
