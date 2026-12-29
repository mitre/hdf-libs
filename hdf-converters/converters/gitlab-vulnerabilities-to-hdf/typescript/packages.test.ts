import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from 'vitest';
import { parseJSON } from '@mitre/hdf-utilities';
import { Ecosystem, PackageLocationContext, type HDFResults } from '@mitre/hdf-schema';
import { affectedPackages, convertGitlabVulnerabilitiesToHdf, noManifestWarning } from './converter';

const INPUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'input', 'dependency-scanning.json');

interface FixtureVuln {
  uuid: string;
  location: { file: string; dependency: { version: string; package: { name: string } } };
}

// Mirrors Go's TestDependencyScanningFixture_CarriesAffectedPackages.
describe('gitlab-vulnerabilities-to-hdf affectedPackages', () => {
  it('carries each Dependency Scanning finding\'s package from its manifest', async () => {
    const input = readFileSync(INPUT, 'utf-8');
    const vulns = parseJSON<{ vulnerabilities: FixtureVuln[] }>(input).vulnerabilities;
    expect(vulns).toHaveLength(25);
    const doc = parseJSON<HDFResults>(await convertGitlabVulnerabilitiesToHdf(input));
    const byId = new Map(doc.baselines.flatMap((b) => b.requirements).map((r) => [r.id, r]));
    for (const v of vulns) {
      expect(byId.get(v.uuid)?.affectedPackages, v.uuid).toEqual([{
        name: v.location.dependency.package.name,
        version: v.location.dependency.version,
        ecosystem: Ecosystem.Npm,
        locations: [{ path: 'package-lock.json', context: PackageLocationContext.SourceTree }],
      }]);
    }
  });

  // Mirrors Go's TestAffectedPackages_OnlyANamedManifest.
  it('writes a package only for a Dependency Scanning finding with a named manifest', () => {
    const at = (file: string, name: string, version: string) => ({ __typename: 'VulnerabilityLocationDependencyScanning', file, dependency: { version, package: { name } } });
    expect(affectedPackages({ reportType: 'DEPENDENCY_SCANNING', location: at('api/Gemfile.lock', 'rack', '2.0.1') })).toEqual([
      { name: 'rack', version: '2.0.1', ecosystem: Ecosystem.Gem, locations: [{ path: 'api/Gemfile.lock', context: PackageLocationContext.SourceTree }] },
    ]);
    expect(affectedPackages({ reportType: 'DEPENDENCY_SCANNING', location: at('.', 'idna', '3.13') })).toBeUndefined();
    expect(affectedPackages({ reportType: 'DEPENDENCY_SCANNING', location: at('composer.lock', 'x', '1') })).toBeUndefined();
    expect(affectedPackages({ reportType: 'DEPENDENCY_SCANNING', location: at('package-lock.json', 'x', '') })).toBeUndefined();
    expect(affectedPackages({ reportType: 'CONTAINER_SCANNING', location: at('package-lock.json', 'x', '1') })).toBeUndefined();
    expect(affectedPackages({ reportType: 'DEPENDENCY_SCANNING' })).toBeUndefined();
  });

  // Mirrors Go's TestConvert_WarnsOnDependenciesWithNoManifest.
  it('names the findings with no manifest in one warning', () => {
    expect(noManifestWarning(0)).toBe('');
    expect(noManifestWarning(2)).toBe('gitlab-vulnerabilities-to-hdf: 2 dependency finding(s) name no manifest '
      + '(GitLab reported "."), so they carry no affectedPackages and cannot be exported as Dependency Scanning');
  });
});

// Mirrors Go's TestBaselines_RecordTheirGitLabReportType.
describe('gitlab-vulnerabilities-to-hdf baselines', () => {
  it('record the GitLab report type their findings came from', async () => {
    const cases: Record<string, Record<string, string>> = {
      'triaged.json': { 'GitLab Vulnerability Report: SAST': 'SAST', 'GitLab Vulnerability Report: Secret Detection': 'SECRET_DETECTION' },
      'dependency-scanning.json': { 'GitLab Vulnerability Report: Dependency Scanning': 'DEPENDENCY_SCANNING' },
    };
    for (const [fixture, want] of Object.entries(cases)) {
      const input = readFileSync(join(dirname(INPUT), fixture), 'utf-8');
      const doc = parseJSON<HDFResults>(await convertGitlabVulnerabilitiesToHdf(input));
      const got = Object.fromEntries(doc.baselines.map((b) => [b.name, (b.extensions?.passthrough?.gitlab as { reportType?: string } | undefined)?.reportType]));
      expect(got, fixture).toEqual(want);
    }
  });
});
