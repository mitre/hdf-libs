import { readFileSync } from 'fs';
import { join } from 'path';
import { describe, expect, it } from 'vitest';
import { buildPackageLocations, convertGrypeToHdf } from './converter';
import { parseJSON } from '@mitre/hdf-utilities';
import type { AffectedPackage, HDFResults } from '@mitre/hdf-schema';

const FIXTURES_DIR = join(__dirname, '..', 'fixtures');
const IN_IMAGE = 'containerImage';

async function convertFixture(name: string): Promise<HDFResults> {
  const input = readFileSync(join(FIXTURES_DIR, 'input', name), 'utf-8');
  return parseJSON<HDFResults>(await convertGrypeToHdf(input));
}

function packageByPurl(doc: HDFResults, reqId: string, purl: string): AffectedPackage {
  const req = doc.baselines[0]!.requirements.find((r) => r.id === reqId);
  const pkg = req?.affectedPackages?.find((p) => p.purl === purl);
  if (!pkg) throw new Error(`no package ${purl} on ${reqId}`);
  return pkg;
}

describe('grype affectedPackages locations', () => {
  // directory_scan.json: "source": {"type": "directory"}, and every artifact
  // reports "locations": [{"path": "/requirements.txt", ...}].
  it('carries a directory scan path as a sourceTree location', async () => {
    const doc = await convertFixture('directory_scan.json');
    for (const req of doc.baselines[0]!.requirements) {
      expect(req.affectedPackages?.length).toBeGreaterThan(0);
      for (const pkg of req.affectedPackages ?? []) {
        expect(pkg.locations).toEqual([{ path: '/requirements.txt', context: 'sourceTree' }]);
      }
    }
  });

  // amazon.json: "source": {"type": "image"}; matches[0] (ALAS-2024-2607) reports
  // "locations": [{"path": "/var/lib/rpm/Packages", "layerID": "sha256:0044..."}].
  it('carries an image scan path as a containerImage location with its layer', async () => {
    const doc = await convertFixture('amazon.json');
    const pkg = packageByPurl(
      doc,
      'Grype/ALAS-2024-2607',
      'pkg:rpm/amzn/ca-certificates@2023.2.64-1.amzn2.0.1?arch=noarch&upstream=ca-certificates-2023.2.64-1.amzn2.0.1.src.rpm&distro=amzn-2',
    );
    expect(pkg.locations).toEqual([
      {
        path: '/var/lib/rpm/Packages',
        context: IN_IMAGE,
        layerId: 'sha256:0044b36762beca646f20eb6730e3575ec671a8857b39485f38ba0e715d375483',
      },
    ]);
  });

  // debian-12.json: CVE-2011-3374's apt artifact reports eleven locations, the
  // dpkg database first; every one is carried, in the scanner's order.
  it('carries every location in order', async () => {
    const doc = await convertFixture('debian-12.json');
    const pkg = packageByPurl(doc, 'Grype/CVE-2011-3374', 'pkg:deb/debian/apt@2.6.2?arch=amd64&distro=debian-12.15');
    expect(pkg.locations).toHaveLength(11);
    expect(pkg.locations?.[0]?.path).toBe('/var/lib/dpkg/status');
    expect(pkg.locations?.[10]?.path).toBe('/var/lib/dpkg/info/apt.triggers');
    for (const loc of pkg.locations ?? []) {
      expect(loc.context).toBe(IN_IMAGE);
      expect(loc.layerId).toBeDefined();
    }
  });

  // Only "directory" and "image" say what a path is relative to.
  it('carries nothing for another source type or a location with no path', () => {
    const locations = [{ path: '/requirements.txt' }];
    expect(buildPackageLocations(locations, 'file')).toBeUndefined();
    expect(buildPackageLocations(locations, undefined)).toBeUndefined();
    expect(buildPackageLocations([{ layerID: 'sha256:00' }], 'image')).toBeUndefined();
    expect(buildPackageLocations(undefined, 'image')).toBeUndefined();
  });
});

type Loc = { path: string; layerID: string };
type Match = { vulnerability: { id: string }; artifact: { name: string; locations: Loc[] } };

describe('grype roll-up of a repeated package', () => {
  // No fixture reports one package twice for one CVE, so the case is built from
  // debian-12.json: CVE-2011-3374's apt match again, at libgnutls30's locations.
  it('merges the locations of a repeated package, each once', async () => {
    const report = JSON.parse(readFileSync(join(FIXTURES_DIR, 'input', 'debian-12.json'), 'utf-8')) as { matches: Match[] };
    const apt = report.matches.find((m) => m.vulnerability.id === 'CVE-2011-3374' && m.artifact.name === 'apt')!;
    const other = report.matches.find((m) => m.artifact.name === 'libgnutls30')!;
    const again = JSON.parse(JSON.stringify(apt)) as Match;
    again.artifact.locations = other.artifact.locations;
    report.matches.push(again);

    const want: Array<{ path: string; context: string; layerId: string }> = [];
    for (const loc of [...apt.artifact.locations, ...other.artifact.locations]) {
      if (!want.some((w) => w.path === loc.path && w.layerId === loc.layerID)) {
        want.push({ path: loc.path, context: IN_IMAGE, layerId: loc.layerID });
      }
    }
    const doc = parseJSON<HDFResults>(await convertGrypeToHdf(JSON.stringify(report)));
    const pkg = packageByPurl(doc, 'Grype/CVE-2011-3374', 'pkg:deb/debian/apt@2.6.2?arch=amd64&distro=debian-12.15');
    expect(pkg.locations).toEqual(want);
    expect(want.length).toBeGreaterThan(11);
    expect(want.length).toBeLessThan(14);
  });
});
