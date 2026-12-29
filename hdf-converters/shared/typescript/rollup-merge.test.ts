// Mirrors shared/go/rollup_merge_test.go.
import { describe, expect, it } from 'vitest';
import { PackageLocationContext, type AffectedPackage, type PackageLocation } from '@mitre/hdf-schema';
import { mergePackages } from './rollup.js';

const imageLoc = (path: string): PackageLocation => ({ path, context: PackageLocationContext.ContainerImage });
const purlPackage = (purl: string, ...locations: PackageLocation[]): AffectedPackage =>
  locations.length > 0 ? { purl, locations } : { purl };

describe('mergePackages', () => {
  // A repeated package keeps its first place and gains the repeat's locations in
  // order, each once; a new package is appended after.
  it('joins a repeated package locations in first-seen order, each once', () => {
    const [apt, zlib] = ['pkg:deb/debian/apt@2.6.2', 'pkg:deb/debian/zlib1g@1.2.13'];
    const [status, copyright] = [imageLoc('/var/lib/dpkg/status'), imageLoc('/usr/share/doc/apt/copyright')];
    const list = imageLoc('/var/lib/dpkg/info/apt.list');
    const a = [purlPackage(apt, status, copyright)];
    const b = [purlPackage(zlib, status), purlPackage(apt, copyright, list)];

    expect(mergePackages(a, b)).toEqual([purlPackage(apt, status, copyright, list), purlPackage(zlib, status)]);
    expect(a).toEqual([purlPackage(apt, status, copyright)]);
    expect(mergePackages(a, undefined)).toBe(a);
    expect(mergePackages([purlPackage(apt)], b.slice(1))).toEqual([purlPackage(apt, copyright, list)]);
  });
});
