import {readFileSync} from 'fs';
import {join} from 'path';
import {describe, expect, it} from 'vitest';
import {convertTrivyToHdf, trivyPackageLocations} from './converter.js';
import type {HDFResults} from '@mitre/hdf-schema';

const INPUT_DIR = join(__dirname, '..', 'fixtures', 'input');

describe('trivy affectedPackages locations', () => {
  // image-webgoat.json ("ArtifactType": "container_image"): the lang-pkgs jar
  // finding CVE-2020-26217 reports "PkgPath":
  // "home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar", a path inside the
  // image; the os-pkgs finding CVE-2025-6965 reports no PkgPath.
  it('carries PkgPath as a containerImage location', async () => {
    const input = readFileSync(join(INPUT_DIR, 'image-webgoat.json'), 'utf-8');
    const hdf = JSON.parse(await convertTrivyToHdf(input, '0.1.0')) as HDFResults;
    const reqs = hdf.baselines[0]!.requirements;
    const jar = reqs.find((r) => r.id === 'Trivy/CVE-2020-26217');
    expect(jar?.affectedPackages?.[0]?.locations).toEqual([
      {path: 'home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar', context: 'containerImage'},
    ]);
    const osPkg = reqs.find((r) => r.id === 'Trivy/CVE-2025-6965');
    expect(osPkg?.affectedPackages).toHaveLength(1);
    expect(osPkg?.affectedPackages?.[0]?.locations).toBeUndefined();
  });

  // Only an image scan says a PkgPath is inside an image.
  it('carries nothing outside an image scan', () => {
    expect(trivyPackageLocations('home/webgoat/webgoat.jar/BOOT-INF/lib/xstream-1.4.5.jar', 'filesystem')).toBeUndefined();
    expect(trivyPackageLocations(undefined, 'container_image')).toBeUndefined();
  });
});
