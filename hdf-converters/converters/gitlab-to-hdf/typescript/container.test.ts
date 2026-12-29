// Mirrors go/container_test.go.
import {readFileSync} from 'fs';
import {dirname, join} from 'path';
import {fileURLToPath} from 'url';
import {describe, expect, it} from 'vitest';
import type {HDFResults} from '@mitre/hdf-schema';
import {convertGitlabToHdf} from './converter';

const HERE = dirname(fileURLToPath(import.meta.url));
const PREMADE_IMAGE =
  'registry.gitlab.com/gitlab-org/security-products/dast/webgoat-8.0@sha256:bc09fe2e0721dfaeee79364115aeedf2174cce0947b9ae5fe7c33312ee019a4e';

async function components(input: string): Promise<Array<Record<string, unknown>>> {
  return (JSON.parse(await convertGitlabToHdf(input, '1.0.0')) as HDFResults).components as unknown as Array<Record<string, unknown>>;
}

function containerReport(...locations: object[]): string {
  const vulnerabilities = locations.map((location, i) => ({id: `v${i}`, identifiers: [{type: 'cve', name: 'C', value: 'C'}], location}));
  return JSON.stringify({version: '15.0.0', scan: {type: 'container_scanning', scanner: {id: 'trivy', name: 'Trivy', version: '1'}}, vulnerabilities});
}

describe('gitlab-to-hdf Container Scanning image components', () => {
  it('makes the premade report\'s image the component, with its operating system', async () => {
    const input = readFileSync(join(HERE, '..', 'fixtures', 'input', 'gitlab-qa-container-scanning.json'), 'utf-8');
    expect(await components(input)).toEqual([{name: PREMADE_IMAGE, type: 'containerImage', osName: 'debian', osVersion: '9'}]);
  });

  it('writes one component per image, with one name:version or name version operating system only', async () => {
    const got = await components(containerReport(
      {image: 'a', operating_system: 'alpine:3.20'},
      {image: 'b', operating_system: 'debian:12'},
      {image: 'a', operating_system: 'alpine:3.20'},
      {image: 'b', operating_system: 'debian:11'},
      {image: 'c', operating_system: 'debian'},
      {image: 'd', operating_system: 'x:y:z'},
      {image: 'e'},
      {operating_system: 'debian:9'},
      {image: 'f', operating_system: 'debian 11.7'},
      {image: 'g', operating_system: 'amazon 2 (Karoo)'},
      {image: 'h', operating_system: 'debian '},
    ));
    expect(got).toEqual([
      {name: 'a', type: 'containerImage', osName: 'alpine', osVersion: '3.20'},
      {name: 'b', type: 'containerImage'},
      {name: 'c', type: 'containerImage'},
      {name: 'd', type: 'containerImage'},
      {name: 'e', type: 'containerImage'},
      {name: 'f', type: 'containerImage', osName: 'debian', osVersion: '11.7'},
      {name: 'g', type: 'containerImage', osName: 'amazon', osVersion: '2 (Karoo)'},
      {name: 'h', type: 'containerImage'},
    ]);
  });

  it('reads the current analyzer\'s "debian 11.7" operating system', async () => {
    const input = readFileSync(join(HERE, '..', 'fixtures', 'input', 'gitlab-container-scanning-trivy-debian.json'), 'utf-8');
    const [component] = await components(input);
    expect(component).toMatchObject({type: 'containerImage', osName: 'debian', osVersion: '11.7'});
  });

  it('keeps the scanner component when no image is named', async () => {
    expect(await components(containerReport())).toEqual([{name: 'Trivy', type: 'containerImage'}]);
  });
});
