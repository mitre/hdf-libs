import { describe, expect, it } from 'vitest';
import { Ecosystem, PackageLocationContext } from '@mitre/hdf-schema';
import ecosystems from '../go/gitlabpackage/ecosystems.json';
import { dependencyPackages, ecosystemTable } from './gitlab-package.js';

// Mirrors Go's TestEcosystemTable_EveryValueIsAnHDFEcosystem.
describe('ecosystem table', () => {
  it('maps every package manager and manifest to an HDF ecosystem other than generic', () => {
    for (const table of [ecosystems.packageManagers, ecosystems.manifests]) {
      expect(() => ecosystemTable(table)).not.toThrow();
      expect([...ecosystemTable(table).values()]).not.toContain('generic');
    }
  });

  it('refuses a value that is not one, or is generic', () => {
    expect(() => ecosystemTable({ yarn: 'bogus' })).toThrow('gitlabpackage: ecosystems.json: yarn maps to "bogus", not an HDF ecosystem other than generic');
    expect(() => ecosystemTable({ yarn: 'generic' })).toThrow('gitlabpackage: ecosystems.json: yarn maps to "generic", not an HDF ecosystem other than generic');
  });
});

// Mirrors Go's TestDependency.
describe('dependencyPackages', () => {
  const at = (path: string) => [{ path, context: PackageLocationContext.SourceTree }];
  it('names the ecosystem by package manager, else by manifest name', () => {
    expect(dependencyPackages('debug', '1.0.5', 'web/yarn.lock', 'yarn')).toEqual([{ name: 'debug', version: '1.0.5', ecosystem: Ecosystem.Npm, locations: at('web/yarn.lock') }]);
    expect(dependencyPackages('debug', '1.0.5', 'api/Gemfile.lock', '')).toEqual([{ name: 'debug', version: '1.0.5', ecosystem: Ecosystem.Gem, locations: at('api/Gemfile.lock') }]);
    expect(dependencyPackages('debug', '1.0.5', 'a/odd.txt', 'bundler')).toEqual([{ name: 'debug', version: '1.0.5', ecosystem: Ecosystem.Gem, locations: at('a/odd.txt') }]);
  });

  it('writes nothing it would have to guess', () => {
    expect(dependencyPackages('debug', '1.0.5', 'composer.lock', 'composer')).toBeUndefined();
    expect(dependencyPackages('debug', '1.0.5', '.', '')).toBeUndefined();
    expect(dependencyPackages('', '1.0.5', 'yarn.lock', '')).toBeUndefined();
    expect(dependencyPackages('debug', '', 'yarn.lock', '')).toBeUndefined();
    expect(dependencyPackages('debug', '1.0.5', '', 'yarn')).toBeUndefined();
    expect(dependencyPackages('debug', '1.0.5', 'constructor', 'constructor')).toBeUndefined();
  });
});
