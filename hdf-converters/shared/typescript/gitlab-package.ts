/**
 * Names the package a GitLab Dependency Scanning location is about, for the
 * importers that read GitLab (ADR-0027). Mirrors go/gitlabpackage/package.go.
 */
import { Ecosystem, PackageLocationContext, type AffectedPackage } from '@mitre/hdf-schema';
import ecosystems from '../go/gitlabpackage/ecosystems.json';

const ECOSYSTEMS: ReadonlySet<string> = new Set(Object.values(Ecosystem));

function isEcosystem(value: unknown): value is Ecosystem {
  return typeof value === 'string' && ECOSYSTEMS.has(value) && value !== Ecosystem.Generic;
}

/**
 * One of ecosystems.json's tables, each value checked as an HDF ecosystem other
 * than generic. A Map, not an object lookup: a report's names are untrusted, and
 * "constructor" must not find Object.prototype's.
 */
export function ecosystemTable(table: Record<string, unknown>): ReadonlyMap<string, Ecosystem> {
  const out = new Map<string, Ecosystem>();
  for (const [name, value] of Object.entries(table)) {
    if (!isEcosystem(value)) {
      throw new Error(`gitlabpackage: ecosystems.json: ${name} maps to ${JSON.stringify(value)}, not an HDF ecosystem other than generic`);
    }
    out.set(name, value);
  }
  return out;
}

const PACKAGE_MANAGERS = ecosystemTable(ecosystems.packageManagers);
const MANIFESTS = ecosystemTable(ecosystems.manifests);

/**
 * The affectedPackages entry for a package found in manifest file, or undefined
 * when the name, version or file is missing or the ecosystem cannot be named
 * without guessing. packageManager is the report's
 * dependency_files[].package_manager for file, empty when none is known.
 */
export function dependencyPackages(name: string, version: string, file: string, packageManager: string): AffectedPackage[] | undefined {
  // An empty file is no manifest, and a location path must not be empty.
  if (!name || !version || file === '') return undefined;
  const ecosystem = PACKAGE_MANAGERS.get(packageManager) ?? MANIFESTS.get(file.split('/').pop() ?? '');
  // A Dependency Scanning location.file is the manifest, a repository path.
  return ecosystem ? [{ name, version, ecosystem, locations: [{ path: file, context: PackageLocationContext.SourceTree }] }] : undefined;
}
