/**
 * What ADR-0027 §5 carries so a GitLab report survives a trip through HDF and
 * back: the package as affectedPackages, the report's scan and dependency_files
 * in extensions.passthrough.gitlab, and a requirement hdf-to-gitlab-* carried in
 * details["hdf"]. Mirrors go/carriage.go.
 */
import type { AffectedPackage, EvaluatedRequirement, Extensions } from '@mitre/hdf-schema';
import { validateResults } from '@mitre/hdf-validators';
import { emitConverterWarning, parseHdf } from '../../../shared/typescript/converterutil.js';
import ecosystems from '../go/ecosystems.json';

type Ecosystem = NonNullable<AffectedPackage['ecosystem']>;
// Maps, not object lookups: a report's names are untrusted, and "constructor"
// must not find Object.prototype's.
const PACKAGE_MANAGERS = new Map(Object.entries(ecosystems.packageManagers)) as ReadonlyMap<string, Ecosystem>;
const MANIFESTS = new Map(Object.entries(ecosystems.manifests)) as ReadonlyMap<string, Ecosystem>;

export interface CarriageLocation {
  file?: string;
  dependency?: { package?: { name?: string }; version?: string };
}

export interface CarriedDetails {
  hdf?: { type?: string; lang?: string; value?: string };
}

/** What one report carries beyond its vulnerabilities. */
export class ReportCarriage {
  private readonly packageManagers = new Map<string, string>();

  constructor(
    private readonly scan: unknown,
    private readonly dependencyFiles: unknown
  ) {
    for (const raw of Array.isArray(dependencyFiles) ? dependencyFiles : []) {
      const f = raw as { path?: unknown; package_manager?: unknown } | null;
      if (typeof f?.path === 'string' && f.path !== '' && typeof f.package_manager === 'string' && f.package_manager !== '') {
        this.packageManagers.set(f.path, f.package_manager);
      }
    }
  }

  /** extensions.passthrough.gitlab, or undefined when there is nothing to carry. */
  passthrough(): Extensions | undefined {
    const block: Record<string, unknown> = {};
    if (this.scan !== undefined && this.scan !== null) block.scan = this.scan;
    if (this.dependencyFiles !== undefined && this.dependencyFiles !== null) block.dependency_files = this.dependencyFiles;
    return Object.keys(block).length > 0 ? { passthrough: { gitlab: block } } : undefined;
  }

  /** The finding's package, when its ecosystem can be named without guessing. */
  affectedPackages(loc: CarriageLocation | undefined): AffectedPackage[] | undefined {
    const name = loc?.dependency?.package?.name;
    const version = loc?.dependency?.version;
    if (!name || !version) return undefined;
    const file = loc.file ?? '';
    const ecosystem = PACKAGE_MANAGERS.get(this.packageManagers.get(file) ?? '') ?? MANIFESTS.get(file.split('/').pop() ?? '');
    return ecosystem ? [{ name, version, ecosystem }] : undefined;
  }
}

/**
 * The requirement a vulnerability carries in details["hdf"], with its canonical
 * text, when it is valid HDF. A report is untrusted input, so anything else is
 * ignored with a warning.
 */
export function carriedRequirement(
  id: string,
  details: CarriedDetails | undefined
): { req: EvaluatedRequirement; key: string } | undefined {
  const entry = details?.hdf;
  if (!entry || entry.type !== 'code' || entry.lang !== 'json') return undefined;
  const value = entry.value ?? '';
  try {
    const req = parseHdf<EvaluatedRequirement>(value);
    if (validateResults({ baselines: [{ name: 'gitlab', requirements: [req] }] }).valid) return { req, key: value };
  } catch {
    // not JSON: reported below
  }
  emitConverterWarning(
    `gitlab-to-hdf: vulnerability "${id}" carries a details["hdf"] requirement that is not valid HDF; mapped from the report instead`
  );
  return undefined;
}
