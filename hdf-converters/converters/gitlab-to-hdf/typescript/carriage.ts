/**
 * What ADR-0027 §5 carries so a GitLab report survives a trip through HDF and
 * back: the package as affectedPackages, the report's scan, dependency_files and
 * remediations in extensions.passthrough.gitlab, and a requirement
 * hdf-to-gitlab-* carried in details["hdf"]. Mirrors go/carriage.go.
 */
import { Ecosystem, TargetType, type AffectedPackage, type Component, type EvaluatedRequirement, type Extensions } from '@mitre/hdf-schema';
import { validateResults } from '@mitre/hdf-validators';
import { emitConverterWarning, parseHdf } from '../../../shared/typescript/converterutil.js';
import ecosystems from '../go/ecosystems.json';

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
      throw new Error(`gitlab-to-hdf: ecosystems.json: ${name} maps to ${JSON.stringify(value)}, not an HDF ecosystem other than generic`);
    }
    out.set(name, value);
  }
  return out;
}

const PACKAGE_MANAGERS = ecosystemTable(ecosystems.packageManagers);
const MANIFESTS = ecosystemTable(ecosystems.manifests);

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
    private readonly dependencyFiles: unknown,
    private readonly remediations: unknown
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
    const carried = { scan: this.scan, dependency_files: this.dependencyFiles, remediations: this.remediations };
    for (const [key, value] of Object.entries(carried)) {
      if (value !== undefined && value !== null) block[key] = value;
    }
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
  if (entry?.type !== 'code' || entry.lang !== 'json') return undefined;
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

/** The identifier type hdf-to-gitlab-* writes first: the finding's requirement. */
const HDF_REQUIREMENT_IDENTIFIER = 'hdf_requirement';

/**
 * Decides, finding by finding, which vulnerabilities become requirements
 * (ADR-0027 §5): a carried requirement is restored once, and a later finding
 * with no details whose primary identifier names a requirement restored before
 * it belongs to that requirement.
 */
export class CarriagePlan {
  private readonly restoredKeys = new Set<string>();
  private readonly restoredIds = new Set<string>();

  /** Whether the finding produces a requirement of its own. */
  converts(
    details: CarriedDetails | undefined,
    identifiers: { type?: string; value?: string }[] | undefined,
    carried: { req: EvaluatedRequirement; key: string } | undefined
  ): boolean {
    if (carried) {
      if (this.restoredKeys.has(carried.key)) return false;
      this.restoredKeys.add(carried.key);
      this.restoredIds.add(carried.req.id);
      return true;
    }
    // An invalid carried requirement is mapped from the report, finding by finding.
    if (details?.hdf) return true;
    const primary = identifiers?.[0];
    if (primary?.type === HDF_REQUIREMENT_IDENTIFIER) return !this.restoredIds.has(primary.value ?? '');
    return true;
  }
}

/** The fields an override sets, in the order the warning names them. */
const OVERRIDE_FIELDS = ['statusOverrides', 'disposition', 'effectiveStatus', 'effectiveImpact'] as const;

/**
 * Drops the override fields of requirements carried in details["hdf"] and names
 * them in one warning: a report is untrusted, and an override is a signed,
 * attributed record in an amendments document (ADR-0027 §5). Mirrors Go.
 */
export class DroppedOverrides {
  private requirements = 0;
  private readonly fields = new Set<(typeof OVERRIDE_FIELDS)[number]>();

  from(req: EvaluatedRequirement): EvaluatedRequirement {
    const present = OVERRIDE_FIELDS.filter((f) => req[f] !== undefined);
    if (present.length === 0) return req;
    this.requirements++;
    const kept: EvaluatedRequirement = { ...req };
    for (const f of present) {
      this.fields.add(f);
      delete kept[f];
    }
    return kept;
  }

  warn(): void {
    if (this.requirements === 0) return;
    const names = OVERRIDE_FIELDS.filter((f) => this.fields.has(f)).join(', ');
    emitConverterWarning(
      `gitlab-to-hdf: dropped ${names} from ${this.requirements} requirement(s) carried in details["hdf"]: ` +
        'a report is untrusted, and an override belongs in an HDF amendments document; --trust-report-overrides keeps them'
    );
  }
}

/**
 * A Container Scanning report's images, one containerImage each in the order
 * first named, with osName and osVersion when every finding on the image names
 * one operating system GitLab's way: name:version, as its premade report writes
 * it, or split at the first space, as its current analyzer does ("debian 11.7").
 * Mirrors Go's imageComponents.
 */
export function imageComponents(scanType: string, locations: ReadonlyArray<{ image?: string; operating_system?: string } | undefined>): Component[] {
  if (scanType !== 'container_scanning') return [];
  const systems = new Map<string, Set<string>>();
  for (const loc of locations) {
    if (!loc?.image) continue;
    const seen = systems.get(loc.image) ?? new Set<string>();
    seen.add(loc.operating_system ?? '');
    systems.set(loc.image, seen);
  }
  return [...systems].map(([name, seen]) => {
    const component: Component = { name, type: TargetType.ContainerImage };
    const system = seen.size === 1 ? [...seen][0]! : '';
    const space = system.indexOf(' ');
    const parts = system.includes(':') ? system.split(':') : space > 0 ? [system.slice(0, space), system.slice(space + 1)] : [];
    if (parts.length === 2 && parts[0] !== '' && parts[1] !== '') {
      component.osName = parts[0];
      component.osVersion = parts[1];
    }
    return component;
  });
}
