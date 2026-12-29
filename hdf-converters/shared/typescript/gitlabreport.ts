/**
 * Builds GitLab security reports — the SAST, Dependency Scanning and Container
 * Scanning artifacts — from HDF results, as ADR-0027 decides. Mirrors
 * shared/go/gitlabreport: both work on generically parsed JSON and encode with
 * sorted keys, so they write the same bytes.
 */
import { compareCodePoint, impactToSeverity, parsePurl, sha256, type ParsedPurl } from '@mitre/hdf-utilities';
import { emitConverterWarning, parseHdf, requireHdfResults } from './converterutil.js';
import {
  type Obj,
  asArr,
  asMap,
  canonicalize,
  defaultDescription,
  getStr,
  governingOverrideOf,
  impactOverrideInForce,
  hasOwnLocation,
  resultLocation,
  setIf,
  statusOf,
  stringSlice,
  stringifyDocument,
  stringifyLine,
} from './exportmap.js';
import { compileSchema, schemaErrors } from './schema-compile.js';
import { UNRATED_SEVERITY_TAG, UNRATED_SEVERITY_VALUE } from './unrated.js';

/** The report type, GitLab's scan.type. */
export type Kind = 'sast' | 'dependency_scanning' | 'container_scanning';

const CONTAINER_SCANNING: Kind = 'container_scanning';

/** The schema version a bare --to target writes (ADR-0027 §7). */
export const DEFAULT_VERSION = '15.0.7';

/** The schema versions offered: the newest patch of each minor GitLab supports. */
export const VERSIONS: readonly string[] = [DEFAULT_VERSION, '15.1.4', '15.2.5'];

/** The one schema version that requires dependency_files. */
const DEPENDENCY_FILES_VERSION = '15.0.7';

/** Reasons a failed requirement produced no finding (ADR-0027 §2). */
export const SKIP_NO_FILE = 'no file';
export const SKIP_NOT_A_FILE = 'a location that is not a file';
/** A relative path whose ".." segments climb above it. */
export const SKIP_OUTSIDE_REPO = 'a path outside the repository';
/** A requirement with an empty id, which gives no identifier. */
export const SKIP_NO_ID = 'no requirement id';
/** A Dependency Scanning package with no sourceTree location to name as its manifest. */
export const SKIP_NO_SOURCE_TREE_LOCATION = 'a package with no sourceTree location';
/** Container Scanning: no image, operating system or package; never a placeholder. */
export const SKIP_NO_IMAGE = 'no containerImage component';
export const SKIP_AMBIGUOUS_IMAGE = 'no one containerImage component for its baseline';
export const SKIP_NO_OPERATING_SYSTEM = 'an image with no osName or osVersion';
export const SKIP_NO_PACKAGE = 'no affected package (as with a license finding)';
export const SKIP_NO_PACKAGE_VERSION = 'a package with no name or version';

/** RFC 3986 §3.1's scheme, 2+ characters so a Windows drive letter stays a path. */
const URI_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]+:/;

/** Generators whose sourceLocation refs are configuration paths, not files. */
const CONFIG_PATH_GENERATORS = new Set(['scoutsuite-to-hdf']);

/** What one conversion writes. */
export interface Options {
  /** Schema version; empty means DEFAULT_VERSION. */
  version?: string;
  /** The one baseline to export; empty means all of them. */
  baseline?: string;
  /** Write each requirement into details["hdf"] on its first finding; off by default. */
  hdfDetails?: boolean;
  /** The checkout an absolute SAST path is made relative to (ADR-0027 §2). */
  projectRoot?: string;
}

/** A built report and the findings that could not be written. */
export interface Report {
  document: Obj;
  skipped: Record<string, number>;
  /** SAST findings written as repo-relative: an absolute path outside the root. */
  rerooted: number;
  /** Failed results not written again at their requirement's location (ADR-0027 §2). */
  unlocated: number;
  /** Skipped findings of requirements no override cleared. */
  unwritable: number;
}

/**
 * Thrown with a report that holds no finding although failed findings could not
 * be written: in GitLab an empty report reads as clean. output is the report,
 * valid and meant to be written. Mirrors Go's EmptyReportError.
 */
export class EmptyReportError extends Error {
  constructor(
    readonly converter: string,
    readonly unwritable: number,
    readonly output: string
  ) {
    super(`${converter}: no finding was written, but ${unwritable} failed finding(s) that no override `
      + 'leaves out could not be written: the report is empty, which does not mean they are fixed');
    this.name = 'EmptyReportError';
  }
}

/** The encoded report, or an EmptyReportError carrying it. Mirrors Go's emptyReport. */
function emptyChecked(converterName: string, output: string, written: number, unwritable: number): string {
  if (written === 0 && unwritable > 0) throw new EmptyReportError(converterName, unwritable, output);
  return output;
}

/** Whether a requirement's findings are open: uncleared, or a falsePositive's. */
function isOpen(cleared: string): boolean {
  return cleared === '' || cleared === FALSE_POSITIVE;
}

function total(counts: Record<string, number>): number {
  return Object.values(counts).reduce((n, v) => n + v, 0);
}

/** Vendored schemas by version. */
export type Schemas = Readonly<Record<string, object>>;

/** Builds, validates and encodes a report. Mirrors Go's Export. */
export async function exportReport(
  input: string,
  kind: Kind,
  converterName: string,
  converterVersion: string,
  options: Options,
  schemas: Schemas
): Promise<string> {
  const version = versionOf(options);
  if (!VERSIONS.includes(version)) {
    throw new Error(
      `${converterName}: unsupported GitLab report schema version "${version}"; supported: ${VERSIONS.join(', ')}`
    );
  }
  const schema = schemas[version];
  if (!schema) throw new Error(`${converterName}: no vendored schema for ${version}`);
  const report = await buildReport(input, kind, converterName, converterVersion, options, schema);
  const errors = schemaErrors(compileSchema(schema), report.document);
  if (errors !== null) {
    throw new Error(`${converterName}: the report does not validate against GitLab schema ${version}:\n${errors}`);
  }
  warnSkipped(converterName, report.skipped);
  warnRerooted(converterName, report.rerooted, options.projectRoot ?? '');
  warnUnlocated(converterName, report.unlocated);
  const written = (asArr(report.document.vulnerabilities) ?? []).length;
  return emptyChecked(converterName, `${stringifyDocument(canonicalize(report.document))}\n`, written, report.unwritable);
}

function warnSkipped(converterName: string, skipped: Record<string, number>): void {
  const reasons = Object.keys(skipped).sort(compareCodePoint);
  if (reasons.length === 0) return;
  const total = reasons.reduce((n, r) => n + skipped[r]!, 0);
  const parts = reasons.map((r) => `${skipped[r]} with ${r}`);
  emitConverterWarning(`${converterName}: ${total} failed finding(s) not written: ${parts.join(', ')}`);
}

/** Names the findings written as repo-relative, so a wrong or missing root shows. */
function warnRerooted(converterName: string, n: number, projectRoot: string): void {
  if (n === 0) return;
  const root = trimTrailingSlashes(projectRoot);
  emitConverterWarning(
    root === ''
      ? `${converterName}: ${n} finding(s) not under the project root, written as repo-relative: no project root was given`
      : `${converterName}: ${n} finding(s) not under the project root ${root}, written as repo-relative`
  );
}

/** Counts the failed results with no location of their own written once. Mirrors Go. */
function warnUnlocated(converterName: string, n: number): void {
  if (n === 0) return;
  emitConverterWarning(
    `${converterName}: ${n} failed result(s) carry no location of their own and were not written again at their requirement's location`
  );
}

function versionOf(options: Options): string {
  return options.version || DEFAULT_VERSION;
}

/** Assembles a report without validating it. Mirrors Go's Build. */
export async function buildReport(
  input: string,
  kind: Kind,
  converterName: string,
  converterVersion: string,
  options: Options,
  schema: object
): Promise<Report> {
  const version = versionOf(options);
  const vectors = schemaVectors(schema, converterName, version);
  const { doc, selected, considered } = selection(input, converterName, options.baseline ?? '', kind);
  const t: Target = {
    kind,
    vectors,
    refsAreFiles: !CONFIG_PATH_GENERATORS.has(getStr(asMap(doc.generator), 'name')),
    ownRecords: recordKind(doc) === kind,
    root: options.projectRoot ?? '',
    images: containerImages(doc),
  };
  const skipped: Record<string, number> = {};
  const vulnerabilities: Obj[] = [];
  const perRequirement = await Promise.all(
    considered.map((c) => findings(c.req, c.baseline, t).then((f) => ({ req: c.req, cleared: c.cleared, ...f })))
  );
  let rerooted = 0;
  let unwritable = 0;
  let unlocated = 0;
  const keys = new FixKeys();
  for (const { req, cleared, found, skips, moved, shared } of perRequirement) {
    for (const [reason, n] of Object.entries(skips)) skipped[reason] = (skipped[reason] ?? 0) + n;
    if (isOpen(cleared)) unwritable += total(skips);
    if (!written(req, cleared, found, skipped)) continue;
    rerooted += moved;
    unlocated += shared;
    keys.add(req, found, t);
    if (options.hdfDetails && found.length > 0) found[0]!.details = { ...(asMap(found[0]!.details) ?? {}), ...details(req) };
    vulnerabilities.push(...found);
  }
  const scan = buildScan(doc, selected, kind, t.ownRecords, converterName, converterVersion);
  const document: Obj = { version, scan, vulnerabilities };
  if (kind === 'dependency_scanning' && version === DEPENDENCY_FILES_VERSION) {
    document.dependency_files = asArr(carriedBlock(doc)?.dependency_files) ?? [];
  }
  const remediations = restoredRemediations(doc, keys, t.ownRecords);
  if (remediations) document.remediations = remediations;
  return { document, skipped, rerooted, unlocated, unwritable };
}

/**
 * What a carried remediation's fixes[] may name a written finding by (ADR-0027
 * §5): its id, or exactly the legacy cve key in its own GitLab record. Mirrors Go.
 */
class FixKeys {
  private readonly ids = new Set<string>();
  private readonly cves = new Set<string>();

  /** Records req's written findings, in a report of the document's own type only. */
  add(req: Obj, found: Obj[], t: Target): void {
    if (!t.ownRecords || found.length === 0) return;
    for (const f of found) this.ids.add(getStr(f, 'id'));
    this.cves.add(getStr(originVulnerability(req, t.kind), 'cve'));
  }

  /** Whether fix names a written finding; an empty key names none. */
  names(fix: Obj | undefined): boolean {
    const id = getStr(fix, 'id');
    const cve = getStr(fix, 'cve');
    return (id !== '' && this.ids.has(id)) || (cve !== '' && this.cves.has(cve));
  }
}

/**
 * The carried remediations, as carried and in order, whose fixes[] name a
 * written finding: in a report of the document's own type that carried the
 * array, an empty one too; otherwise undefined. None is ever derived from HDF,
 * which holds no diff. Mirrors Go's restoredRemediations.
 */
function restoredRemediations(doc: Obj, keys: FixKeys, ownRecords: boolean): unknown[] | undefined {
  const carried = asArr(carriedBlock(doc)?.remediations);
  if (!carried || !ownRecords) return undefined;
  return carried.filter((raw) => (asArr(asMap(raw)?.fixes) ?? []).some((f) => keys.names(asMap(f))));
}

const FALSE_POSITIVE = 'falsePositive';

// Every vendored schema's links[].url pattern; ECMA-262, as JSON Schema reads it.
const LINK_URL = /^(https?|ftp):\/\/.+/u;

/** One {url} per refs URL the schema admits, in order, no repeats. Mirrors Go. */
function links(req: Obj): Obj[] {
  const out: Obj[] = [];
  const seen = new Set<string>();
  for (const raw of asArr(req.refs) ?? []) {
    const url = getStr(asMap(raw), 'url');
    if (!LINK_URL.test(url) || seen.has(url)) continue;
    seen.add(url);
    out.push({ url });
  }
  return out;
}

/** The cvss_vectors patterns schema admits, or an error naming its version. */
function schemaVectors(schema: object, converterName: string, version: string): VectorPattern[] {
  try {
    return vectorPatterns(schema);
  } catch (e) {
    throw new Error(
      `${converterName}: reading the cvss_vectors patterns of schema ${version}: ${e instanceof Error ? e.message : String(e)}`
    );
  }
}

/**
 * Whether a requirement's findings are exported: flagged when a falsePositive
 * cleared it, counted in skipped when another override type did. Mirrors Go.
 */
function written(req: Obj, cleared: string, found: Obj[], skipped: Record<string, number>): boolean {
  if (cleared === '') return true;
  if (cleared === FALSE_POSITIVE) {
    for (const f of found) flagFalsePositive(f, req);
    return true;
  }
  if (found.length > 0) {
    const reason = clearedReason(cleared);
    skipped[reason] = (skipped[reason] ?? 0) + found.length;
  }
  return false;
}

/**
 * ADR-0027 §2: only a requirement whose results failed before overrides is
 * considered; cleared names the override type that drove it non-failing, if one
 * did, which decides whether it is flagged or omitted.
 */
function consideration(req: Obj): { cleared: string } | undefined {
  const status = statusOf(req);
  if (status.raw !== 'failed') return undefined;
  if (status.rollup === 'failed') return { cleared: '' };
  if (!status.suppressed) return undefined;
  return { cleared: getStr(governingOverrideOf(asArr(req.statusOverrides) ?? []), 'type') };
}

/** Names an omitted override type in the skipped-findings warning. */
function clearedReason(overrideType: string): string {
  if (overrideType === '') return 'an override in force';
  return `${'aeiou'.includes(overrideType.charAt(0)) ? 'an' : 'a'} ${overrideType} in force`;
}

function flagFalsePositive(vuln: Obj, req: Obj): void {
  const description = getStr(governingOverrideOf(asArr(req.statusOverrides) ?? []), 'reason') || 'HDF falsePositive override';
  vuln.flags = [...(asArr(vuln.flags) ?? []), { type: 'flagged-as-likely-false-positive', origin: 'hdf', description }];
}

/** extensions.passthrough.gitlab, which gitlab-to-hdf writes. */
function carriedBlock(doc: Obj): Obj | undefined {
  return asMap(asMap(asMap(doc.extensions)?.passthrough)?.gitlab);
}

interface ConsideredRequirement {
  baseline: string;
  req: Obj;
  cleared: string;
}

/** The document, chosen baselines and requirements to consider. Mirrors Go. */
function selection(
  input: string,
  converterName: string,
  want: string,
  kind: Kind | ''
): { doc: Obj; selected: Obj[]; considered: ConsideredRequirement[] } {
  const { doc, items } = requireHdfResults(input, converterName);
  const selected = selectBaselines(items, want, converterName, kind);
  const considered: ConsideredRequirement[] = [];
  for (const baseline of selected) {
    for (const raw of asArr(baseline.requirements) ?? []) {
      const req = asMap(raw);
      const admitted = req ? consideration(req) : undefined;
      if (req && admitted) considered.push({ baseline: getStr(baseline, 'name'), req, cleared: admitted.cleared });
    }
  }
  return { doc, selected, considered };
}

/** The report type gitlab-to-hdf read the document from, or '' (ADR-0027 §5). */
function recordKind(doc: Obj): string {
  return getStr(asMap(carriedBlock(doc)?.scan), 'type');
}

/** The first result's UTF-8 JSON rawSourceRecord content; never code (ADR-0017 §5). */
function gitlabRecord(req: Obj): string {
  for (const raw of asArr(req.results) ?? []) {
    const rec = asMap(asMap(raw)?.rawSourceRecord);
    if (!rec) continue;
    if (getStr(rec, 'encoding') !== 'utf-8' || getStr(rec, 'mediaType') !== 'application/json') return '';
    return getStr(rec, 'content');
  }
  return '';
}

/**
 * The baseline named want, else every baseline except those recorded as another
 * GitLab report type than kind; kind '' keeps them all. Mirrors Go.
 */
function selectBaselines(baselines: unknown[], want: string, converterName: string, kind: Kind | ''): Obj[] {
  const selected: Obj[] = [];
  const names: string[] = [];
  const otherTypes: string[] = [];
  for (const raw of baselines) {
    const b = asMap(raw);
    if (!b) continue;
    const name = getStr(b, 'name');
    names.push(name);
    if (want !== '') {
      if (name === want) selected.push(b);
    } else if (kind !== '' && !ofReportType(b, kind)) {
      otherTypes.push(name);
    } else {
      selected.push(b);
    }
  }
  if (want !== '' && selected.length === 0) {
    throw new Error(`${converterName}: no baseline named "${want}"; the document has: ${names.join(', ')}`);
  }
  if (otherTypes.length > 0) {
    emitConverterWarning(`${converterName}: ${otherTypes.length} baseline(s) of other GitLab report types left out: ${otherTypes.join(', ')}`);
  }
  return selected;
}

/**
 * Whether baseline b may hold findings of kind: it records no GitLab report type,
 * or records kind's, which GitLab's API spells in upper case. Mirrors Go.
 */
function ofReportType(b: Obj, kind: Kind): boolean {
  const recorded = getStr(asMap(asMap(asMap(b.extensions)?.passthrough)?.gitlab), 'reportType');
  return recorded === '' || recorded.toLowerCase() === kind;
}

/** What one report's findings are built against. Mirrors Go's target. */
interface Target {
  kind: Kind;
  vectors: VectorPattern[];
  refsAreFiles: boolean;
  ownRecords: boolean;
  root: string;
  /** The document's containerImage components. */
  images: Obj[];
}

/**
 * One failed requirement's vulnerabilities, each location not written by reason,
 * the paths rerooted, and the failed results that shared the requirement's location.
 */
async function findings(
  req: Obj,
  baseline: string,
  t: Target
): Promise<{ found: Obj[]; skips: Record<string, number>; moved: number; shared: number }> {
  const origin = t.ownRecords ? originVulnerability(req, t.kind) : undefined;
  if (origin) return { found: [await fromOrigin(req, origin, t.vectors)], skips: {}, moved: 0, shared: 0 };
  if (t.kind === 'dependency_scanning') {
    const ds = await dependencyFindings(req, baseline, t);
    if (getStr(req, 'id') === '') return { found: [], skips: skipNoId(ds.skips, ds.found.length), moved: 0, shared: 0 };
    return { ...ds, shared: 0 };
  }
  if (t.kind === CONTAINER_SCANNING) {
    const { found, skips } = await containerFindings(req, baseline, t);
    if (getStr(req, 'id') === '') return { found: [], skips: skipNoId(skips, found.length), moved: 0, shared: 0 };
    return { found, skips, moved: 0, shared: 0 };
  }
  const { places, skips, rerooted, unlocated } = sastPlaces(req, t.refsAreFiles, t.root);
  if (getStr(req, 'id') === '') return { found: [], skips: skipNoId(skips, places.length), moved: 0, shared: 0 };
  const found = await Promise.all(places.map((loc) => vulnerability(req, idName(baseline, req, loc, ''), sastLocation(loc), undefined, t.vectors)));
  return { found, skips, moved: rerooted, shared: unlocated };
}

/** The container image a Container Scanning finding names. */
interface Image {
  name: string;
  os: string;
}

/** The document's containerImage components. Mirrors Go. */
function containerImages(doc: Obj): Obj[] {
  return (asArr(doc.components) ?? []).map(asMap).filter((c): c is Obj => getStr(c, 'type') === 'containerImage');
}

/** The baseline's image, or why there is none (ADR-0027 §2). Mirrors Go's imageFor. */
function imageFor(images: Obj[], baseline: string): Image | { reason: string } {
  if (images.length === 0) return { reason: SKIP_NO_IMAGE };
  const named = images.length === 1 ? images : images.filter((c) => stringSlice(c.baselineRefs).includes(baseline));
  if (named.length !== 1) return { reason: SKIP_AMBIGUOUS_IMAGE };
  const chosen = named[0]!;
  const name = getStr(chosen, 'name');
  const osName = getStr(chosen, 'osName');
  const osVersion = getStr(chosen, 'osVersion');
  if (name === '') return { reason: SKIP_NO_IMAGE };
  if (osName === '' || osVersion === '') return { reason: SKIP_NO_OPERATING_SYSTEM };
  return { name, os: `${osName}:${osVersion}` };
}

/** Counts the n findings of a requirement with no id, which gives none. Mirrors Go. */
function skipNoId(skips: Record<string, number>, n: number): Record<string, number> {
  if (n > 0) skips[SKIP_NO_ID] = (skips[SKIP_NO_ID] ?? 0) + n;
  return skips;
}

/** One finding per package GitLab can name, on the baseline's image. Mirrors Go. */
async function containerFindings(req: Obj, baseline: string, t: Target): Promise<{ found: Obj[]; skips: Record<string, number> }> {
  const entries = (asArr(req.affectedPackages) ?? []).filter((p) => asMap(p) !== undefined).length;
  if (entries === 0) return { found: [], skips: { [SKIP_NO_PACKAGE]: 1 } };
  const img = imageFor(t.images, baseline);
  if ('reason' in img) return { found: [], skips: { [img.reason]: entries } };
  const named = packages(req);
  const skips: Record<string, number> = {};
  if (entries > named.length) skips[SKIP_NO_PACKAGE_VERSION] = entries - named.length;
  const written: Pkg[] = [];
  for (const p of named) {
    if (!written.some((w) => w.name === p.name && w.version === p.version)) written.push(p);
  }
  const found = await Promise.all(
    written.map((p) => vulnerability(req, idName(baseline, req, { file: '', start: 0, end: 0 }, img.name, p), containerLocation(img, p), undefined, t.vectors))
  );
  return { found, skips };
}

function containerLocation(img: Image, p: Pkg): Obj {
  return { image: img.name, operating_system: img.os, dependency: { package: { name: p.name }, version: p.version } };
}

/** The requirement's locations as linkable repository paths, no repeats. Mirrors Go. */
function sastPlaces(
  req: Obj,
  refsAreFiles: boolean,
  root: string
): { places: Location[]; skips: Record<string, number>; rerooted: number; unlocated: number } {
  const places: Location[] = [];
  const skips: Record<string, number> = {};
  let rerooted = 0;
  const { locations: all, unlocated } = locations(req);
  for (const loc of all) {
    for (const ref of splitPaths(loc.file)) {
      const r = repoFile(ref, refsAreFiles, root);
      if ('reason' in r) {
        skips[r.reason] = (skips[r.reason] ?? 0) + 1;
        continue;
      }
      const place: Location = { file: r.file, start: loc.start, end: loc.end };
      if (places.some((o) => o.file === place.file && o.start === place.start && o.end === place.end)) continue;
      places.push(place);
      if (r.moved) rerooted++;
    }
  }
  return { places, skips, rerooted, unlocated };
}

/** The paths a ref joins with newlines (Veracode), or the ref. Mirrors Go. */
function splitPaths(ref: string): string[] {
  const out = ref
    .split('\n')
    .map((part) => (part.endsWith('\r') ? part.slice(0, -1) : part))
    .filter((part) => part !== '');
  return out.length > 0 ? out : [''];
}

const FILE_SCHEME = /^file:/i;
const DRIVE_PATH = /^\/[A-Za-z]:(\/|$)/;

function trimTrailingSlashes(path: string): string {
  let out = path;
  while (out.endsWith('/')) out = out.slice(0, -1);
  return out;
}

/** ref as GitLab can link it, or the reason it names no file. Mirrors Go's repoFile. */
function repoFile(ref: string, refsAreFiles: boolean, root: string): { file: string; moved: boolean } | { reason: string } {
  if (ref === '') return { reason: SKIP_NO_FILE };
  if (!refsAreFiles) return { reason: SKIP_NOT_A_FILE };
  let path = ref;
  if (FILE_SCHEME.test(ref)) {
    const decoded = fileUriPath(ref.slice(5));
    if (decoded === undefined) return { reason: SKIP_NOT_A_FILE };
    path = DRIVE_PATH.test(decoded) ? decoded.slice(1) : decoded;
  } else if (URI_SCHEME.test(ref)) {
    return { reason: SKIP_NOT_A_FILE };
  }
  const p = parsePath(path);
  if (p === undefined) return { reason: SKIP_NOT_A_FILE };
  if (p.escapes) return { reason: SKIP_OUTSIDE_REPO };
  if (p.segments.length === 0) return { reason: SKIP_NOT_A_FILE };
  if (!p.absolute) return { file: p.segments.join('/'), moved: false };
  const base = parsePath(root);
  if (base === undefined || !base.absolute || base.drive !== p.drive || !hasPrefix(p.segments, base.segments, p.drive !== '')) {
    return { file: p.segments.join('/'), moved: true };
  }
  if (p.segments.length === base.segments.length) return { reason: SKIP_NOT_A_FILE };
  return { file: p.segments.slice(base.segments.length).join('/'), moved: false };
}

/** Whether path starts with root's segments, ASCII case aside on a drive. Mirrors Go. */
function hasPrefix(path: string[], root: string[], windows: boolean): boolean {
  if (path.length < root.length) return false;
  return root.every((segment, i) => segment === path[i] || (windows && asciiLower(segment) === asciiLower(path[i]!)));
}

/** Only ASCII folds, so Go and JavaScript, whose Unicode case folding differs, agree. */
function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/** A ref read as a path, dot segments resolved (RFC 3986 §5.2.4). Mirrors Go. */
interface ParsedPath {
  drive: string;
  absolute: boolean;
  segments: string[];
  escapes: boolean;
}

/** ref as a POSIX or Windows path; undefined for UNC and C:src. Mirrors Go. */
function parsePath(ref: string): ParsedPath | undefined {
  if (ref.startsWith('\\\\')) return undefined;
  let s = ref.replace(/\\/g, '/');
  const p: ParsedPath = { drive: '', absolute: false, segments: [], escapes: false };
  if (/^[A-Za-z]:/.test(s)) {
    if (s.length === 2 || s[2] !== '/') return undefined;
    p.drive = s[0]!.toUpperCase();
    p.absolute = true;
    s = s.slice(3);
  } else if (s.startsWith('/')) {
    p.absolute = true;
  }
  for (const segment of s.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (p.segments.length > 0) p.segments.pop();
      else if (!p.absolute) p.escapes = true;
      continue;
    }
    p.segments.push(segment);
  }
  return p;
}

/** A file URI's decoded path after its scheme, for an empty or localhost authority. */
function fileUriPath(rest: string): string | undefined {
  let path = rest;
  if (path.startsWith('//')) {
    const slash = path.indexOf('/', 2);
    if (slash < 0) return undefined;
    const authority = path.slice(2, slash);
    if (authority !== '' && authority.toLowerCase() !== 'localhost') return undefined;
    path = path.slice(slash);
  }
  if (!path.startsWith('/')) return undefined;
  try {
    return decodeURIComponent(path);
  } catch {
    return undefined;
  }
}

/** One finding. Mirrors Go's vulnerability. */
async function vulnerability(
  req: Obj,
  name: string,
  location: Obj | undefined,
  origin: Obj | undefined,
  vectors: VectorPattern[]
): Promise<Obj> {
  const vuln: Obj = {
    id: await nameBasedUuid(name),
    name: capped(title(req), MAX_NAME),
    identifiers: identifiers(req),
    location,
    severity: severity(req, origin),
  };
  setIf(vuln, 'description', defaultDescription(req));
  setIf(vuln, 'solution', capped(labelled(req, 'fix'), MAX_SOLUTION));
  const linksFound = links(req);
  if (linksFound.length > 0) vuln.links = linksFound;
  const vectorsFound = cvssVectors(req, vectors);
  if (vectorsFound.length > 0) vuln.cvss_vectors = vectorsFound;
  return vuln;
}

interface Pkg {
  name: string;
  version: string;
}

/** Operating-system purl types, named without the distribution namespace. Mirrors Go. */
const OS_PURL_TYPES = new Set(['apk', 'deb', 'rpm']);

/** The requirement's affectedPackages entries. Mirrors Go's packageMaps. */
function packageMaps(req: Obj): Obj[] {
  return (asArr(req.affectedPackages) ?? []).map(asMap).filter((p): p is Obj => p !== undefined);
}

/** The affectedPackages GitLab can name. Mirrors Go's packages. */
export function packages(req: Obj): Pkg[] {
  return packageMaps(req)
    .map(namedPackage)
    .filter((p): p is Pkg => p !== undefined);
}

/** A package as GitLab names it, or undefined without a name and version. Mirrors Go. */
function namedPackage(p: Obj): Pkg | undefined {
  let name = getStr(p, 'name');
  let version = getStr(p, 'version');
  const parsed = parsePurl(getStr(p, 'purl'));
  if (parsed) {
    name = purlName(parsed);
    if (parsed.version !== null) version = parsed.version;
  }
  return name !== '' && version !== '' ? { name, version } : undefined;
}

/** A package's sourceTree location paths, its manifests (ADR-0027 §2). Mirrors Go. */
function sourceTreePaths(p: Obj): string[] {
  return (asArr(p.locations) ?? [])
    .map(asMap)
    .filter((loc): loc is Obj => getStr(loc, 'context') === 'sourceTree')
    .map((loc) => getStr(loc, 'path'));
}

/**
 * One finding per package GitLab can name and per sourceTree location of it,
 * written as a repository path by SAST's rule. Mirrors Go's dependencyFindings.
 */
async function dependencyFindings(
  req: Obj,
  baseline: string,
  t: Target
): Promise<{ found: Obj[]; skips: Record<string, number>; moved: number }> {
  const list = packageMaps(req);
  if (list.length === 0) return { found: [], skips: { [SKIP_NO_PACKAGE]: 1 }, moved: 0 };
  const skips: Record<string, number> = {};
  const count = (reason: string): void => {
    skips[reason] = (skips[reason] ?? 0) + 1;
  };
  const pending: Array<{ name: string; file: string; p: Pkg }> = [];
  let moved = 0;
  for (const raw of list) {
    const p = namedPackage(raw);
    const paths = sourceTreePaths(raw);
    if (!p) count(SKIP_NO_PACKAGE_VERSION);
    else if (paths.length === 0) count(SKIP_NO_SOURCE_TREE_LOCATION);
    else moved += manifestPlaces(req, baseline, t, p, paths, pending, count);
  }
  const found = await Promise.all(
    pending.map(({ name, file, p }) => vulnerability(req, name, dependencyLocation(file, p), undefined, t.vectors))
  );
  return { found, skips, moved };
}

/** Adds p at each path, once per id; returns how many were written repo-relative. */
function manifestPlaces(
  req: Obj,
  baseline: string,
  t: Target,
  p: Pkg,
  paths: string[],
  pending: Array<{ name: string; file: string; p: Pkg }>,
  count: (reason: string) => void
): number {
  let moved = 0;
  for (const ref of paths.flatMap(splitPaths)) {
    const r = repoFile(ref, t.refsAreFiles, t.root);
    if ('reason' in r) {
      count(r.reason);
      continue;
    }
    const name = idName(baseline, req, { file: r.file, start: 0, end: 0 }, '', p);
    if (pending.some((w) => w.name === name)) continue;
    pending.push({ name, file: r.file, p });
    if (r.moved) moved++;
  }
  return moved;
}

function dependencyLocation(file: string, p: Pkg): Obj {
  return { file, dependency: { package: { name: p.name }, version: p.version } };
}

/** The purl's name, after its namespace unless an operating-system type. Mirrors Go. */
function purlName(parsed: ParsedPurl): string {
  return parsed.namespace && !OS_PURL_TYPES.has(parsed.type) ? `${parsed.namespace}/${parsed.name}` : parsed.name;
}

interface Location {
  file: string;
  start: number;
  end: number;
}

/** One failed result's location and message. */
interface Place extends Location {
  message: string;
}

const sameLocation = (a: Location, b: Location): boolean => a.file === b.file && a.start === b.start && a.end === b.end;

/**
 * Where the requirement failed, with messages, no repeats. With several failed
 * results, those with no location of their own share the requirement's once
 * (ADR-0027 §2); `unlocated` counts the rest. Mirrors Go's places.
 */
function places(req: Obj): { places: Place[]; unlocated: number } {
  const results = asArr(req.results) ?? [];
  const ordinals: number[] = [];
  results.forEach((raw, i) => {
    if (getStr(asMap(raw), 'status') === 'failed') ordinals.push(i);
  });
  const out: Place[] = [];
  let unlocated = 0;
  let sharing = false;
  for (const ordinal of ordinals) {
    if (ordinals.length > 1 && !hasOwnLocation(req, ordinal)) {
      if (sharing) {
        unlocated++;
        continue;
      }
      sharing = true;
    }
    const p = placeOf(req, ordinal, getStr(asMap(results[ordinal]), 'message'));
    if (!out.some((o) => sameLocation(o, p) && o.message === p.message)) out.push(p);
  }
  return { places: out, unlocated };
}

/** The result at `ordinal`'s location, with its message. Mirrors Go's placeOf. */
function placeOf(req: Obj, ordinal: number, message: string): Place {
  const { source, region } = resultLocation(req, ordinal);
  return {
    file: getStr(source, 'ref'),
    start: typeof region.startLine === 'number' ? region.startLine : 0,
    end: typeof region.endLine === 'number' ? region.endLine : 0,
    message,
  };
}

/** The requirement's places without messages, no repeats. Mirrors Go's locations. */
function locations(req: Obj): { locations: Location[]; unlocated: number } {
  const out: Location[] = [];
  const { places: all, unlocated } = places(req);
  for (const { file, start, end } of all) {
    if (!out.some((o) => sameLocation(o, { file, start, end }))) out.push({ file, start, end });
  }
  return { locations: out, unlocated };
}

function sastLocation(loc: Location): Obj {
  const out: Obj = { file: loc.file };
  if (loc.start > 0) out.start_line = loc.start;
  if (loc.end > 0) out.end_line = loc.end;
  return out;
}

const ID_PREFIX = 'https://mitre.github.io/hdf-libs/gitlab-report-id/';
const MAX_NAME = 255;
const MAX_SOLUTION = 7000;

/** ADR-0027 §4's id key; image is empty outside Container Scanning. */
function idName(baseline: string, req: Obj, loc: Location, image: string, p?: Pkg): string {
  const parts = [baseline, getStr(req, 'id'), loc.file, loc.start > 0 ? String(Math.trunc(loc.start)) : ''];
  if (loc.end > 0) parts.push(String(Math.trunc(loc.end)));
  if (image !== '') parts.push(image);
  if (p) parts.push(p.name, p.version);
  return ID_PREFIX + parts.join('\u0000');
}

const URL_NAMESPACE = Uint8Array.from([
  0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
]);

/**
 * RFC 9562 Appendix B.2: a UUIDv8 from SHA-256 over the URL namespace and the
 * name. Mirrors Go's nameBasedUUID.
 */
async function nameBasedUuid(name: string): Promise<string> {
  const encoded = new TextEncoder().encode(name);
  const bytes = new Uint8Array(URL_NAMESPACE.length + encoded.length);
  bytes.set(URL_NAMESPACE);
  bytes.set(encoded, URL_NAMESPACE.length);
  const h = (await sha256(bytes)).slice(0, 32).split('');
  h[12] = '8';
  h[16] = ((Number.parseInt(h[16]!, 16) & 0x3) | 0x8).toString(16);
  const s = h.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

function labelled(req: Obj, label: string): string {
  for (const raw of asArr(req.descriptions) ?? []) {
    const d = asMap(raw);
    if (getStr(d, 'label') === label) return getStr(d, 'data');
  }
  return '';
}

/** Cuts s to at most limit code points, ending in an ellipsis when cut. */
function capped(s: string, limit: number): string {
  const points = Array.from(s);
  return points.length <= limit ? s : `${points.slice(0, limit - 1).join('')}…`;
}

/** The whole requirement, so gitlab-to-hdf restores it unchanged. */
function details(req: Obj): Obj {
  return { hdf: { name: 'HDF requirement', type: 'code', lang: 'json', value: stringifyLine(canonicalize(req)) } };
}

function identifiers(req: Obj): Obj[] {
  const id = getStr(req, 'id');
  const out: Obj[] = [{ type: 'hdf_requirement', name: id, value: id }];
  for (const cwe of stringSlice(req.cwe)) {
    out.push({ type: 'cwe', name: cwe, value: cwe.replace(/^CWE-/, '') });
  }
  const seen = new Set<string>();
  for (const c of cvssEntries(req)) {
    const cve = getStr(c, 'source');
    if (cve.slice(0, 4).toUpperCase() === 'CVE-' && !seen.has(cve)) {
      seen.add(cve);
      out.push({ type: 'cve', name: cve, value: cve });
    }
  }
  return out;
}

function cvssEntries(req: Obj): Obj[] {
  return (asArr(req.cvss) ?? []).flatMap((raw) => {
    const c = asMap(raw);
    return c ? [c] : [];
  });
}

const MAX_CVSS = 10;

function cvssVectors(req: Obj, forms: VectorPattern[]): Obj[] {
  return admitted(cvssEntries(req).map((c) => ({ vendor: 'unknown', vector: getStr(c, 'baseVector') })), forms);
}

interface VendorVector {
  vendor: string;
  vector: string;
}

/** A GitLab-origin record's own cvss_vectors, vendor kept; undefined if it has none. */
function originVectors(origin: Obj): VendorVector[] | undefined {
  const list = asArr(origin.cvss_vectors);
  if (!list || list.length === 0) return undefined;
  return list.map((raw) => {
    const entry = asMap(raw) ?? {};
    return { vendor: getStr(entry, 'vendor') || 'unknown', vector: getStr(entry, 'vector') };
  });
}

/** The pairs whose vector a form of the target version admits, at most MAX_CVSS. */
function admitted(pairs: VendorVector[], forms: VectorPattern[]): Obj[] {
  const out: Obj[] = [];
  for (const { vendor, vector } of pairs) {
    const n = Array.from(vector).length;
    if (forms.some((f) => n >= f.min && n <= f.max && f.re.test(vector)) && out.length < MAX_CVSS) {
      out.push({ vendor, vector });
    }
  }
  return out;
}

async function fromOrigin(req: Obj, origin: Obj, vectors: VectorPattern[]): Promise<Obj> {
  const vuln = await vulnerability(req, '', asMap(origin.location), origin, vectors);
  vuln.id = origin.id;
  vuln.identifiers = origin.identifiers;
  delete vuln.links;
  const carried = asArr(origin.links);
  if (carried) vuln.links = carried;
  const flags = asArr(origin.flags);
  if (flags) vuln.flags = flags;
  const pairs = originVectors(origin);
  if (pairs) {
    delete vuln.cvss_vectors;
    const found = admitted(pairs, vectors);
    if (found.length > 0) vuln.cvss_vectors = found;
  }
  // A record with no name has the reader's id fallback as title; GitLab titles it itself.
  if (getStr(origin, 'name') === '' && title(req) === getStr(origin, 'id')) delete vuln.name;
  const restored = originDetails(origin);
  if (Object.keys(restored).length > 0) vuln.details = restored;
  return vuln;
}

/** The record's own details, without a details["hdf"] it carried. Mirrors Go. */
function originDetails(origin: Obj): Obj {
  return Object.fromEntries(Object.entries(asMap(origin.details) ?? {}).filter(([key]) => key !== 'hdf'));
}

/** The GitLab vulnerability kept in rawSourceRecord, if this type can restore it. */
function originVulnerability(req: Obj, kind: string): Obj | undefined {
  // asMap rejects anything that is not one JSON object; parseHdf throws on non-JSON.
  let v: Obj | undefined;
  try {
    v = asMap(parseHdf<unknown>(gitlabRecord(req)));
  } catch {
    return undefined;
  }
  if (!v || getStr(v, 'id') === '' || (asArr(v.identifiers) ?? []).length === 0 || !locatedFor(kind, asMap(v.location))) {
    return undefined;
  }
  return v;
}

/** Whether loc has every member kind's location requires. Mirrors Go. */
function locatedFor(kind: string, loc: Obj | undefined): boolean {
  const required = kind === CONTAINER_SCANNING ? ['image', 'operating_system'] : ['file'];
  if (required.some((key) => getStr(loc, key) === '')) return false;
  if (kind === 'sast') return true;
  const dep = asMap(loc?.dependency);
  return getStr(asMap(dep?.package), 'name') !== '' && getStr(dep, 'version') !== '';
}

// A Map: an origin severity is untrusted, and "constructor" must find nothing.
const GITLAB_SEVERITIES: ReadonlyMap<string, string> = new Map([
  ['critical', 'Critical'],
  ['high', 'High'],
  ['medium', 'Medium'],
  ['low', 'Low'],
  ['informational', 'Info'],
  ['info', 'Info'],
  ['unknown', 'Unknown'],
]);

/** ADR-0027 §6. Mirrors Go's severity. */
function severity(req: Obj, origin: Obj | undefined): string {
  const reScored = impactOverrideInForce(req);
  if (reScored !== undefined) return GITLAB_SEVERITIES.get(impactToSeverity(reScored))!;
  for (const s of [getStr(origin, 'severity'), getStr(req, 'severity')]) {
    const v = GITLAB_SEVERITIES.get(s.toLowerCase());
    if (v) return v;
  }
  if (getStr(asMap(req.tags), UNRATED_SEVERITY_TAG) === UNRATED_SEVERITY_VALUE) return 'Unknown';
  const impact = typeof req.impact === 'number' ? req.impact : 0;
  return GITLAB_SEVERITIES.get(impactToSeverity(impact))!;
}

function title(req: Obj): string {
  return getStr(req, 'title') || getStr(req, 'id');
}

function buildScan(doc: Obj, baselines: Obj[], kind: Kind, ownRecords: boolean, converterName: string, converterVersion: string): Obj {
  const carried = asMap(carriedBlock(doc)?.scan);
  if (carried && ownRecords) {
    const restored: Obj = { ...carried, type: kind };
    // The HDF parser rewrote GitLab's zone-less times to canonical UTC.
    for (const key of ['start_time', 'end_time']) {
      const t = rfc3339(getStr(carried, key));
      if (t !== undefined) restored[key] = gitlabTime(t);
    }
    return restored;
  }
  // With no time recorded anywhere, the zero time is HDF's own "not recorded".
  const times = scanTimes(doc, baselines) ?? { start: ZERO_TIME, end: ZERO_TIME };
  return {
    type: kind,
    status: 'success',
    start_time: gitlabTime(times.start),
    end_time: gitlabTime(times.end),
    scanner: scanner(doc),
    analyzer: { id: 'hdf', name: converterName, version: converterVersion || 'unknown', vendor: { name: 'MITRE' } },
  };
}

// RFC 3339 §5.6 date-time, either case of T and Z: the grammar the Go twin reads.
// Field ranges are checked after the match, keeping the pattern simple.
const RFC3339 = /^(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(?:[Zz]|([+-])(\d\d):(\d\d))$/;
// Group and maximum of hour, minute, second, zone hour and zone minute.
const FIELD_MAX: readonly (readonly [number, number])[] = [
  [4, 23],
  [5, 59],
  [6, 59],
  [9, 23],
  [10, 59],
];
const NS_PER_SECOND = 1_000_000_000n;
const MAX_INT64 = 2n ** 63n - 1n;
const MIN_INT64 = -(2n ** 63n);

/**
 * Nanoseconds since the epoch of an RFC 3339 date-time, as Go's time.Parse reads
 * it: nanosecond precision, fraction digits past nine dropped, impossible days refused.
 */
export function rfc3339(value: string): bigint | undefined {
  const m = RFC3339.exec(value);
  if (!m) return undefined;
  const part = (i: number): number => Number(m[i] ?? '0');
  if (FIELD_MAX.some(([i, max]) => part(i) > max)) return undefined;
  const day = new Date(0);
  day.setUTCFullYear(part(1), part(2) - 1, part(3));
  if (day.getUTCMonth() !== part(2) - 1 || day.getUTCDate() !== part(3)) return undefined;
  const offset = zoneOffset(m[8], part(9) * 3600 + part(10) * 60);
  const seconds = day.getTime() / 1000 + part(4) * 3600 + part(5) * 60 + part(6) - offset;
  return BigInt(seconds) * NS_PER_SECOND + BigInt((m[7] ?? '').slice(0, 9).padEnd(9, '0'));
}

function zoneOffset(sign: string | undefined, seconds: number): number {
  if (!sign) return 0;
  return sign === '-' ? -seconds : seconds;
}

/** Go's time.Duration of a float run time: truncated toward zero, saturating. */
export function runDuration(seconds: number): bigint {
  const ns = seconds * 1e9;
  if (Number.isNaN(ns)) return 0n;
  if (ns >= 2 ** 63) return MAX_INT64;
  if (ns <= -(2 ** 63)) return MIN_INT64;
  return BigInt(Math.trunc(ns));
}

const ZERO_TIME = rfc3339('0001-01-01T00:00:00Z') ?? 0n;

/** GitLab's scan time: UTC with no zone and no fraction. */
function gitlabTime(ns: bigint): string {
  const floored = ns < 0n && ns % NS_PER_SECOND !== 0n ? ns / NS_PER_SECOND - 1n : ns / NS_PER_SECOND;
  return new Date(Number(floored) * 1000).toISOString().slice(0, 19);
}

/** The document's tool, or the HDF generator when it names none. */
function scanner(doc: Obj): Obj {
  const tool = asMap(doc.tool);
  let name = getStr(tool, 'name');
  let version = getStr(tool, 'version');
  if (name === '') {
    const generator = asMap(doc.generator);
    name = getStr(generator, 'name');
    version = getStr(generator, 'version');
  }
  return { id: slug(name), name, version: version || 'unknown', vendor: { name: 'MITRE' } };
}

/** Earliest result start to latest result end, else the timestamp. Mirrors Go. */
function scanTimes(doc: Obj, baselines: Obj[]): { start: bigint; end: bigint } | undefined {
  let start: bigint | undefined;
  let end: bigint | undefined;
  for (const res of exportedResults(baselines)) {
    const span = resultSpan(res);
    if (!span) continue;
    if (start === undefined || span.start < start) start = span.start;
    if (end === undefined || span.end > end) end = span.end;
  }
  if (start !== undefined && end !== undefined) return { start, end };
  const ts = rfc3339(getStr(doc, 'timestamp'));
  return ts === undefined || ts === ZERO_TIME ? undefined : { start: ts, end: ts };
}

function exportedResults(baselines: Obj[]): (Obj | undefined)[] {
  return baselines.flatMap((b) =>
    (asArr(b.requirements) ?? []).flatMap((r) => (asArr(asMap(r)?.results) ?? []).map((res) => asMap(res)))
  );
}

/** A result's start, and start plus run time, when it has one. Mirrors Go. */
function resultSpan(res: Obj | undefined): { start: bigint; end: bigint } | undefined {
  const start = rfc3339(getStr(res, 'startTime'));
  if (start === undefined || start === ZERO_TIME) return undefined;
  return { start, end: start + runDuration(typeof res?.runTime === 'number' ? res.runTime : 0) };
}

interface VectorPattern {
  re: RegExp;
  min: number;
  max: number;
}

/** cvss_vectors' forms, read from the vendored schema. Mirrors Go's vectorPatterns. */
function vectorPatterns(schema: object): VectorPattern[] {
  let node: unknown = schema;
  for (const key of ['properties', 'vulnerabilities', 'items', 'properties', 'cvss_vectors', 'items', 'oneOf']) {
    node = asMap(node)?.[key];
  }
  const out = (asArr(node) ?? []).map((raw): VectorPattern => {
    const vector = asMap(asMap(asMap(raw)?.properties)?.vector);
    return {
      re: new RegExp(getStr(vector, 'pattern'), 'u'),
      min: typeof vector?.minLength === 'number' ? vector.minLength : 0,
      max: typeof vector?.maxLength === 'number' ? vector.maxLength : 0,
    };
  });
  if (out.length === 0) throw new Error('no cvss_vectors forms found');
  return out;
}

/** Exported for tests. */
export function slug(name: string): string {
  return (
    name
      .replace(/[^A-Za-z0-9]+/g, '-')
      .toLowerCase()
      .replace(/^-|-$/g, '') || name
  );
}

/** Why a Code Quality finding with no line is skipped. Mirrors Go's SkipNoLine. */
export const SKIP_NO_LINE = 'no line';

// ADR-0027 §6's scale moved one step down.
const CODE_QUALITY_SEVERITIES: ReadonlyMap<string, string> = new Map([
  ['Critical', 'blocker'],
  ['High', 'critical'],
  ['Medium', 'major'],
  ['Low', 'minor'],
  ['Info', 'info'],
  ['Unknown', 'info'],
]);

const CODE_QUALITY_LEVELS: readonly string[] = ['info', 'minor', 'major', 'critical', 'blocker'];

/** A built Code Quality report and the findings not written. */
export interface CodeQualityReport {
  issues: Obj[];
  skipped: Record<string, number>;
  /** Issues whose absolute path was written as repo-relative. */
  rerooted: number;
  /** Skipped places of requirements no override cleared. */
  unwritable: number;
  /** Failed results not written again at their requirement's location (ADR-0027 §2). */
  unlocated: number;
}

/**
 * Builds a GitLab Code Quality report (ADR-0027 §8), checks it against GitLab's
 * documented field table, and encodes it. Mirrors Go's ExportCodeQuality.
 */
export async function exportCodeQuality(input: string, converterName: string, options: Options): Promise<string> {
  if (options.version) {
    throw new Error(`${converterName}: GitLab Code Quality has no schema versions; drop "@${options.version}"`);
  }
  const report = await buildCodeQuality(input, converterName, options);
  try {
    checkCodeQuality(report.issues);
  } catch (e) {
    throw new Error(
      `${converterName}: the report does not meet GitLab's Code Quality field table: ${e instanceof Error ? e.message : String(e)}`
    );
  }
  warnSkipped(converterName, report.skipped);
  warnRerooted(converterName, report.rerooted, options.projectRoot ?? '');
  warnUnlocated(converterName, report.unlocated);
  return emptyChecked(converterName, `${stringifyDocument(canonicalize(report.issues))}\n`, report.issues.length, report.unwritable);
}

/** Assembles a Code Quality report, unchecked. Mirrors Go's BuildCodeQuality. */
export async function buildCodeQuality(input: string, converterName: string, options: Options): Promise<CodeQualityReport> {
  const { doc, considered } = selection(input, converterName, options.baseline ?? '', '');
  const kind = recordKind(doc);
  const report: CodeQualityReport = { issues: [], skipped: {}, rerooted: 0, unlocated: 0, unwritable: 0 };
  const paths: PathRule = {
    refsAreFiles: !CONFIG_PATH_GENERATORS.has(getStr(asMap(doc.generator), 'name')),
    root: options.projectRoot ?? '',
  };
  const candidates: CodeQualityCandidate[] = [];
  for (const f of considered) {
    const origin = kind === '' ? undefined : originVulnerability(f.req, kind);
    const before = total(report.skipped);
    candidates.push(...candidatesOf(f, CODE_QUALITY_SEVERITIES.get(severity(f.req, origin)) ?? '', report, paths));
    // Code Quality has no flags, so a falsePositive clears its issues too.
    if (f.cleared === '') report.unwritable += total(report.skipped) - before;
  }
  const occurrences = new Map<string, number>();
  const written = new Set<string>();
  const numbered: Array<CodeQualityCandidate & { occurrence: number }> = [];
  for (const c of candidates) {
    const key = [c.baseline, c.id, c.path, c.description].join('\0');
    const place = `${key}\0${c.place.start}\0${c.place.end}`;
    if (written.has(place)) continue;
    written.add(place);
    if (c.cleared !== '') {
      const reason = clearedReason(c.cleared);
      report.skipped[reason] = (report.skipped[reason] ?? 0) + 1;
      continue;
    }
    const occurrence = occurrences.get(key) ?? 0;
    occurrences.set(key, occurrence + 1);
    numbered.push({ ...c, occurrence });
  }
  const hashed = await Promise.all(
    numbered.map(async (c) => ({
      ...c,
      fingerprint: await sha256(new TextEncoder().encode([c.baseline, c.id, c.path, c.description, String(c.occurrence)].join('\0'))),
    }))
  );
  for (const c of hashed) {
    if (c.moved) report.rerooted++;
    const lines: Obj = { begin: c.place.start };
    if (isLine(c.place.end)) lines.end = c.place.end;
    report.issues.push({ description: c.description, check_name: c.id, fingerprint: c.fingerprint, severity: c.level, location: { path: c.path, lines } });
  }
  return report;
}

interface CodeQualityCandidate {
  baseline: string;
  id: string;
  path: string;
  place: Place;
  description: string;
  level: string;
  moved: boolean;
  /** The override type that cleared the requirement, or '' (ADR-0027 §2). */
  cleared: string;
}

/** How a document's refs become repository paths (ADR-0027 §2). Mirrors Go. */
interface PathRule {
  refsAreFiles: boolean;
  root: string;
}

/** f's places with a file and a line; counts the rest. Mirrors Go's add. */
function candidatesOf(f: ConsideredRequirement, level: string, report: CodeQualityReport, paths: PathRule): CodeQualityCandidate[] {
  const out: CodeQualityCandidate[] = [];
  const skipped = report.skipped;
  const { places: all, unlocated } = places(f.req);
  if (f.cleared === '' && getStr(f.req, 'id') !== '') report.unlocated += unlocated;
  for (const p of all) {
    for (const ref of splitPaths(p.file)) {
      const r = repoFile(ref, paths.refsAreFiles, paths.root);
      if ('reason' in r) {
        skipped[r.reason] = (skipped[r.reason] ?? 0) + 1;
        continue;
      }
      if (!isLine(p.start)) {
        skipped[SKIP_NO_LINE] = (skipped[SKIP_NO_LINE] ?? 0) + 1;
        continue;
      }
      const id = getStr(f.req, 'id');
      if (id === '') {
        skipped[SKIP_NO_ID] = (skipped[SKIP_NO_ID] ?? 0) + 1;
        continue;
      }
      out.push({ baseline: f.baseline, id, path: r.file, place: { ...p, file: ref }, description: p.message || title(f.req), level, moved: r.moved, cleared: f.cleared });
    }
  }
  return out;
}

// A whole number from 1 to 2^53-1, read alike in both languages. Mirrors Go's isLine.
function isLine(v: number): boolean {
  return Number.isSafeInteger(v) && v >= 1;
}

/** Asserts GitLab's documented Code Quality table. Mirrors Go's CheckCodeQuality. */
export function checkCodeQuality(issues: unknown[]): void {
  issues.forEach((raw, i) => {
    const issue = asMap(raw);
    if (!issue) throw new Error(`issue ${i} is not an object`);
    const problem = issueProblem(issue);
    if (problem) throw new Error(`issue ${i}: ${problem}`);
  });
}

function issueProblem(issue: Obj): string | undefined {
  for (const key of ['description', 'check_name', 'fingerprint']) {
    const v = issue[key];
    if (typeof v !== 'string' || v === '') return `${key} must be a non-empty string`;
  }
  const level = typeof issue.severity === 'string' ? issue.severity : '';
  if (!CODE_QUALITY_LEVELS.includes(level)) {
    return `severity "${level}" is not one of ${CODE_QUALITY_LEVELS.join(', ')}`;
  }
  const loc = asMap(issue.location);
  if (!loc) return 'location must be an object';
  const path = loc.path;
  if (typeof path !== 'string' || path === '') return 'location.path must be a non-empty string';
  if (path.startsWith('./')) return `location.path "${path}" must not start with ./`;
  const lines = asMap(loc.lines);
  if (!lines) return 'location.lines must be an object';
  if (!Number.isInteger(lines.begin)) return 'location.lines.begin must be an integer';
  if ('end' in lines && !Number.isInteger(lines.end)) return 'location.lines.end must be an integer';
  return undefined;
}
