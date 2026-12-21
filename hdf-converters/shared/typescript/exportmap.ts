/**
 * Generic, source-tool-agnostic mapping helpers shared by the HDF export
 * converters (hdf-to-ecs, hdf-to-splunk, ...).
 *
 * The export converters deliberately operate on generically-parsed JSON rather
 * than typed HDF structs, so their output can be held byte-identical with the
 * Go implementations. This module centralizes the generic accessors, the status
 * roll-up, the requirement/document field extraction, and the canonical
 * (key-sorted, HTML-unescaped) line serialization. Target-specific event shaping
 * (ECS field names, CIM field names, envelopes) stays in each converter.
 */

import {
  compareCodePoint,
  computeEffectiveStatus,
  formatJsonNumber,
  governingImpactOverrideIndex,
  governingOverrideIndex,
  governingStatusOverride,
  parseTimestamp,
  worstStatus,
  type StatusOverrideInput,
} from '@mitre/hdf-utilities';
import { ExternalReferenceEncoding, type RawSourceRecord } from '@mitre/hdf-schema';
import { requireHdfResults } from './converterutil.js';
import { absentIfGoZeroTime } from './status.js';

// Node 24 provides rawJSON; the pinned TypeScript library lacks its declaration.
declare global {
  interface JSON {
    rawJSON(text: string): unknown;
  }
}

export type Obj = Record<string, unknown>;

// --- generic JSON access ---

export function asMap(v: unknown): Obj | undefined {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : undefined;
}

export function asArr(v: unknown): unknown[] | undefined {
  return Array.isArray(v) ? v : undefined;
}

export function getStr(m: Obj | undefined, key: string): string {
  const v = m?.[key];
  return typeof v === 'string' ? v : '';
}

export function setIf(m: Obj, key: string, val: string): void {
  if (val !== '') m[key] = val;
}

export function stringSlice(v: unknown): string[] {
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.filter((e): e is string => typeof e === 'string');
  return [];
}

// --- status roll-up ---

/**
 * Most-significant status across a requirement's results[] (lossless), using
 * the canonical worst-wins ordering from @mitre/hdf-utilities.
 */
export function worstOfResults(req: Obj): string {
  return worstStatus(resultStatuses(req));
}

/**
 * Whether an HDF Result_Status is a failing verdict. Only 'failed' fails;
 * 'error' is indeterminate (not a compliance failure) and every other value is
 * non-failing. Single shared definition of "failing" for the suppression axis
 * and the per-exporter outcome maps.
 */
export function isFailing(status: string): boolean {
  return status === 'failed';
}

export interface Status {
  raw: string; // worstOf(results[].status) — the RAW verdict
  rollup: string; // canonical effective status (ladder: override → worst-wins roll-up)
  overridden: boolean; // statusOverride records present
  // Acceptance axis, orthogonal to the raw verdict: a GOVERNING override drove
  // a failing raw verdict non-failing (waiver / falsePositive / attestation).
  // A notApplicable result reaching the roll-up also yields a non-failing
  // status, but that is a scope claim, not an acceptance decision. A
  // riskAdjustment / operationalRequirement / poam that leaves the effective
  // status failing is NOT suppressed — it stays actionable, only its impact is
  // re-scored.
  suppressed: boolean;
}

/**
 * Resolve the status context for a requirement via the canonical
 * effective-status ladder — the stored effectiveStatus field is never read
 * (see status-determination.md; the field is an output cache).
 */
export function statusOf(req: Obj): Status {
  const raw = worstOfResults(req);
  const overrides = asArr(req.statusOverrides) ?? [];
  const overrideInputs = overrides.flatMap((oRaw): StatusOverrideInput[] => {
    const o = asMap(oRaw);
    if (!o) return [];
    return [
      {
        status: getStr(o, 'status') || undefined,
        appliedAt: absentIfGoZeroTime(getStr(o, 'appliedAt') || undefined),
        expiresAt: absentIfGoZeroTime(getStr(o, 'expiresAt') || undefined),
      },
    ];
  });

  // The ladder ignores impact; it is carried only by the shared input shape.
  const impact = typeof req.impact === 'number' ? req.impact : 0;

  const rollup = computeEffectiveStatus({
    impact,
    resultStatuses: resultStatuses(req),
    overrides: overrideInputs,
  });
  const governed = governingStatusOverride(overrideInputs) !== undefined;

  return {
    raw,
    rollup,
    overridden: overrides.length > 0,
    suppressed: governed && isFailing(raw) && !isFailing(rollup),
  };
}

/** Lists results[].status losslessly for the canonical roll-up. */
function resultStatuses(req: Obj): string[] {
  const results = asArr(req.results) ?? [];
  const statuses: string[] = [];
  for (const rRaw of results) {
    const r = asMap(rRaw);
    if (r) statuses.push(getStr(r, 'status'));
  }
  return statuses;
}

// --- document / requirement field extraction ---

export function firstComponent(doc: Obj): Obj | undefined {
  const comps = asArr(doc.components);
  if (!comps || comps.length === 0) return undefined;
  return asMap(comps[0]);
}

export function firstResultStartTime(req: Obj, fallback: string): string {
  const results = asArr(req.results) ?? [];
  if (results.length > 0) {
    const st = getStr(asMap(results[0]), 'startTime');
    if (st !== '') return st;
  }
  return fallback;
}

export function defaultDescription(req: Obj): string {
  const descs = asArr(req.descriptions) ?? [];
  for (const dRaw of descs) {
    const d = asMap(dRaw);
    if (d && getStr(d, 'label') === 'default') return getStr(d, 'data');
  }
  return '';
}

export function firstRefURL(req: Obj): string {
  const refs = asArr(req.refs) ?? [];
  for (const rRaw of refs) {
    const url = getStr(asMap(rRaw), 'url');
    if (url !== '') return url;
  }
  return '';
}

/** Deterministic event id: component | baseline | control. */
export function eventID(component: Obj | undefined, baselineName: string, controlID: string): string {
  let comp = '';
  if (component) comp = getStr(component, 'componentId') || getStr(component, 'name');
  return [comp, baselineName, controlID].join('|');
}

// --- legacy hdf.* projection ---

/**
 * Build the hdf.* block from a raw verdict and the two flags.
 * @deprecated Use buildHDFBlockFromStatus with the Status from statusOf, which keeps the
 * raw verdict and the effective rollup from being swapped.
 */
export function buildHDFBlock(
  req: Obj,
  baseline: Obj,
  status: string,
  overridden: boolean,
  suppressed: boolean,
  generator: Obj | undefined,
  tool: Obj | undefined,
  converterVersion: string,
): Obj {
  return buildHDFBlockFromStatus(req, baseline, { raw: status, overridden, suppressed }, generator, tool, converterVersion);
}

/**
 * Build the lossless hdf.* namespace shared by the export converters: promoted
 * snake_case scalars plus the full requirement sub-objects preserved verbatim.
 * `status.raw` is the lossless results verdict; `status.suppressed` is the
 * acceptance axis. The effective rollup is not read: it does not replace the raw verdict.
 */
export function buildHDFBlockFromStatus(
  req: Obj,
  baseline: Obj,
  status: Pick<Status, 'raw' | 'overridden' | 'suppressed'>,
  generator: Obj | undefined,
  tool: Obj | undefined,
  converterVersion: string,
): Obj {
  const hdf: Obj = { status: status.raw, overridden: status.overridden, suppressed: status.suppressed, exporter_version: converterVersion };
  setIf(hdf, 'control_id', getStr(req, 'id'));
  setIf(hdf, 'baseline', getStr(baseline, 'name'));
  if ('effectiveStatus' in req) hdf.effective_status = req.effectiveStatus;
  if ('effectiveImpact' in req) hdf.effective_impact = req.effectiveImpact;
  if ('impact' in req) hdf.impact = req.impact;
  if ('severity' in req) hdf.severity = req.severity;
  if ('disposition' in req) hdf.disposition = req.disposition;
  const tags = asMap(req.tags);
  if (tags?.nist !== undefined) hdf.nist = tags.nist;
  if (tags?.cci !== undefined) hdf.cci = tags.cci;

  const passthrough: Record<string, string> = {
    tags: 'tags',
    cvss: 'cvss',
    cwe: 'cwe',
    epss: 'epss',
    kev: 'kev',
    affectedPackages: 'affected_packages',
    descriptions: 'descriptions',
    results: 'results',
    statusOverrides: 'status_overrides',
    poams: 'poams',
    code: 'code',
    refs: 'refs',
    evidence: 'evidence',
    effectiveChecksum: 'effective_checksum',
    controlType: 'control_type',
    verificationMethod: 'verification_method',
    applicability: 'applicability',
    externalReferences: 'external_references',
  };
  for (const [src, dst] of Object.entries(passthrough)) {
    if (src in req) hdf[dst] = req[src];
  }
  if (generator) hdf.generator = generator;
  if (tool) hdf.tool = tool;
  return hdf;
}

/**
 * The declared baseline fields the exporters carry, mapped to their hdf.* keys.
 * Integrity is where a profile's hash lives (an InSpec sha256 lands in
 * integrity.checksum), so it goes whole, algorithm and signature with it.
 */
const BASELINE_METADATA: ReadonlyArray<readonly [src: string, dst: string]> = [
  ['title', 'baseline_title'],
  ['version', 'baseline_version'],
  ['integrity', 'baseline_integrity'],
];

/** Copy the baseline's declared metadata into hdf.* verbatim, only keys it carries. */
export function addBaselineMetadata(hdf: Obj, baseline: Obj): void {
  for (const [src, dst] of BASELINE_METADATA) {
    if (src in baseline) hdf[dst] = baseline[src];
  }
}

// --- canonical line serialization ---

/**
 * A numeric value that must serialize with an explicit decimal point, so a
 * whole-number renders as `10.0` rather than the integer `10`. Some consumers
 * type-check strictly (OCSF's `float_t` rejects an integer-shaped token).
 * JSON.stringify cannot emit `10.0` for a JS number, so the value is carried in
 * this wrapper (passed through canonicalize untouched) and rendered as a bare
 * numeric token by stringifyLine. Go's counterpart is encoding/json's json.Number.
 */
export class RawNumber {
  constructor(readonly token: string) {}
}

/**
 * Wrap a number as a RawNumber whose token always bears a decimal point.
 *
 * formatJsonNumber renders positionally at every magnitude, matching Go's
 * strconv 'f'. String() would switch to exponent notation outside
 * [1e-6, 1e21) and emit a token with no decimal point at all — defeating the
 * one thing this function exists to guarantee, and diverging from the Go peer.
 */
export function floatNumber(f: number): RawNumber {
  // Negative zero is normalized away on the export path; see normalizeNegativeZero.
  const s = Object.is(f, -0) ? '0' : formatJsonNumber(f);
  return new RawNumber(s.includes('.') ? s : s + '.0');
}

/**
 * Parse JSON while keeping every numeric token exactly as written.
 *
 * JSON.parse turns numbers into IEEE-754 doubles, so an integer above 2^53 or a
 * token like `1.0` or `1e5` comes back changed. Go's json.Number keeps the token,
 * so a record built from a plain parse diverges from its Go peer AND reports a
 * value the source never contained. Any token that does not round-trip through
 * String() is wrapped in a RawNumber, which stringifyLine renders literally —
 * exactly what encoding/json does with a json.Number.
 *
 * Source access (the reviver's third argument) needs V8 12.4 / Node 22. Where it
 * is unavailable this degrades to a plain parse rather than throwing: the numbers
 * are then whatever JSON.parse made of them, which is the old behavior.
 */
export function parseJSONPreservingNumbers(text: string): unknown {
  return JSON.parse(text, function (_key, value, context?: {source?: string}) {
    if (typeof value !== 'number') return value;
    const source = context?.source;
    if (source === undefined || source === String(value)) return value;
    return new RawNumber(source);
  });
}

/**
 * Recursively sort object keys in Go's map-key order (bytewise UTF-8 / code
 * point) so the emitted JSON is byte-identical to Go's encoder.
 */
export function canonicalize(v: unknown): unknown {
  if (v instanceof RawNumber) return v; // preserve the wrapper; not an object to sort
  if (Array.isArray(v)) return v.map(canonicalize);
  const m = asMap(v);
  if (m) {
    const object = Object.fromEntries(Object.entries(m).map(([k, value]) => [k, canonicalize(value)]));
    // Ordinary objects reorder integer-like keys. The Proxy lets native JSON
    // encoding honor code-point order.
    return new Proxy(object, {
      ownKeys: (target) => Reflect.ownKeys(target).sort((a, b) => compareCodePoint(String(a), String(b))),
    });
  }
  return v;
}

/**
 * Emit compact JSON matching Go's encoder byte-for-byte. A RawNumber is rendered
 * as a bare numeric token (Go's json.Number) through native JSON.rawJSON,
 * without interpreting user strings as numeric placeholders. Go's encoding/json escapes
 * U+2028/U+2029 (JSONP safety) while JSON.stringify emits them raw, so we escape
 * them here. Key ordering is handled upstream by canonicalize (code point order).
 */
export function stringifyLine(v: unknown): string {
  return stringifyWith(v, undefined);
}

/**
 * Emit two-space-indented JSON, otherwise identical to stringifyLine and so
 * still byte-for-byte with the Go peer's EncodeDocument. For an exporter whose
 * output is one JSON DOCUMENT rather than a stream of events, where a
 * single-line file is needlessly hostile to a human reader.
 */
export function stringifyDocument(v: unknown): string {
  return stringifyWith(v, 2);
}

function stringifyWith(v: unknown, space: number | undefined): string {
  return JSON.stringify(
    v,
    (_key, val) => (val instanceof RawNumber ? JSON.rawJSON(val.token) : val),
    space,
  )
    .replace(/\u2028/g, String.raw`\u2028`)
    .replace(/\u2029/g, String.raw`\u2029`);
}

// --- shared export driver ---

/**
 * Maps one requirement (with its baseline and doc-level context) to one output
 * object. Doc-level context is supplied by the driver; per-exporter constants
 * (e.g. the converter version) are captured by the closure the exporter passes
 * in — keeping the driver target-agnostic.
 */
export type EventBuilder = (
  req: Obj,
  baseline: Obj,
  docTimestamp: string,
  tool: Obj | undefined,
  generator: Obj | undefined,
  component: Obj | undefined,
) => Obj;

/**
 * Shared entry-point driver for the HDF→SIEM exporters: runs the identical
 * prologue (validate, parse, baselines extraction, doc-level context), fans out
 * one output object per requirement via `build`, and joins the canonical NDJSON
 * lines (byte-identical with the Go `Export` driver). `converterName` prefixes
 * the missing-baselines error and drives validateInputSize.
 */
export function runExport(input: string, converterName: string, build: EventBuilder): string {
  const { doc, items: baselines } = requireHdfResults(input, converterName);

  const docTimestamp = getStr(doc, 'timestamp');
  const tool = asMap(doc.tool);
  const generator = asMap(doc.generator);
  const component = firstComponent(doc);

  const lines: string[] = [];
  for (const bRaw of baselines) {
    const baseline = asMap(bRaw);
    if (!baseline) continue;
    const reqs = asArr(baseline.requirements) ?? [];
    for (const rRaw of reqs) {
      const req = asMap(rRaw);
      if (!req) continue;
      lines.push(stringifyLine(canonicalize(build(req, baseline, docTimestamp, tool, generator, component))));
    }
  }
  return lines.length === 0 ? '' : lines.join('\n') + '\n';
}

/**
 * The first cvss[].source that looks like a CVE id (case-insensitive "CVE-"
 * prefix), or ''. Shared by the exporters that key vulnerability identity off
 * the CVE (splunk, ocsf).
 */
export function firstCVE(cvssList: unknown[]): string {
  for (const c of cvssList) {
    const src = getStr(asMap(c), 'source');
    if (src.toUpperCase().startsWith('CVE-')) return src;
  }
  return '';
}

/**
 * Parse an HDF RFC3339 timestamp into integer epoch seconds (Splunk HEC `time`)
 * via the canonical parser, returning undefined when empty/unparseable. Integer
 * epoch keeps Go and TypeScript byte-identical.
 */
export function epochSeconds(s: string): number | undefined {
  const d = parseTimestamp(s);
  if (d === null) return undefined;
  return Math.floor(d.getTime() / 1000);
}

/**
 * Parse an HDF RFC3339 timestamp into integer epoch milliseconds (OCSF `time`)
 * via the canonical parser, returning undefined when empty/unparseable.
 */
export function epochMillis(s: string): number | undefined {
  const d = parseTimestamp(s);
  if (d === null) return undefined;
  return d.getTime();
}

/**
 * The index of the override that governs a requirement — the most recently
 * applied non-expired one — or -1 when none does. The map-shaped twin of
 * shared/go/exportmap GoverningOverrideIndex.
 *
 * Resolution is by appliedAt, never by array position. The schema's description
 * says the most recent override "should be first in array", but nothing sorts
 * and this repo's own writers append, so on a document amended twice the newest
 * override is LAST and overrides[0] is the oldest.
 *
 * An entry that is not an object sorts earliest and never governs, so a
 * malformed override cannot take a whole document's conversion down.
 */
export function governingOverrideIndexOf(overrides: unknown[], now?: string): number {
  const inputs: StatusOverrideInput[] = overrides.map((raw) => {
    const m = asMap(raw);
    if (!m) return {};
    return {
      status: getStr(m, 'status') || undefined,
      appliedAt: getStr(m, 'appliedAt') || undefined,
      expiresAt: getStr(m, 'expiresAt') || undefined,
    };
  });
  return governingOverrideIndex(inputs, (i) => asMap(overrides[i]) !== undefined, now);
}

/** The override object that governs a requirement, or undefined when none does. */
export function governingOverrideOf(overrides: unknown[], now?: string): Obj | undefined {
  const i = governingOverrideIndexOf(overrides, now);
  return i >= 0 ? asMap(overrides[i]) : undefined;
}

/**
 * The type of the override that governs a requirement, or '' when none does —
 * the map-shaped twin of requirementDisposition, including its no-overrides
 * fallback to the stored field.
 */
export function disposition(req: Obj, now?: string): string {
  const overrides = asArr(req.statusOverrides) ?? [];
  const gov = governingOverrideOf(overrides, now);
  if (gov) return getStr(gov, 'type');
  if (overrides.length === 0) return getStr(req, 'disposition');
  return '';
}

// --- rawSourceRecord carriage ---

/** A rawSourceRecord's JSON layout: stringifyLine or stringifyDocument. */
export type RecordLayout = 'compact' | 'indented';

/**
 * Carries a source tool's JSON record on an HDF result. `parsed` is the record as
 * parseJSONPreservingNumbers gave it, so every number token survives as written;
 * keys are sorted, < > & stay raw and U+2028/U+2029 are escaped, byte-identical
 * with Go's exportmap.BuildJSONRawSourceRecord. Undefined when there is nothing
 * to carry.
 */
export function buildJsonRawSourceRecord(
  parsed: unknown,
  pointer: string,
  layout: RecordLayout,
): RawSourceRecord | undefined {
  return buildJsonRawSourceRecordFromValue(canonicalize(parsed), pointer, layout);
}

/**
 * buildJsonRawSourceRecord for a value already in hand, encoded in its own key
 * order, as Go's BuildJSONRawSourceRecordFromValue keeps a struct's declaration order.
 */
export function buildJsonRawSourceRecordFromValue(
  value: unknown,
  pointer: string,
  layout: RecordLayout,
): RawSourceRecord | undefined {
  if (value === undefined) return undefined;
  return {
    content: layout === 'indented' ? stringifyDocument(value) : stringifyLine(value),
    encoding: ExternalReferenceEncoding.UTF8,
    mediaType: 'application/json',
    pointer,
  };
}

/**
 * The requirement tag carrying source-region precision
 * (startColumn/endLine/endColumn/offsets/snippet). HDF's Source_Location is
 * {ref, line} and closed, so the rest of a region lives in this documented tag
 * convention rather than in a schema field.
 */
export const REGION_TAG = 'sarif-region';

/**
 * The region members HDF can carry through REGION_TAG. They are integers; a
 * carried value that is not a whole number is dropped rather than coerced.
 */
const REGION_INT_FIELDS = [
  'startLine',
  'startColumn',
  'endLine',
  'endColumn',
  'charOffset',
  'charLength',
  'byteOffset',
  'byteLength',
];

/**
 * Where the result at `ordinal` was found: its source, shaped like a
 * Source_Location ({ref, line}), and its region. The result's own sourceLocation
 * wins, then a location carried per result (the sarif-results tag), then the
 * requirement's sourceLocation. Mirrors Go's ResultLocation.
 */
export function resultLocation(req: Obj, ordinal: number): { source: Obj | undefined; region: Obj } {
  const own = ownSourceLocation(req, ordinal);
  if (own) {
    // The requirement's region tag positions the requirement's place, not this one.
    const region: Obj = {};
    const line = wholeNumber(own.line);
    if (line !== undefined) region.startLine = line;
    setIf(region, 'sourceLanguage', getStr(asMap(asMap(req.tags)?.[REGION_TAG]), 'sourceLanguage'));
    return { source: own, region };
  }
  const perLoc = carriedResultLocation(req, ordinal);
  const source = perLoc ?? asMap(req.sourceLocation);
  return { source, region: resultRegion(req, source, perLoc ? asMap(perLoc.region) : undefined) };
}

/**
 * Whether the result at `ordinal` carries a location of its own, its
 * sourceLocation or a sarif-results entry. Mirrors Go's HasOwnLocation.
 */
export function hasOwnLocation(req: Obj, ordinal: number): boolean {
  return ownSourceLocation(req, ordinal) !== undefined || carriedResultLocation(req, ordinal) !== undefined;
}

/** The result's own non-empty sourceLocation. */
function ownSourceLocation(req: Obj, ordinal: number): Obj | undefined {
  const results = asArr(req.results);
  if (!results || ordinal < 0 || ordinal >= results.length) return undefined;
  const own = asMap(asMap(results[ordinal])?.sourceLocation);
  return own && Object.keys(own).length > 0 ? own : undefined;
}

/**
 * Assembles a region, in precedence order: the per-result carried region, then
 * the requirement-level REGION_TAG, then sourceLocation.line for startLine.
 */
function resultRegion(req: Obj, source: Obj | undefined, perResult?: Obj): Obj {
  const carried = asMap(asMap(req.tags)?.[REGION_TAG]);
  const region: Obj = {};
  for (const field of REGION_INT_FIELDS) {
    const v = wholeNumber(perResult?.[field]) ?? wholeNumber(carried?.[field]);
    if (v !== undefined) region[field] = v;
  }
  if (!('startLine' in region)) {
    const v = wholeNumber(source?.line);
    if (v !== undefined) region.startLine = v;
  }
  setIf(region, 'sourceLanguage', getStr(carried, 'sourceLanguage'));
  // Per-result snippet first, then the requirement-level region tag.
  for (const src of [perResult, carried]) {
    const text = getStr(asMap(src?.snippet), 'text');
    if (text !== '') {
      region.snippet = { text };
      break;
    }
  }
  return region;
}

/**
 * A JSON number that is a positive whole value, which is what every region
 * position is. A fractional or non-positive value is not a line or column, so it
 * is dropped rather than truncated into a wrong one.
 */
function wholeNumber(v: unknown): number | undefined {
  if (typeof v !== 'number' || !Number.isInteger(v) || v <= 0) return undefined;
  return v;
}

/**
 * Reads the location sarif-to-hdf carried for the result at this ordinal, shaped
 * like a Source_Location. Mirrors Go's CarriedResultLocation.
 */
export function carriedResultLocation(req: Obj, ordinal: number): Obj | undefined {
  const tags = asMap(req.tags);
  if (!tags) return undefined;
  const entries = asArr(tags['sarif-results']);
  if (!entries || ordinal < 0 || ordinal >= entries.length) return undefined;
  const entry = asMap(entries[ordinal]);
  const loc = asMap(entry?.location);
  return loc && Object.keys(loc).length > 0 ? loc : undefined;
}

/**
 * The impact the governing impact override sets now, if one governs: the most
 * recently applied non-expired override carrying an impact. Mirrors Go's
 * ImpactOverrideInForce.
 */
export function impactOverrideInForce(req: Obj): number | undefined {
  const inputs = (asArr(req.statusOverrides) ?? []).map((raw): StatusOverrideInput => {
    const o = asMap(raw);
    const value = asMap(o?.impact)?.value;
    return {
      status: getStr(o, 'status') || undefined,
      appliedAt: absentIfGoZeroTime(getStr(o, 'appliedAt') || undefined),
      expiresAt: absentIfGoZeroTime(getStr(o, 'expiresAt') || undefined),
      impact: typeof value === 'number' ? value : undefined,
    };
  });
  const index = governingImpactOverrideIndex(inputs);
  return index >= 0 ? inputs[index]!.impact : undefined;
}
