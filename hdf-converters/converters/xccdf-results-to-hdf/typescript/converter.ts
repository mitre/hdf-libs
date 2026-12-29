import { parseXmlWithArrays, parseTimestamp } from '@mitre/hdf-utilities';
import { buildNoFindingsRequirement, deriveControlTypeFromTags, inputChecksum, inputIntegrity, limitArray, stripHTML, stripHTMLTags, validateXmlInput, serializeHdf } from '../../../shared/typescript/converterutil.js';
import type {
  HDFResults,
  HDFBaseline,
  BaselineRequirement,
  EvaluatedBaseline,
  EvaluatedRequirement,
  RequirementResult,
  Checksum,
  Description,
  Reference,
  RequirementGroup,
  Component,
} from '@mitre/hdf-schema';
import {
  ResultStatus,
  TargetType,
  Severity,
  createMinimalBaseline,
  createRequirement,
  severityToImpact,
} from '@mitre/hdf-schema';
import { getCCINistMappings } from '@mitre/hdf-mappings';
import { referenceFor } from '../../../shared/typescript/reference.js';

// ---------------------------------------------------------------------------
// Parsed XCCDF types (post-fast-xml-parser with removeNSPrefix)
// ---------------------------------------------------------------------------

interface XccdfBenchmark {
  Benchmark?: BenchmarkElement;
}

interface BenchmarkElement {
  id?: string;
  status?: string | StatusElement | Array<string | StatusElement>;
  title?: string | TextElement;
  description?: string | TextElement;
  notice?: Array<string | NoticeElement>;
  reference?: BenchmarkReferenceElement[];
  version?: string | VersionElement;
  platform?: BenchmarkPlatformElement[];
  Group?: GroupElement[];
  Rule?: RuleElement[];
  Profile?: ProfileElement[];
  TestResult?: TestResultElement;
  'plain-text'?: PlainText[];
}

interface TextElement {
  '#text'?: string;
}

interface StatusElement {
  '#text'?: string;
  date?: string;
}

interface NoticeElement {
  '#text'?: string;
  id?: string;
}

interface BenchmarkReferenceElement {
  href?: string;
  publisher?: string | TextElement | Array<string | TextElement>;
  source?: string | TextElement | Array<string | TextElement>;
}

interface BenchmarkPlatformElement {
  idref?: string;
}

interface SelectElement {
  idref?: string;
  selected?: string;
}

interface VersionElement {
  '#text'?: string;
  update?: string;
}

interface PlainText {
  '#text'?: string;
  id?: string;
}

interface ProfileElement {
  id?: string;
  title?: string | TextElement | Array<string | TextElement>;
  select?: SelectElement[];
}

/**
 * An XCCDF Group. A Group may hold any number of Rules and may nest further
 * Groups — SCAP Security Guide content relies on both, so a Group must not be
 * treated as a flat, single-rule container.
 */
interface GroupElement {
  id?: string;
  selected?: string;
  title?: string | TextElement;
  Rule?: RuleElement[];
  Group?: GroupElement[];
}

/** A rule paired with the Group it was found in, at any depth. */
interface GroupedRule {
  rule: RuleElement;
  group: GroupElement;
}

/**
 * Map XCCDF's severity vocabulary (unknown|info|low|medium|high) onto HDF's
 * (critical|high|medium|low|informational). Casting the raw attribute straight to
 * Severity emitted schema-invalid documents, since XCCDF "unknown" and "info" are
 * not HDF severities.
 *
 * "unknown" states that severity was not determined. HDF cannot express that, so
 * emit no severity at all rather than assert "informational", which would silently
 * downgrade a rule whose severity is merely unstated.
 */
function xccdfSeverityToHdf(severity: string): Severity | undefined {
  switch (severity.toLowerCase()) {
    case 'high':
      return Severity.High;
    case 'medium':
      return Severity.Medium;
    case 'low':
      return Severity.Low;
    case 'info':
      return Severity.Informational;
    default: // 'unknown', empty, or anything unrecognised
      return undefined;
  }
}

/**
 * Walk the Group tree depth-first, collecting every rule at any depth. Rules may
 * sit directly on a Group that also has nested Groups.
 */
function flattenGroups(groups: GroupElement[]): GroupedRule[] {
  const out: GroupedRule[] = [];
  for (const group of groups) {
    for (const rule of group.Rule ?? []) {
      if (!rule.id) continue;
      out.push({ rule, group });
    }
    out.push(...flattenGroups(group.Group ?? []));
  }
  return out;
}

interface RuleElement {
  id?: string;
  selected?: string;
  severity?: string;
  title?: string | TextElement;
  description?: string | TextElement;
  version?: string | VersionElement;
  fixtext?: string | FixtextElement;
  rationale?: string | TextElement;
  warning?: string | TextElement;
  ident?: IdentElement[];
  check?: CheckElement | CheckElement[];
  reference?: ReferenceElement[];
}

/**
 * An XCCDF <reference> on a Rule. STIG content carries Dublin Core child
 * elements (publisher/identifier/type); SSG/CIS content carries a plain-text
 * body plus an href. The `title`/`subject` DC fields are intentionally not
 * consumed (heimdall2 drops them too).
 */
interface ReferenceElement {
  href?: string;
  '#text'?: string;
  publisher?: string;
  identifier?: string;
  type?: string;
}

export interface CheckElement {
  system?: string;
  'check-content'?: string | TextElement;
  'check-content-ref'?: CheckContentRefElement | CheckContentRefElement[];
}

export interface CheckContentRefElement {
  name?: string;
  href?: string;
}

interface FixtextElement {
  '#text'?: string;
  fixref?: string;
}

interface IdentElement {
  '#text'?: string;
  system?: string;
}

interface TestResultElement {
  id?: string;
  'start-time'?: string;
  'end-time'?: string;
  'test-system'?: string;
  title?: string | TextElement;
  target?: string;
  'target-address'?: string[];
  'rule-result'?: RuleResultElement[];
}

interface RuleResultElement {
  idref?: string;
  time?: string;
  severity?: string;
  version?: string;
  result?: string;
  ident?: IdentElement[];
}

// ---------------------------------------------------------------------------
// Parsed ARF types (post-fast-xml-parser with removeNSPrefix)
// ---------------------------------------------------------------------------

interface ArfParsed {
  'asset-report-collection'?: ArfCollectionElement;
}

interface ArfCollectionElement {
  relationships?: {
    relationship?: ArfRelationshipElement[];
  };
  'report-requests'?: {
    'report-request'?: ArfReportRequestElement[];
  };
  assets?: {
    asset?: ArfAssetElement[];
  };
  reports?: {
    report?: ArfReportElement[];
  };
}

interface ArfRelationshipElement {
  type?: string;
  subject?: string;
  ref?: string[];
}

interface ArfReportRequestElement {
  id?: string;
  content?: {
    'data-stream-collection'?: {
      component?: ArfComponentElement[];
      'data-stream'?: unknown[];
    };
  };
}

interface ArfComponentElement {
  id?: string;
  Benchmark?: BenchmarkElement;
}

interface ArfAssetElement {
  id?: string;
  'computing-device'?: {
    connections?: {
      connection?: ArfConnectionElement[];
    };
    fqdn?: string;
    hostname?: string;
  };
}

interface ArfConnectionElement {
  'ip-address'?: {
    'ip-v4'?: string;
    'ip-v6'?: string;
  };
  'mac-address'?: string;
}

interface ArfReportElement {
  id?: string;
  content?: {
    TestResult?: TestResultElement;
  };
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Tags that must always be parsed as arrays even if only one element exists. */
const ARRAY_TAGS = [
  'Group',
  'Rule',
  'Profile',
  'rule-result',
  'ident',
  'select',
  'set-value',
  'target-address',
  'platform',
  'check-content',
  'reference',
  'notice',
  'plain-text',
  'metadata',
  // ARF-specific array tags
  'report',
  'report-request',
  'asset',
  'connection',
  'relationship',
  'ref',
  'component',
  'data-stream',
];

/** Map XCCDF result values to HDF ResultStatus. */
const STATUS_MAP: Record<string, ResultStatus> = {
  pass: ResultStatus.Passed,
  fail: ResultStatus.Failed,
  error: ResultStatus.Error,
  unknown: ResultStatus.Error,
  notapplicable: ResultStatus.NotApplicable,
  // No automated check is outstanding work, so it stays in the denominator.
  notchecked: ResultStatus.NotReviewed,
  // XCCDF 1.2 on @selected: an unselected Rule "does not contribute to
  // scoring". A benchmark's unselected tail runs to thousands of rules against
  // a few hundred selected, so scoring it would drag the published figure
  // toward zero for a posture that has not changed.
  notselected: ResultStatus.NotApplicable,
  // XCCDF 1.2: informational "is not a compliance category". HDF has no such
  // status, so this is the nearest one that keeps a non-verdict out of the
  // ratio, not a faithful model of the concept.
  informational: ResultStatus.NotApplicable,
  fixed: ResultStatus.Passed,
};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Converts an XCCDF results document (1.1 or 1.2) or ARF 1.1 XML to HDF Results JSON.
 * The input must contain TestResult elements.
 * For benchmark-only documents (no TestResult), use convertXccdfBenchmarkToHdf.
 *
 * @param input - Raw XML string (XCCDF Benchmark with TestResult, or ARF asset-report-collection)
 * @returns Stringified HDF Results JSON
 */

// Parse an XCCDF start-time attribute, treating a present-but-invalid value the
// same as missing: fall back to conversion time. An Invalid Date would later
// throw in JSON.stringify (Date#toISOString RangeError).
function parseStartTime(raw: string | undefined): Date {
  if (raw) {
    const t = parseTimestamp(raw);
    if (t) return t;
  }
  return new Date();
}

// Extract the scanner version from an XCCDF TestResult @test-system value.
// Scanners populate it with a CPE 2.2 URI naming the tool that ran the
// benchmark, e.g. "cpe:/a:redhat:openscap:1.3.5" or "cpe:/a:spawar:scc:5.4.2",
// where the colon-separated fields after "cpe:/" are part, vendor, product,
// version. Returns '' for a non-CPE or version-less value so tool.version stays
// unset rather than fabricated. Mirrors the Go parseCPEVersion.
function parseCpeVersion(testSystem: string | undefined): string {
  const prefix = 'cpe:/';
  if (!testSystem || !testSystem.startsWith(prefix)) {
    return '';
  }
  const parts = testSystem.slice(prefix.length).split(':');
  return parts.length >= 4 ? parts[3]! : '';
}

// Prose elements (htmlTextWithSubType) are left unparsed: CIS and SCAP Security
// Guide content carries its words inside XHTML children, and parsing those into
// keyed objects loses the words and their order. The raw inner XML goes through
// proseText, which sees the same bytes Go's decoder gives innerxml.
const PROSE_STOP_NODES = ['*.description', '*.rationale', '*.warning', '*.fixtext', '*.notice'];

// trimValues would strip each text node before the parser concatenates them, so
// prose interrupted by an inline element ("The <xhtml:code>x</xhtml:code> package")
// came back as "Thepackage". Keep the whitespace, which is the source's prose.
// Attribute values are XML text: decode their character references as Go does.
const PARSE_OPTIONS = {
  trimValues: false,
  stopNodes: PROSE_STOP_NODES,
  attributeValueProcessor: (_name: string, value: string): string => decodeXmlEntities(value),
};

export async function convertXccdfResultsToHdf(input: string, converterVersion = '1.0.0'): Promise<string> {
  if (!input || !input.trim()) {
    throw new Error('Empty input');
  }
  validateXmlInput(input, 'xccdf');

  const parsed = parseXmlWithArrays(input, ARRAY_TAGS, PARSE_OPTIONS);

  // Detect input format: ARF or raw XCCDF
  const arfParsed = parsed as ArfParsed;
  if (arfParsed['asset-report-collection']) {
    return convertArfCollection(arfParsed['asset-report-collection'], input, converterVersion);
  }

  const xccdfParsed = parsed as XccdfBenchmark;
  const benchmark = xccdfParsed.Benchmark;
  if (!benchmark) {
    throw new Error(
      'Input is not an XCCDF document: expected <Benchmark> root element'
    );
  }

  if (!benchmark.TestResult) {
    throw new Error(
      "Input has no TestResult elements — this is a benchmark. Use 'xccdf-benchmark' or 'xccdf' instead"
    );
  }

  return convertBenchmarkResultsToHdf(benchmark, input, converterVersion);
}

/**
 * Converts an XCCDF benchmark document (no TestResult) to HDF Baseline JSON.
 * Supports both XCCDF 1.1 and 1.2 (namespace-agnostic via fast-xml-parser).
 *
 * @param input - Raw XML string (XCCDF Benchmark without TestResult)
 * @returns Stringified HDF Baseline JSON
 */
export async function convertXccdfBenchmarkToHdf(input: string, converterVersion = '1.0.0'): Promise<string> {
  if (!input || !input.trim()) {
    throw new Error('Empty input');
  }
  validateXmlInput(input, 'xccdf');

  const parsed = parseXmlWithArrays(input, ARRAY_TAGS, PARSE_OPTIONS);
  const xccdfParsed = parsed as XccdfBenchmark;
  const benchmark = xccdfParsed.Benchmark;

  if (!benchmark) {
    throw new Error(
      'Input is not an XCCDF Benchmark document'
    );
  }

  if (benchmark.TestResult) {
    throw new Error(
      "Input contains TestResult elements — this is a results document, not a benchmark. Use 'xccdf-results' or 'xccdf' instead"
    );
  }

  return convertBenchmarkToBaselineJson(benchmark, input, converterVersion);
}

/**
 * Auto-detects whether the input is an XCCDF benchmark, results, or ARF
 * document and returns the appropriate JSON output.
 *
 * @param input - Raw XML string
 * @returns Object with json output and outputType ('baseline' or 'results')
 */
export async function convertXccdfToHdf(input: string, converterVersion = '1.0.0'): Promise<{ json: string; outputType: 'baseline' | 'results' }> {
  if (!input || !input.trim()) {
    throw new Error('Empty input');
  }
  validateXmlInput(input, 'xccdf');

  const parsed = parseXmlWithArrays(input, ARRAY_TAGS, PARSE_OPTIONS);

  // Check ARF first
  const arfParsed = parsed as ArfParsed;
  if (arfParsed['asset-report-collection']) {
    const json = await convertArfCollection(arfParsed['asset-report-collection'], input, converterVersion);
    return { json, outputType: 'results' };
  }

  // Check XCCDF Benchmark
  const xccdfParsed = parsed as XccdfBenchmark;
  const benchmark = xccdfParsed.Benchmark;
  if (!benchmark) {
    throw new Error(
      'Input is not an XCCDF or ARF document'
    );
  }

  if (benchmark.TestResult) {
    const json = await convertBenchmarkResultsToHdf(benchmark, input, converterVersion);
    return { json, outputType: 'results' };
  }

  const json = await convertBenchmarkToBaselineJson(benchmark, input, converterVersion);
  return { json, outputType: 'baseline' };
}

// ---------------------------------------------------------------------------
// XCCDF Benchmark results conversion (existing path)
// ---------------------------------------------------------------------------

async function convertBenchmarkResultsToHdf(
  benchmark: BenchmarkElement,
  rawInput: string,
  converterVersion: string
): Promise<string> {
  const testResult = benchmark.TestResult!;

  const ruleIndex = buildRuleIndex(benchmark);
  const groupIndex = buildGroupIndex(benchmark);

  const ruleResults = testResult['rule-result'] ?? [];
  const { items: limitedRuleResults, truncated: truncatedRR } = limitArray(ruleResults);
  /* v8 ignore next -- truncation only triggers with >100K items */
  if (truncatedRR) {
    // eslint-disable-next-line no-console
    console.warn(`WARNING: Input truncated at ${limitedRuleResults.length} rule-result items (original: ${ruleResults.length})`);
  }
  // The test result's start-time applies to every rule-result; fall back to
  // conversion time when absent or invalid (startTime is required on each result).
  const scanTime = parseStartTime(testResult['start-time']);

  const requirements = limitedRuleResults.map((rr) =>
    ruleResultToRequirement(rr, ruleIndex, groupIndex, scanTime)
  );

  if (requirements.length === 0) {
    const target = xccdfTargetName(testResult, benchmark);
    requirements.push(
      buildNoFindingsRequirement(
        'xccdf-results-no-findings',
        `XCCDF scanned ${target} and reported zero findings.`,
        scanTime,
      ),
    );
  }

  const resultsChecksum: Checksum = await inputChecksum(rawInput);

  const baselineName = extractText(benchmark.title) || benchmark.id || '';

  // Assigned after createMinimalBaseline because that helper drops empty-string
  // options, while Go emits them (a benchmark with no description yields "").
  const baseline = createMinimalBaseline(
    baselineName,
    requirements,
    { resultsChecksum }
  ) as EvaluatedBaseline;
  baseline.title = baselineName;
  baseline.version = extractVersion(benchmark.version);
  baseline.status = 'loaded';
  baseline.summary = stripHTMLTags(proseText(benchmark.description));

  const tool: HDFResults['tool'] = { name: 'XCCDF', format: 'XCCDF' };
  const toolVersion = parseCpeVersion(testResult['test-system']);
  if (toolVersion) {
    tool.version = toolVersion;
  }

  const hdf: HDFResults = {
    baselines: [baseline],
    generator: { name: 'xccdf-results-to-hdf', version: converterVersion },
    tool,
    components: buildTargets(testResult),
    timestamp: scanTime,
    statistics: { duration: calculateDuration(testResult) },
  };

  return serializeHdf(hdf);
}

/** Seconds between the TestResult start-time and end-time; 0 when unavailable. */
function calculateDuration(testResult: TestResultElement): number {
  const start = testResult['start-time'] ? parseTimestamp(testResult['start-time'])?.getTime() : undefined;
  const end = testResult['end-time'] ? parseTimestamp(testResult['end-time'])?.getTime() : undefined;
  if (start === undefined || end === undefined || end < start) {
    return 0;
  }
  return (end - start) / 1000;
}

// ---------------------------------------------------------------------------
// Benchmark-to-Baseline conversion
// ---------------------------------------------------------------------------

/**
 * Splits DISA's "Release: 9 Benchmark Date: 01 Jul 2026" into the release and
 * the date, as stig-parser does. Anything else is not parsed and the caller
 * keeps the text verbatim.
 */
export function parseReleaseInfo(info: string): { release: string; date: string; ok: boolean } {
  const marker = 'Benchmark Date: ';
  const at = info.indexOf(marker);
  if (at < 0) {
    return { release: '', date: '', ok: false };
  }
  const release = info.slice(0, at).trim().replace(/^Release:/, '').trim();
  const date = info.slice(at + marker.length).trim();
  if (release === '' || date === '') {
    return { release: '', date: '', ok: false };
  }
  return { release, date, ok: true };
}

// The benchmark's current status: the one with the latest date, or the last
// in document order when none is dated, as XCCDF defines it.
function currentStatus(benchmark: BenchmarkElement): { value: string; date: string } {
  let current = { value: '', date: '' };
  const statuses = Array.isArray(benchmark.status) ? benchmark.status : benchmark.status === undefined ? [] : [benchmark.status];
  for (const s of statuses) {
    const candidate = typeof s === 'string' ? { value: decodeXmlEntities(s), date: '' } : { value: decodeXmlEntities(s['#text'] ?? ''), date: s.date ?? '' };
    if (candidate.date > current.date || (candidate.date === '' && current.date === '')) {
      current = candidate;
    }
  }
  return { value: current.value.trim(), date: current.date };
}

// Reads an XCCDF selected attribute as xs:boolean: "false" or "0", trimmed;
// anything else, including absence, is selected.
function isDeselected(selected: string | undefined): boolean {
  const value = (selected ?? '').trim();
  return value === 'false' || value === '0';
}

// The trimmed text of the plain-text element with the given id, found by id
// and never by position, or ''.
function plainTextById(benchmark: BenchmarkElement, id: string): string {
  return extractText((benchmark['plain-text'] ?? []).find((p) => p.id === id)).trim();
}

// The requirement id a Rule becomes: the SV- id without its revision suffix,
// or the rule's version when it has no id.
function baselineRequirementId(rule: RuleElement): string {
  return extractRuleID(rule.id ?? '') || extractVersion(rule.version);
}

function groupsById(groups: GroupElement[], index = new Map<string, GroupElement>()): Map<string, GroupElement> {
  for (const group of groups) {
    if (group.id) {
      index.set(group.id, group);
    }
    groupsById(group.Group ?? [], index);
  }
  return index;
}

// Hands each selected rule id in the group, at any depth, to add. It walks
// rather than returning an array so a group's ids are never materialized twice,
// and so a large group cannot exceed the spread-argument limit.
function addGroupRequirementIds(group: GroupElement, add: (id: string) => void): void {
  for (const rule of group.Rule ?? []) {
    if (!isDeselected(rule.selected)) {
      add(baselineRequirementId(rule));
    }
  }
  for (const inner of group.Group ?? []) {
    if (!isDeselected(inner.selected)) {
      addGroupRequirementIds(inner, add);
    }
  }
}

// Resolves a Profile's selects to requirement ids: a Rule contributes its own
// id and a Group every rule it holds at any depth unless that rule or an inner
// group is deselected (XCCDF: selecting a Group selects its items): a group's
// rules, then its nested groups, each in document order. Ids are revision-free
// and deduplicated; an idref naming nothing is kept as given, revision-free.
function selectedRequirementIds(
  profile: ProfileElement,
  rules: Map<string, RuleElement>,
  groups: Map<string, GroupElement>
): string[] {
  // Deduplicated as ids are collected, not afterwards: a profile may name one
  // group in many selects, and expanding each into a shared array first costs
  // selects x rules.
  const ids: string[] = [];
  const seen = new Set<string>();
  const add = (id: string): void => {
    if (seen.has(id)) {
      return;
    }
    seen.add(id);
    ids.push(id);
  };
  const expanded = new Set<string>();
  for (const s of profile.select ?? []) {
    const idref = s.idref ?? '';
    if (isDeselected(s.selected) || idref === '') {
      continue;
    }
    const rule = rules.get(idref);
    const group = groups.get(idref);
    if (rule) {
      add(baselineRequirementId(rule));
    } else if (group) {
      if (expanded.has(idref)) {
        continue;
      }
      expanded.add(idref);
      addGroupRequirementIds(group, add);
    } else {
      add(extractRuleID(idref));
    }
  }
  return ids;
}

// The text of the first of several same-named elements (a Profile may carry
// one title per language, a reference one publisher per language), or ''.
function firstText(field: string | TextElement | Array<string | TextElement> | undefined): string {
  return extractText(Array.isArray(field) ? field[0] : field);
}

function setIf(target: Record<string, unknown>, key: string, value: string): void {
  if (value !== '') {
    target[key] = value;
  }
}

// Benchmark-level facts the Baseline has no field for, flat under
// extensions.passthrough with the keys the CKL path uses, inserted in sorted
// key order so the output matches Go's map serialisation byte for byte. A
// missing or empty source leaves its key out.
function benchmarkPassthrough(benchmark: BenchmarkElement): Record<string, unknown> {
  const ext: Record<string, unknown> = {};
  const info = plainTextById(benchmark, 'release-info');
  const parsed = parseReleaseInfo(info);
  const status = currentStatus(benchmark);
  const notices = (benchmark.notice ?? []).map((n) => ({
    id: typeof n === 'string' ? '' : (n.id ?? ''),
    text: stripHTML(proseText(n)),
  }));
  const references = benchmark.reference ?? [];
  const publisher = references.map((r) => firstText(r.publisher)).find((v) => v !== '') ?? '';
  const source = references.map((r) => firstText(r.source)).find((v) => v !== '') ?? '';
  const platforms = (benchmark.platform ?? []).map((p) => p.idref ?? '').filter((v) => v !== '');
  const rules = new Map<string, RuleElement>();
  for (const { rule } of flattenGroups(benchmark.Group ?? [])) {
    if (rule.id) {
      rules.set(rule.id, rule);
    }
  }
  for (const rule of benchmark.Rule ?? []) {
    if (rule.id) {
      rules.set(rule.id, rule);
    }
  }
  const groups = groupsById(benchmark.Group ?? []);
  const profiles = (benchmark.Profile ?? []).map((p) => ({
    id: p.id ?? '',
    selectedRuleIds: selectedRequirementIds(p, rules, groups),
    title: firstText(p.title),
  }));

  if (parsed.ok) {
    setIf(ext, 'benchmarkDate', parsed.date);
    setIf(ext, 'benchmarkRelease', parsed.release);
  }
  setIf(ext, 'benchmarkStatus', status.value);
  setIf(ext, 'benchmarkStatusDate', status.date);
  setIf(ext, 'conventionsVersion', plainTextById(benchmark, 'conventionsVersion'));
  setIf(ext, 'generatorVersion', plainTextById(benchmark, 'generator'));
  if (notices.length > 0) {
    ext['notices'] = notices;
  }
  if (platforms.length > 0) {
    ext['platforms'] = platforms;
  }
  if (profiles.length > 0) {
    ext['profiles'] = profiles;
  }
  setIf(ext, 'publisher', publisher);
  setIf(ext, 'releaseInfo', info);
  setIf(ext, 'source', source);
  return ext;
}

async function convertBenchmarkToBaselineJson(
  benchmark: BenchmarkElement,
  rawInput: string,
  converterVersion: string
): Promise<string> {
  const integrity = await inputIntegrity(rawInput);

  const requirements: BaselineRequirement[] = [];
  const groups: RequirementGroup[] = [];

  // One RequirementGroup per XCCDF Group, carrying every rule found in it.
  const groupIndex = new Map<string, number>();
  for (const { rule, group } of flattenGroups(benchmark.Group ?? [])) {
    const req = ruleToBaselineRequirement(rule, group);
    requirements.push(req);

    const groupId = group.id ?? '';
    const existing = groupIndex.get(groupId);
    if (existing !== undefined) {
      groups[existing]!.requirements.push(req.id);
      continue;
    }
    groupIndex.set(groupId, groups.length);
    groups.push({
      id: groupId,
      title: extractText(group.title),
      requirements: [req.id],
    });
  }

  const topRules = benchmark.Rule ?? [];
  for (const rule of topRules) {
    if (!rule.id) {
      continue;
    }
    const req = ruleToBaselineRequirement(rule, undefined);
    requirements.push(req);
  }

  const baselineName = kebabCase(benchmark.id ?? 'xccdf-benchmark');

  const baseline: HDFBaseline = {
    name: baselineName,
    title: extractText(benchmark.title),
    version: extractVersion(benchmark.version),
    status: 'loaded',
    summary: stripHTMLTags(proseText(benchmark.description)),
    integrity,
    requirements,
    groups,
    generator: { name: 'xccdf-results-to-hdf', version: converterVersion },
  };
  const ext = benchmarkPassthrough(benchmark);
  if (Object.keys(ext).length > 0) {
    baseline.extensions = { passthrough: ext };
  }

  return serializeHdf(baseline);
}

/**
 * Convert a single XCCDF Rule to an HDF BaselineRequirement.
 */
function ruleToBaselineRequirement(
  rule: RuleElement,
  group: GroupElement | undefined
): BaselineRequirement {
  const id = baselineRequirementId(rule);
  // A title-less rule gets no title at all: an empty string is junk, and
  // synthesizing one from the id would invent data. Go omits it too.
  const title = extractText(rule.title) || undefined;
  const severity = (rule.severity ?? '').toLowerCase();
  const impact = severity ? severityToImpact(severity) : 0.5;

  const descriptions = buildRuleDescriptions(rule);
  const check = selectCheck(rule.check);

  const tags = buildCciNistTags(extractCCIs(rule.ident ?? []));
  const nistTags = tags['nist'] as string[];

  // STIG-specific tags
  tags['rid'] = rule.id;
  tags['stig_id'] = extractVersion(rule.version);
  if (severity) {
    tags['severity'] = severity.toLowerCase();
  }
  if (check?.system) {
    tags['check_id'] = check.system;
  }
  const fixtextObj = rule.fixtext;
  if (fixtextObj && typeof fixtextObj !== 'string' && fixtextObj.fixref) {
    tags['fix_id'] = fixtextObj.fixref;
  }
  if (group) {
    tags['gid'] = group.id;
    tags['gtitle'] = extractText(group.title);
  }
  addDescriptionSubElementTags(tags, proseText(rule.description));

  const req: BaselineRequirement = {
    id,
    title,
    impact,
    descriptions,
    tags,
  };

  const refs = buildRefs(rule.reference);
  if (refs.length > 0) {
    req.refs = refs;
  }

  const hdfSeverity = xccdfSeverityToHdf(severity);
  if (hdfSeverity) {
    req.severity = hdfSeverity;
  }

  const controlType = deriveControlTypeFromTags(nistTags);
  if (controlType !== undefined) {
    req.controlType = controlType;
  }

  return req;
}

// ---------------------------------------------------------------------------
// ARF conversion
// ---------------------------------------------------------------------------

async function convertArfCollection(
  arc: ArfCollectionElement,
  rawInput: string,
  converterVersion: string
): Promise<string> {
  const resultsChecksum: Checksum = await inputChecksum(rawInput);

  // Find the Benchmark from data-stream-collection components
  const benchmark = findBenchmarkInArf(arc);

  // Build rule + group indexes from Benchmark
  const ruleIndex = benchmark
    ? buildRuleIndex(benchmark)
    : new Map<string, RuleElement>();
  const groupIndex = benchmark
    ? buildGroupIndex(benchmark)
    : new Map<string, GroupElement>();

  // Build asset metadata map: asset ID -> asset element
  const assetMap = new Map<string, ArfAssetElement>();
  for (const asset of arc.assets?.asset ?? []) {
    if (asset.id) {
      assetMap.set(asset.id, asset);
    }
  }

  // Build relationship map: report ID -> asset IDs (isAbout)
  const reportToAssets = new Map<string, string[]>();
  for (const rel of arc.relationships?.relationship ?? []) {
    if (rel.type?.includes('isAbout') && rel.subject) {
      reportToAssets.set(rel.subject, rel.ref ?? []);
    }
  }

  // Process each report
  const baselines: EvaluatedBaseline[] = [];
  const components: Component[] = [];
  let firstTimestamp: Date | undefined;
  let totalDuration = 0;
  let toolVersion = '';

  for (const report of arc.reports?.report ?? []) {
    const testResult = report.content?.TestResult;
    // Skip non-XCCDF reports (e.g. OVAL)
    if (!testResult?.id) {
      continue;
    }

    // The test result's start-time applies to its rule-results; fall back to
    // conversion time when absent or invalid (startTime is required on each result).
    const scanTime = parseStartTime(testResult['start-time']);

    if (!firstTimestamp) {
      firstTimestamp = scanTime;
    }
    if (!toolVersion) {
      toolVersion = parseCpeVersion(testResult['test-system']);
    }
    totalDuration += calculateDuration(testResult);

    // Convert rule-results
    const ruleResults = testResult['rule-result'] ?? [];
    const { items: limitedARFRuleResults, truncated: truncatedARFRR } = limitArray(ruleResults);
    /* v8 ignore next -- truncation only triggers with >100K items */
    if (truncatedARFRR) {
      // eslint-disable-next-line no-console
    console.warn(`WARNING: Input truncated at ${limitedARFRuleResults.length} rule-result items (original: ${ruleResults.length})`);
    }
    const requirements = limitedARFRuleResults.map((rr) =>
      ruleResultToRequirement(rr, ruleIndex, groupIndex, scanTime)
    );

    if (requirements.length === 0) {
      const target = xccdfTargetName(testResult, benchmark);
      requirements.push(
        buildNoFindingsRequirement(
          'xccdf-results-no-findings',
          `XCCDF scanned ${target} and reported zero findings.`,
          scanTime,
        ),
      );
    }

    // Baseline name from Benchmark title
    let baselineName = '';
    if (benchmark) {
      baselineName = extractText(benchmark.title) || benchmark.id || '';
    }
    if (!baselineName) {
      baselineName = extractText(testResult.title) || testResult.id || '';
    }

    const baseline = createMinimalBaseline(
      baselineName,
      requirements,
      { resultsChecksum }
    ) as EvaluatedBaseline;
    baseline.title = baselineName;
    baseline.status = 'loaded';
    if (benchmark) {
      baseline.version = extractVersion(benchmark.version);
      baseline.summary = stripHTMLTags(proseText(benchmark.description));
    }
    baselines.push(baseline);

    // Build target from TestResult, then enrich with ARF asset metadata
    const reportTargets = buildTargets(testResult);
    const target = reportTargets[0];
    if (target && report.id) {
      const assetIds = reportToAssets.get(report.id) ?? [];
      for (const assetId of assetIds) {
        const asset = assetMap.get(assetId);
        if (asset) {
          enrichTargetWithAsset(target, asset);
        }
      }
    }
    components.push(...reportTargets);
  }

  if (baselines.length === 0) {
    throw new Error('ARF document contains no XCCDF TestResult reports');
  }

  const tool: HDFResults['tool'] = { name: 'ARF', format: 'ARF' };
  if (toolVersion) {
    tool.version = toolVersion;
  }

  const hdf: HDFResults = {
    baselines,
    generator: { name: 'xccdf-results-to-hdf', version: converterVersion },
    tool,
    components,
    timestamp: firstTimestamp ?? new Date(),
    statistics: { duration: totalDuration },
  };

  return serializeHdf(hdf);
}

/**
 * Find the XCCDF Benchmark embedded in an ARF data-stream-collection.
 */
function findBenchmarkInArf(
  arc: ArfCollectionElement
): BenchmarkElement | undefined {
  for (const req of arc['report-requests']?.['report-request'] ?? []) {
    const components =
      req.content?.['data-stream-collection']?.component ?? [];
    for (const comp of components) {
      if (comp.Benchmark?.id) {
        return comp.Benchmark;
      }
    }
  }
  return undefined;
}

/**
 * Enrich an HDF Component with metadata from an ARF asset element.
 */
function enrichTargetWithAsset(
  target: Component,
  asset: ArfAssetElement
): void {
  const cd = asset['computing-device'];
  if (!cd) {
    return;
  }

  if (cd.fqdn) {
    target.fqdn = cd.fqdn;
  }

  // Extract first non-loopback MAC address
  const connections = cd.connections?.connection ?? [];
  for (const conn of connections) {
    const mac = conn['mac-address'];
    if (mac && mac !== '00:00:00:00:00:00') {
      target.macAddress = mac;
      break;
    }
  }

  // If target has no IP yet, try ARF asset connections
  if (!target.ipAddress) {
    for (const conn of connections) {
      const ip = conn['ip-address'];
      if (ip?.['ip-v4']) {
        target.ipAddress = ip['ip-v4'];
        break;
      }
      if (ip?.['ip-v6']) {
        target.ipAddress = ip['ip-v6'];
        break;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/**
 * Builds an index of Rule elements keyed by their @id attribute.
 * Rules can appear directly under Benchmark or nested inside Group elements.
 */
function buildRuleIndex(benchmark: BenchmarkElement): Map<string, RuleElement> {
  const index = new Map<string, RuleElement>();

  const topRules = benchmark.Rule ?? [];
  for (const rule of topRules) {
    if (rule.id) {
      index.set(rule.id, rule);
    }
  }

  for (const { rule } of flattenGroups(benchmark.Group ?? [])) {
    index.set(rule.id!, rule);
  }

  return index;
}

/**
 * Builds an index of the enclosing Group for each grouped rule, keyed by rule
 * @id. Top-level Benchmark rules have no Group and are absent, so the results
 * path emits gid/gtitle only for grouped rules — matching the baseline path.
 */
function buildGroupIndex(benchmark: BenchmarkElement): Map<string, GroupElement> {
  const index = new Map<string, GroupElement>();
  for (const { rule, group } of flattenGroups(benchmark.Group ?? [])) {
    index.set(rule.id!, group);
  }
  return index;
}

/**
 * Convert a single <rule-result> into an EvaluatedRequirement.
 */
function ruleResultToRequirement(
  rr: RuleResultElement,
  ruleIndex: Map<string, RuleElement>,
  groupIndex: Map<string, GroupElement>,
  scanTime: Date
): EvaluatedRequirement {
  const ruleId = rr.idref ?? '';
  const ruleDef = ruleIndex.get(ruleId);
  const group = groupIndex.get(ruleId);

  const id = ruleDef?.id ? extractRuleID(ruleDef.id) : ruleId;
  const title = extractText(ruleDef?.title) || ruleId;

  const severity = (rr.severity || ruleDef?.severity || '').toLowerCase();
  const xccdfResult = (rr.result ?? '').trim().toLowerCase();
  // The disposition of a rule that was not applicable, not selected or purely
  // informational is carried by its result STATUS; impact stays the severity the
  // benchmark assigned, because a deselected high-severity rule is still a
  // high-severity rule that simply was not evaluated.
  const impact = severity ? severityToImpact(severity) : 0.5;

  const descriptions = buildRuleDescriptions(ruleDef);
  const check = selectCheck(ruleDef?.check);

  const status = STATUS_MAP[xccdfResult] ?? ResultStatus.Error;

  // Prefer each rule-result's own @time (per-finding evaluation time), matching
  // the Go converter; fall back to the TestResult-level start-time (scanTime).
  const perRuleTime = rr.time ? parseTimestamp(rr.time) : null;

  const result: RequirementResult = {
    status,
    codeDesc: `XCCDF rule ${ruleId}`,
    startTime: perRuleTime ?? scanTime,
  };

  const idents = [...(rr.ident ?? []), ...(ruleDef?.ident ?? [])];
  const tags = buildCciNistTags(extractCCIs(idents));
  const nistTags = tags['nist'] as string[];

  // Carry the STIG rule/group identifiers the results path formerly dropped.
  // Each key is emitted only when the source populates it.
  const stigId = rr.version || extractVersion(ruleDef?.version);
  if (stigId) {
    tags['stig_id'] = stigId;
  }
  // CCE is single-valued per STIG rule; emit the first (deduped) value.
  const cces = extractIdentsBySystem(idents, 'cce');
  if (cces.length > 0) {
    tags['cce'] = cces[0];
  }
  const legacyIds = extractIdentsBySystem(idents, 'legacy');
  if (legacyIds.length > 0) {
    tags['legacy_id'] = legacyIds;
  }
  if (group) {
    tags['gid'] = group.id;
    tags['gtitle'] = extractText(group.title);
  }

  const req = createRequirement(
    id,
    title,
    descriptions,
    impact,
    [result],
    { tags }
  ) as EvaluatedRequirement;

  const code = buildCheckCode(check);
  if (code) {
    req.code = code;
  }

  const refs = buildRefs(ruleDef?.reference);
  if (refs.length > 0) {
    req.refs = refs;
  }

  // Mirror the baseline path: set the explicit severity enum, omitting it when
  // the (already precedence-resolved) severity has no HDF equivalent.
  const hdfSeverity = xccdfSeverityToHdf(severity);
  if (hdfSeverity) {
    req.severity = hdfSeverity;
  }

  const controlType = deriveControlTypeFromTags(nistTags);
  if (controlType !== undefined) {
    req.controlType = controlType;
  }

  return req;
}

/**
 * Pick the most specific identifier available for a no-findings codeDesc.
 * Falls back through TestResult target/title, benchmark title/id, then a generic phrase.
 */
function xccdfTargetName(
  testResult: TestResultElement | undefined,
  benchmark: BenchmarkElement | undefined,
): string {
  const tr = testResult ?? {};
  const target = (tr.target ?? '').trim();
  if (target) {
    return target;
  }
  const trTitle = extractText(tr.title).trim();
  if (trTitle) {
    return trTitle;
  }
  const benchTitle = extractText(benchmark?.title).trim();
  if (benchTitle) {
    return benchTitle;
  }
  const benchId = (benchmark?.id ?? '').trim();
  if (benchId) {
    return benchId;
  }
  return 'the target';
}

/**
 * Build Component array from TestResult metadata.
 */
function buildTargets(testResult: TestResultElement): Component[] {
  const targetName = testResult.target;
  if (!targetName) {
    return [];
  }

  const addresses = testResult['target-address'] ?? [];
  const target: Component = {
    name: targetName,
    type: TargetType.Host,
  };

  if (addresses.length > 0) {
    target.ipAddress = addresses[0];
  }

  return [target];
}

const NAMED_ENTITIES: Record<string, string> = {
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  amp: '&',
};

// The shared XML parser runs with processEntities off as XXE defense-in-depth,
// so character references arrive undecoded; Go's encoding/xml decodes them for
// free. STIG fix texts rely on this (an entity-encoded "<partition>" must
// become a real tag before stripHTMLTags can drop it). Only predefined and numeric
// references are decoded; document-defined entities stay untouched. A
// reference to no valid code point becomes U+FFFD, as it does in Go.
function decodeXmlEntities(s: string): string {
  return s.replace(
    /&(?:#(\d+)|#[xX]([0-9a-fA-F]+)|(lt|gt|quot|apos|amp));/g,
    (match, dec: string | undefined, hex: string | undefined, name: string | undefined) => {
      if (dec !== undefined) return codePointText(Number.parseInt(dec, 10));
      if (hex !== undefined) return codePointText(Number.parseInt(hex, 16));
      return name !== undefined ? NAMED_ENTITIES[name] ?? match : match;
    },
  );
}

function codePointText(n: number): string {
  return n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) ? '\uFFFD' : String.fromCodePoint(n);
}

// Drops comments and processing instructions, scanning linearly. A lazy regex
// rescans to the end of the string from every opener that has no terminator,
// which is quadratic; once no terminator for a kind exists after one opener,
// none exists after a later one either, so that kind stops being considered.
// The two kinds are tracked separately because an unterminated comment must
// still leave a later processing instruction matchable, as the regex did.
function stripCommentsAndPIs(s: string): string {
  let out = '';
  let from = 0;
  let noCommentEnd = false;
  let noPIEnd = false;
  for (;;) {
    const comment = noCommentEnd ? -1 : s.indexOf('<!--', from);
    const pi = noPIEnd ? -1 : s.indexOf('<?', from);
    let start: number;
    let openLength: number;
    let terminator: string;
    if (comment !== -1 && (pi === -1 || comment <= pi)) {
      [start, openLength, terminator] = [comment, '<!--'.length, '-->'];
    } else if (pi !== -1) {
      [start, openLength, terminator] = [pi, '<?'.length, '?>'];
    } else {
      break;
    }
    const end = s.indexOf(terminator, start + openLength);
    if (end === -1) {
      if (terminator === '-->') {
        noCommentEnd = true;
      } else {
        noPIEnd = true;
      }
      continue;
    }
    out += s.slice(from, start);
    from = end + terminator.length;
  }
  return out + s.slice(from);
}

function proseMarkupText(s: string): string {
  return decodeXmlEntities(stripCommentsAndPIs(s));
}

// A prose element is a stop node, so its value is the raw inner XML: a string,
// or under #text beside its attributes.
function proseText(field: string | TextElement | FixtextElement | undefined): string {
  if (field === undefined || field === null) {
    return '';
  }
  return proseFromInnerXml(typeof field === 'string' ? field : (field['#text'] ?? ''));
}

// Turns raw inner XML into the text the parser would have produced for
// character data, and the same text the Go converter produces from the same
// bytes: line endings folded to LF (XML 1.0 §2.11), CDATA sections literal,
// comments and processing instructions dropped (stripHTML would stop at the
// first ">" inside one), and the predefined and numeric entities decoded
// everywhere else. Element tags stay in place for stripHTMLTags.
function proseFromInnerXml(inner: string): string {
  const folded = inner.replace(/\r\n?/g, '\n');
  const open = '<![CDATA[';
  const close = ']]>';
  let out = '';
  let from = 0;
  for (;;) {
    const start = folded.indexOf(open, from);
    if (start === -1) {
      break;
    }
    const end = folded.indexOf(close, start + open.length);
    if (end === -1) {
      // No terminator after this opener means none after any later one, so the
      // rest is markup text and the search stops here rather than per opener.
      break;
    }
    out += proseMarkupText(folded.slice(from, start));
    out += folded.slice(start + open.length, end);
    from = end + close.length;
  }
  return out + proseMarkupText(folded.slice(from));
}

/**
 * Extract plain text from a field that may be a string or {#text: string}.
 */
/**
 * A rule can carry several <check> elements (SSG emits SCE, OVAL and OCIL for the
 * same rule). Go decodes <check> into one struct field, so encoding/xml overwrites
 * it and the last element wins; match that or the two languages disagree.
 */
// checkPriority ranks XCCDF check systems. A rule can carry several <check>
// elements (SSG emits SCE + OVAL + OCIL for one rule); ranking resolves it to a
// single deterministic check instead of whichever the author placed last.
// Automated engines win over the manual questionnaire: OVAL > SCE > OCIL > else.
function checkPriority(system: string | undefined): number {
  const s = system ?? '';
  if (s.includes('oval.mitre.org')) return 0;
  if (s.includes('open-scap.org') || s.includes('/SCE')) return 1;
  if (s.includes('ocil')) return 2;
  return 3;
}

// selectCheck picks the preferred <check>: the automated OVAL check when
// present, else SCE, else OCIL, else the first in document order (ties keep
// document order). Mirrors the Go selectCheck for byte-identical parity.
function selectCheck(check: CheckElement | CheckElement[] | undefined): CheckElement | undefined {
  if (check === undefined) return undefined;
  const checks = Array.isArray(check) ? check : [check];
  let best: CheckElement | undefined;
  let bestPri = Infinity;
  for (const c of checks) {
    const p = checkPriority(c.system);
    if (p < bestPri) {
      best = c;
      bestPri = p;
    }
  }
  return best;
}

function extractText(
  field: string | TextElement | VersionElement | undefined
): string {
  if (field === undefined || field === null) {
    return '';
  }
  if (typeof field === 'string') {
    return decodeXmlEntities(field);
  }
  return decodeXmlEntities((field as TextElement)['#text'] ?? '');
}

/**
 * Extract version string from a version field.
 */
function extractVersion(
  field: string | VersionElement | undefined
): string {
  if (field === undefined || field === null) {
    return '';
  }
  if (typeof field === 'string') {
    return decodeXmlEntities(field);
  }
  return decodeXmlEntities((field as VersionElement)['#text'] ?? '');
}

/**
 * Extract check-content text from a check element.
 */
function extractCheckContent(
  check: CheckElement | undefined
): string {
  if (!check) {
    return '';
  }
  const cc = check['check-content'];
  if (!cc) {
    return '';
  }
  if (typeof cc === 'string') {
    return decodeXmlEntities(cc);
  }
  // check-content is forced into an array by ARRAY_TAGS — handle both cases
  if (Array.isArray(cc)) {
    const first = (cc as unknown[])[0];
    if (typeof first === 'string') {
      return decodeXmlEntities(first);
    }
    if (first && typeof first === 'object' && '#text' in first) {
      return decodeXmlEntities((first as TextElement)['#text'] ?? '');
    }
    return '';
  }
  return decodeXmlEntities((cc as TextElement)['#text'] ?? '');
}

/**
 * Extract the OVAL/SCE check-content-ref (name + href) from a check element.
 * check-content-ref is not forced into an array, so handle both single and
 * (rare) multi cases, taking the first.
 */
export function extractCheckContentRef(
  check: CheckElement | undefined
): { name: string; href: string } {
  if (!check) {
    return { name: '', href: '' };
  }
  let ref = check['check-content-ref'];
  if (Array.isArray(ref)) {
    ref = ref[0];
  }
  if (!ref || typeof ref !== 'object') {
    return { name: '', href: '' };
  }
  return { name: ref.name ?? '', href: ref.href ?? '' };
}

/**
 * The default, check, fix, rationale and warning descriptions of a Rule, with
 * tags removed and the source's whitespace kept. Mirrors the Go buildDescriptions.
 */
function buildRuleDescriptions(rule: RuleElement | undefined): Description[] {
  const descriptions: Description[] = [{
    label: 'default',
    data: stripHTMLTags(extractVulnDiscussion(proseText(rule?.description))),
  }];
  const checkDesc = checkDescriptionData(selectCheck(rule?.check));
  if (checkDesc) {
    descriptions.push({ label: 'check', data: checkDesc });
  }
  const fixtext = proseText(rule?.fixtext);
  if (fixtext) {
    descriptions.push({ label: 'fix', data: stripHTMLTags(fixtext) });
  }
  const rationale = proseText(rule?.rationale);
  if (rationale.trim()) {
    descriptions.push({ label: 'rationale', data: stripHTMLTags(rationale) });
  }
  const warning = proseText(rule?.warning);
  if (warning.trim()) {
    descriptions.push({ label: 'warning', data: stripHTMLTags(warning) });
  }
  return descriptions;
}

/**
 * Text for the "check" description: the inline <check-content> when the content
 * author embedded it, else the automated check's OVAL/SCE definition name
 * (check-content-ref/@name), which SCAP content carries instead of inline logic.
 * Empty when the check has neither. Mirrors the Go checkDescriptionData.
 */
function checkDescriptionData(check: CheckElement | undefined): string {
  const content = extractCheckContent(check);
  if (content.trim()) {
    return stripHTMLTags(content);
  }
  return extractCheckContentRef(check).name;
}

/**
 * Convert a rule's <reference> elements into HDF references. A Dublin Core
 * reference (publisher/identifier/type present) becomes a single-element object
 * array carrying those attributes; a plain-text reference becomes a string. The
 * href goes through pushWithHref. References that carry nothing are skipped.
 * Inner keys are inserted alphabetically to match Go's map JSON ordering.
 */
function buildRefs(refs: ReferenceElement[] | undefined): Reference[] {
  if (!refs) {
    return [];
  }
  const out: Reference[] = [];
  for (const r of refs) {
    const text = decodeXmlEntities(typeof r['#text'] === 'string' ? r['#text']! : '').trim();
    const publisher = decodeXmlEntities(r.publisher ?? '');
    const identifier = decodeXmlEntities(r.identifier ?? '');
    const type = decodeXmlEntities(r.type ?? '');

    let ref: { [key: string]: string }[] | string | undefined;
    if (publisher || identifier || type) {
      const obj: Record<string, string> = {};
      if (identifier) obj.identifier = identifier;
      if (publisher) obj.publisher = publisher;
      if (text) obj.text = text;
      if (type) obj.type = type;
      ref = [obj];
    } else if (text) {
      ref = text;
    }

    const href = r.href ?? '';
    if (ref === undefined && !href) {
      continue;
    }

    const reference: Reference = {};
    if (ref !== undefined) {
      reference.ref = ref;
    }
    pushWithHref(out, reference, href);
  }
  return out;
}

/**
 * Puts an absolute href in reference.url. Any other href is kept verbatim as a
 * ref: in place when the reference has no text, else in its own entry.
 */
function pushWithHref(out: Reference[], reference: Reference, href: string): void {
  if (!href) {
    out.push(reference);
    return;
  }
  const carried = referenceFor(href);
  if (carried.url !== undefined) {
    out.push({ ...reference, url: carried.url });
  } else if (reference.ref === undefined) {
    out.push(carried);
  } else {
    out.push(reference, carried);
  }
}

/**
 * Render a rule's selected <check> as the indented-JSON blob carried in
 * requirement.code — the automated-check logic (system + OVAL/SCE definition
 * reference + any inline content). Returns '' when the check is empty so the
 * caller leaves code unset rather than fabricating one. Key order and the
 * escape-free JSON.stringify mirror the Go buildCheckCode for byte parity.
 */
export function buildCheckCode(check: CheckElement | undefined): string {
  if (!check) {
    return '';
  }
  const system = check.system ?? '';
  const ref = extractCheckContentRef(check);
  const content = extractCheckContent(check).trim();
  if (!system && !ref.name && !ref.href && !content) {
    return '';
  }

  const code: Record<string, unknown> = {};
  if (system) {
    code.system = system;
  }
  if (ref.name || ref.href) {
    const refObj: Record<string, string> = {};
    if (ref.name) {
      refObj.name = ref.name;
    }
    if (ref.href) {
      refObj.href = ref.href;
    }
    code.checkContentRef = refObj;
  }
  if (content) {
    code.checkContent = content;
  }

  return JSON.stringify(code, null, 2);
}

/**
 * Extract the VulnDiscussion text from an XCCDF description that contains
 * embedded XML like `<VulnDiscussion>...</VulnDiscussion>`. If no
 * VulnDiscussion tag is found, returns the original text.
 */
function extractVulnDiscussion(description: string): string {
  const vals = descriptionFieldValues(description, 'VulnDiscussion');
  return vals.length > 0 ? vals[0]! : description;
}

// The raw text inside every <element>…</element> pair of a DISA description, in
// document order. Splits on the literal tags and never parses: 209 of the current
// library's descriptions are not well-formed XML, and DISA's own stylesheet
// string-splits the same way.
function descriptionFieldValues(description: string, element: string): string[] {
  const openTag = `<${element}>`;
  const closeTag = `</${element}>`;
  const vals: string[] = [];
  let rest = description;
  for (;;) {
    const start = rest.indexOf(openTag);
    if (start === -1) return vals;
    rest = rest.slice(start + openTag.length);
    const end = rest.indexOf(closeTag);
    if (end === -1) return vals;
    vals.push(rest.slice(0, end));
    rest = rest.slice(end + closeTag.length);
  }
}

// DISA's description body is literal text with eleven labelled sub-elements
// (VulnDiscussion feeds the default description); these ten become tags. The
// severity guidance was spelled SecurityOverrideGuidance until 2012, so both
// spellings feed one tag; the current spelling wins when a rule carries both.
const descriptionSubElementTags: ReadonlyArray<readonly [element: string, tag: string]> = [
  ['FalsePositives', 'false_positives'],
  ['FalseNegatives', 'false_negatives'],
  ['Mitigations', 'mitigations'],
  ['SeverityOverrideGuidance', 'severity_override_guidance'],
  ['SecurityOverrideGuidance', 'severity_override_guidance'],
  ['PotentialImpacts', 'potential_impacts'],
  ['ThirdPartyTools', 'third_party_tools'],
  ['MitigationControl', 'mitigation_control'],
  ['IAControls', 'ia_controls'],
];

// One tag per non-empty DISA sub-element: strings for the elements above (the
// first non-empty occurrence of the first spelling that has one), a list for
// Responsibility (DISA repeats it), a boolean for Documentable ("true"/"false";
// anything else is not a boolean and is left out rather than guessed).
function addDescriptionSubElementTags(tags: Record<string, unknown>, description: string): void {
  for (const [element, tag] of descriptionSubElementTags) {
    if (tag in tags) continue;
    const vals = descriptionSubElementText(description, element);
    if (vals.length > 0) tags[tag] = vals[0];
  }
  const responsibility = descriptionSubElementText(description, 'Responsibility');
  if (responsibility.length > 0) tags['responsibility'] = responsibility;
  const documentable = descriptionSubElementText(description, 'Documentable')[0];
  if (documentable === 'true') tags['documentable'] = true;
  else if (documentable === 'false') tags['documentable'] = false;
}

// Every non-empty occurrence of <element> in document order, markup stripped the
// way the default description is.
function descriptionSubElementText(description: string, element: string): string[] {
  return descriptionFieldValues(description, element)
    .map((raw) => stripHTML(raw).trim())
    .filter((v) => v !== '');
}

/**
 * Extract CCI identifiers from ident elements, deduplicated in first-seen order.
 */
function extractCCIs(idents: IdentElement[]): string[] {
  const ccis = idents
    .filter((i) => (i.system ?? '').toLowerCase().includes('cci'))
    .map((i) => decodeXmlEntities(i['#text'] ?? ''))
    .filter((v) => v.length > 0);
  return [...new Set(ccis)];
}

/**
 * Extract ident values whose @system contains the given marker (e.g. 'cce',
 * 'legacy'), deduplicated in first-seen order. Mirrors extractCCIs.
 */
function extractIdentsBySystem(idents: IdentElement[], marker: string): string[] {
  const values = idents
    .filter((i) => (i.system ?? '').toLowerCase().includes(marker))
    .map((i) => decodeXmlEntities(i['#text'] ?? ''))
    .filter((v) => v.length > 0);
  return [...new Set(values)];
}

/**
 * Build the cci/nist tag pair. `nist` is always present (empty when there are no
 * CCIs) and sorted, matching Go's cci.CCIToNIST.
 */
function buildCciNistTags(cciIds: string[]): Record<string, unknown> {
  if (cciIds.length === 0) {
    return { nist: [] };
  }
  const nist = [...new Set(cciIds.flatMap((c) => getCCINistMappings(c) ?? []))].sort();
  return { cci: cciIds, nist };
}

/**
 * Extract the vulnerability ID from an XCCDF Rule ID:
 * "SV-254238r991589_rule" and "xccdf_mil.disa.stig_rule_SV-204393r603261_rule"
 * both yield "SV-254238"/"SV-204393". Non-SV IDs pass through unchanged.
 */
function extractRuleID(ruleID: string): string {
  const svIdx = ruleID.toUpperCase().indexOf('SV-');
  if (svIdx < 0) {
    return ruleID;
  }
  const digits = ruleID.slice(svIdx + 3);
  const revIdx = digits.indexOf('r');
  if (revIdx > 0) {
    return `SV-${digits.slice(0, revIdx)}`;
  }
  return `SV-${digits}`;
}

/**
 * Convert a string to kebab-case (e.g., "MS_Windows_Server_2022_STIG" -> "ms-windows-server-2022-stig").
 */
function kebabCase(s: string): string {
  return s.toLowerCase().replace(/_/g, '-');
}
