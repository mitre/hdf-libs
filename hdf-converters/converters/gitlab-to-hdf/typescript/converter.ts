import {
  type Checksum,
  createMinimalBaseline,
  TargetType,
  type Tool,
  type EvaluatedBaseline,
  type EvaluatedRequirement,
  type RequirementResult,
  type HDFResults,
  type Component,
  type Cvss,
  type Reference,
  type SourceLocation,
  ResultStatus,
  VerificationMethodEnum,
  severityToImpact,
} from '@mitre/hdf-schema';
import {
  getCweNistControl,
  nistToCci,
  DEFAULT_STATIC_ANALYSIS_NIST_TAGS,
} from '@mitre/hdf-mappings';
import {parseJSON, parseTimestamp} from '@mitre/hdf-utilities';
import {buildJsonRawSourceRecord, parseJSONPreservingNumbers} from '../../../shared/typescript/exportmap.js';
import {buildCvss, cvssVersionFromVector} from '../../../shared/typescript/cvss.js';
import {type CarriedDetails, CarriagePlan, DroppedOverrides, ReportCarriage, carriedRequirement, imageComponents} from './carriage.js';
import {buildNoFindingsRequirement, ensureDefaultDescription, inputChecksum, buildNistCciTags, deriveControlTypeFromTags, limitArray, markUnratedSeverity, validateInputSize, serializeHdf} from '../../../shared/typescript/converterutil.js';
import {referenceFor} from '../../../shared/typescript/reference.js';

// --- GitLab Security Report input types ---

interface GitLabReport {
  version?: string;
  scan?: GitLabScan;
  vulnerabilities?: GitLabVulnerability[];
  remediations?: GitLabRemediation[];
  dependency_files?: unknown;
}

interface GitLabScan {
  analyzer?: GitLabTool;
  scanner?: GitLabTool;
  start_time?: string;
  end_time?: string;
  status?: string;
  type?: string;
}

interface GitLabTool {
  id?: string;
  name?: string;
  version?: string;
}

interface GitLabVulnerability {
  id: string;
  name?: string;
  description?: string;
  severity?: string;
  solution?: string;
  identifiers?: GitLabIdentifier[];
  location?: GitLabLocation;
  links?: Array<{url?: string}>;
  cvss_vectors?: GitLabCvssVector[];
  details?: CarriedDetails;
}

/** One vendor's CVSS vector for a vulnerability. */
interface GitLabCvssVector {
  vendor?: string;
  vector?: string;
}

interface GitLabIdentifier {
  type?: string;
  name?: string;
  value?: string;
  url?: string;
}

interface GitLabLocation {
  file?: string;
  start_line?: number;
  end_line?: number;
  class?: string;
  method?: string;
  hostname?: string;
  path?: string;
  param?: string;
  image?: string;
  operating_system?: string;
  dependency?: {
    package?: {name?: string};
    version?: string;
  };
}

interface GitLabRemediation {
  fixes?: Array<{id?: string; cve?: string}>;
  summary?: string;
  diff?: string;
}

// --- External references (links[] + identifiers[] URLs) ---

function buildRefs(vuln: GitLabVulnerability): Reference[] | undefined {
  const refs: Reference[] = [];
  const seen = new Set<string>();
  const appendUrl = (url?: string): void => {
    if (!url || seen.has(url)) return;
    seen.add(url);
    refs.push(referenceFor(url));
  };
  for (const link of vuln.links ?? []) {
    appendUrl(link.url);
  }
  for (const id of vuln.identifiers ?? []) {
    appendUrl(id.url);
  }
  return refs.length > 0 ? refs : undefined;
}

// --- Remediation summaries keyed by the vuln id a fix targets ---

function buildRemediationMap(remediations: GitLabRemediation[]): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (const rem of remediations) {
    if (!rem.summary) continue;
    for (const fix of rem.fixes ?? []) {
      for (const key of [fix.id, fix.cve]) {
        if (key) {
          (result[key] ??= []).push(rem.summary);
        }
      }
    }
  }
  return result;
}

// --- Severity to impact ---

function gitlabSeverityToImpact(severity: string): number {
  return severityToImpact(severity.toLowerCase());
}

// --- Scan type to target type ---

function scanTypeToTargetType(scanType: string): TargetType {
  switch (scanType) {
    case 'dast':
      return TargetType.Application;
    case 'container_scanning':
      return TargetType.ContainerImage;
    default:
      return TargetType.Repository;
  }
}

// --- Scan type label ---

function scanTypeLabel(scanType: string): string {
  const labels: Record<string, string> = {
    sast: 'SAST',
    dast: 'DAST',
    dependency_scanning: 'Dependency Scanning',
    container_scanning: 'Container Scanning',
    secret_detection: 'Secret Detection',
    api_fuzzing: 'API Fuzzing',
  };
  return labels[scanType] ?? scanType.toUpperCase();
}

// --- NIST tag building ---

function buildNistTags(identifiers: GitLabIdentifier[]): string[] {
  const seen = new Set<string>();
  const controls: string[] = [];
  for (const id of identifiers) {
    if (id.type === 'cwe' && id.value) {
      const cweNum = parseInt(id.value, 10);
      if (!isNaN(cweNum)) {
        const control = getCweNistControl(cweNum);
        if (control && !seen.has(control)) {
          seen.add(control);
          controls.push(control);
        }
      }
    }
  }
  if (controls.length > 0) {
    return controls;
  }
  return [...DEFAULT_STATIC_ANALYSIS_NIST_TAGS];
}

// --- Collect identifier tags ---

function collectIdentifierTags(identifiers: GitLabIdentifier[]): Record<string, string[]> {
  const result: Record<string, string[]> = {};
  for (const id of identifiers) {
    if (id.type && id.value) {
      const key = id.type.toLowerCase();
      if (!result[key]) {
        result[key] = [];
      }
      result[key].push(id.value);
    }
  }
  return result;
}

// --- Structured source location (machine-addressable file locus) ---

// Promotes a finding's file locus into requirement.sourceLocation, distinct from
// the codeDesc freetext. ref is the source file path; line is the start line,
// falling back to end_line only when start_line is absent. Returns undefined when
// the location carries no file (e.g. DAST URL findings) so the field is omitted.
function buildSourceLocation(location?: GitLabLocation): SourceLocation | undefined {
  if (!location?.file) return undefined;
  const sourceLocation: SourceLocation = {ref: location.file};
  const line = location.start_line ?? location.end_line;
  if (line != null) {
    sourceLocation.line = line;
  }
  return sourceLocation;
}

// --- Build code description by scan type ---

function buildCodeDesc(scanType: string, location?: GitLabLocation): string {
  if (!location) return '';

  switch (scanType) {
    case 'sast':
    case 'secret_detection': {
      const parts: string[] = [];
      if (location.file) {
        parts.push(`File: ${location.file}`);
      }
      if (location.start_line != null) {
        const line = location.end_line != null && location.end_line !== location.start_line
          ? `${location.start_line}-${location.end_line}`
          : `${location.start_line}`;
        parts.push(`Line: ${line}`);
      }
      if (location.class) {
        parts.push(`Class: ${location.class}`);
      }
      if (location.method) {
        parts.push(`Method: ${location.method}`);
      }
      return parts.join(' | ');
    }
    case 'dast': {
      const parts: string[] = [];
      if (location.hostname) {
        const url = location.path ? `${location.hostname}${location.path}` : location.hostname;
        parts.push(`URL: ${url}`);
      }
      if (location.method) {
        parts.push(`Method: ${location.method}`);
      }
      if (location.param) {
        parts.push(`Param: ${location.param}`);
      }
      return parts.join(' | ');
    }
    case 'dependency_scanning': {
      const parts: string[] = [];
      if (location.file) {
        parts.push(`File: ${location.file}`);
      }
      if (location.dependency?.package?.name) {
        const pkg = location.dependency.version
          ? `${location.dependency.package.name}@${location.dependency.version}`
          : location.dependency.package.name;
        parts.push(`Package: ${pkg}`);
      }
      return parts.join(' | ');
    }
    case 'container_scanning': {
      const parts: string[] = [];
      if (location.image) {
        parts.push(`Image: ${location.image}`);
      }
      if (location.dependency?.package?.name) {
        const pkg = location.dependency.version
          ? `${location.dependency.package.name}@${location.dependency.version}`
          : location.dependency.package.name;
        parts.push(`Package: ${pkg}`);
      }
      return parts.join(' | ');
    }
    default:
      return `Location: ${JSON.stringify(location)}`;
  }
}

/** What the report's scan says about the run, with the reader's defaults. Mirrors Go. */
interface ScanMeta {
  scanType: string;
  scannerName: string;
  scannerVersion: string | undefined;
  startTime: string | undefined;
}

function readScanMeta(scan: GitLabScan | undefined): ScanMeta {
  return {
    scanType: scan?.type ?? 'sast',
    scannerName: scan?.scanner?.name ?? 'GitLab Security Scanner',
    scannerVersion: scan?.scanner?.version,
    startTime: scan?.start_time,
  };
}

/** The requirement one GitLab vulnerability becomes; raw is its record as read. */
function vulnRequirement(
  vuln: GitLabVulnerability,
  n: number,
  raw: unknown,
  meta: ScanMeta,
  remediations: string[],
  carriage: ReportCarriage,
): EvaluatedRequirement {
  const nistTags = buildNistTags(vuln.identifiers ?? []);
  const result: RequirementResult = {
    status: ResultStatus.Failed,
    codeDesc: buildCodeDesc(meta.scanType, vuln.location),
    startTime: (meta.startTime ? parseTimestamp(meta.startTime) : undefined) ?? new Date('0001-01-01T00:00:00Z'),
  };
  const record = buildJsonRawSourceRecord(raw, `/vulnerabilities/${n}`, 'indented');
  if (record) result.rawSourceRecord = record;

  const req: EvaluatedRequirement = {
    id: vuln.id,
    title: vuln.name ?? vuln.id,
    impact: gitlabSeverityToImpact(vuln.severity ?? 'Unknown'),
    results: [result],
    tags: vulnTags(vuln, nistTags),
    // The default description stays empty, not vuln.name: the source carried none.
    descriptions: ensureDefaultDescription(vulnDescriptions(vuln, remediations)),
    verificationMethod: VerificationMethodEnum.Automated,
  };
  const refs = buildRefs(vuln);
  if (refs) req.refs = refs;
  const controlType = deriveControlTypeFromTags(nistTags);
  if (controlType !== undefined) req.controlType = controlType;
  const sourceLocation = buildSourceLocation(vuln.location);
  if (sourceLocation) req.sourceLocation = sourceLocation;
  const affectedPackages = carriage.affectedPackages(vuln.location);
  if (affectedPackages) req.affectedPackages = affectedPackages;
  const cvss = cvssFromVectors(vuln.cvss_vectors, cveIdentifier(vuln.identifiers ?? []));
  if (cvss) req.cvss = cvss;
  return req;
}

/**
 * Each cvss_vectors entry, in GitLab's order, as a CVSS entry scored from its
 * vector. source is the CVE the score belongs to, never the vendor; HDF has no
 * field for who issued a score yet.
 */
export function cvssFromVectors(vectors: GitLabCvssVector[] | undefined, cve: string): Cvss[] | undefined {
  const out: Cvss[] = [];
  for (const v of vectors ?? []) {
    if (!v.vector) continue;
    out.push(buildCvss({version: cvssVersionFromVector(v.vector), baseVector: v.vector, source: cve}));
  }
  return out.length > 0 ? out : undefined;
}

function cveIdentifier(identifiers: GitLabIdentifier[]): string {
  return identifiers.find((id) => id.type?.toLowerCase() === 'cve' && id.value)?.value ?? '';
}

function vulnTags(vuln: GitLabVulnerability, nistTags: string[]): Record<string, unknown> {
  const extras: Record<string, unknown> = {};
  for (const [key, values] of Object.entries(collectIdentifierTags(vuln.identifiers ?? []))) {
    extras[key] = values;
  }
  const tags = buildNistCciTags(nistTags, nistToCci(nistTags), Object.keys(extras).length > 0 ? extras : undefined);
  markUnratedSeverity(tags, vuln.severity);
  return tags;
}

/** The description, the solution as fix, and each distinct remediation summary. */
function vulnDescriptions(vuln: GitLabVulnerability, remediations: string[]): Array<{label: string; data: string}> {
  const descriptions: Array<{label: string; data: string}> = [];
  if (vuln.description) descriptions.push({label: 'default', data: vuln.description});
  if (vuln.solution) descriptions.push({label: 'fix', data: vuln.solution});
  for (const summary of new Set(remediations)) descriptions.push({label: 'remediation', data: summary});
  return descriptions;
}

function noFindings(meta: ScanMeta, label: string): EvaluatedRequirement {
  return buildNoFindingsRequirement(
    'gitlab-no-findings',
    `GitLab ${label} scan via ${meta.scannerName} reported zero findings.`,
    (meta.startTime ? parseTimestamp(meta.startTime) : undefined) ?? new Date(),
  );
}

/** The scan's end time, when it names one that parses. Mirrors Go. */
function scanEndTime(scan: GitLabScan | undefined): Date | null {
  return scan?.end_time ? parseTimestamp(scan.end_time) : null;
}

// --- Main converter ---

/** The reader's choices. */
export interface Options {
  /** Keep a carried requirement's overrides, otherwise dropped (ADR-0027 §5). */
  trustReportOverrides?: boolean;
}

export async function convertGitlabToHdf(input: string, converterVersion = '1.0.0', options: Options = {}): Promise<string> {
  validateInputSize(input, 'gitlab');
  const resultsChecksum: Checksum = await inputChecksum(input);

  const report = parseJSON<GitLabReport>(input);

  const meta = readScanMeta(report.scan);

  const remediationMap = buildRemediationMap(report.remediations ?? []);

  const vulns = report.vulnerabilities ?? [];
  const {items: limitedVulns, truncated} = limitArray(vulns);
  /* v8 ignore next -- truncation only triggers with >100K items */
  if (truncated) {
    // eslint-disable-next-line no-console
    console.warn(`WARNING: Input truncated at ${limitedVulns.length} vulnerabilities (original: ${vulns.length})`);
  }

  const carriage = new ReportCarriage(report.scan, report.dependency_files);
  const requirements: EvaluatedRequirement[] = [];
  const plan = new CarriagePlan();
  const dropped = new DroppedOverrides();

  // Number tokens kept as written, so the record matches Go's byte for byte.
  const preserved = asRecordList((parseJSONPreservingNumbers(input) as {vulnerabilities?: unknown} | null)?.vulnerabilities);
  for (const [n, vuln] of limitedVulns.entries()) {
    const carried = carriedRequirement(vuln.id, vuln.details);
    if (!plan.converts(vuln.details, vuln.identifiers, carried)) continue;
    if (carried) {
      requirements.push(options.trustReportOverrides ? carried.req : dropped.from(carried.req));
      continue;
    }
    requirements.push(vulnRequirement(vuln, n, preserved[n], meta, remediationMap[vuln.id] ?? [], carriage));
  }

  const label = scanTypeLabel(meta.scanType);
  if (requirements.length === 0) requirements.push(noFindings(meta, label));

  const baselineTitle = `GitLab ${label} Security Scan`;

  let summary = `Scanner: ${meta.scannerName}`;
  if (meta.scannerVersion) summary += ` v${meta.scannerVersion}`;
  const baseline: EvaluatedBaseline = createMinimalBaseline('GitLab Security Scan', requirements, {
    resultsChecksum,
    title: baselineTitle,
    summary,
  }) as EvaluatedBaseline;

  const tool: Tool = {
    name: meta.scannerName,
  };
  if (meta.scannerVersion) {
    tool.version = meta.scannerVersion;
  }

  dropped.warn();
  const components: Component[] = imageComponents(meta.scanType, limitedVulns.map((v) => v.location));
  if (components.length === 0) components.push({name: meta.scannerName, type: scanTypeToTargetType(meta.scanType)});

  const hdf: HDFResults = {
    baselines: [baseline],
    components,
    generator: {
      name: 'gitlab-to-hdf',
      version: converterVersion,
    },
    tool,
  };

  const endTime = scanEndTime(report.scan);
  if (endTime) hdf.timestamp = endTime;

  const extensions = carriage.passthrough();
  if (extensions) {
    hdf.extensions = extensions;
  }

  return serializeHdf(hdf);
}

function asRecordList(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}
