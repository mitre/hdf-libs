/**
 * Prisma Cloud CSV to HDF converter.
 *
 * Prisma Cloud exports compliance scan results as CSV with one row per finding.
 * Findings are grouped by Hostname, producing one baseline per host.
 * Each finding maps to a single requirement with a single failed result.
 */

import { parseCsv, severityToImpact } from '@mitre/hdf-utilities';
import {
  nistToCci,
  DEFAULT_STATIC_ANALYSIS_NIST_TAGS,
} from '@mitre/hdf-mappings';
import { buildAffectedPackage, buildNoFindingsRequirement, deriveControlTypeFromTags, inputChecksum, buildNistCciTags, limitArrayWithWarning, markUnratedSeverity, DEFAULT_REMEDIATION_NIST_TAGS, validateInputSize, buildHdfResults } from '../../../shared/typescript/converterutil.js';
import { buildCvss, cvssVersionFromString } from '../../../shared/typescript/cvss.js';
import { Ecosystem } from '@mitre/hdf-schema';
import type {
  HDFResults,
  EvaluatedBaseline,
  EvaluatedRequirement,
  Checksum,
  Cvss,
  Description,
  Reference,
} from '@mitre/hdf-schema';
import {
  ResultStatus,
  TargetType,
  VerificationMethodEnum,
  createMinimalBaseline,
  createRequirement,
  createResult,
} from '@mitre/hdf-schema';
import { referenceFor } from '../../../shared/typescript/reference.js';


/** Required CSV columns that must be present */
const REQUIRED_COLUMNS = ['Hostname', 'Compliance ID', 'Severity', 'Type', 'Description'];

/**
 * A single row from the Prisma Cloud CSV export.
 */
interface PrismaRecord {
  Hostname: string;
  Distro: string;
  'CVE ID': string;
  'Compliance ID': string;
  Type: string;
  Severity: string;
  Packages: string;
  /** Some Prisma exports include a separate Source Package column;
   *  optional because older exports collapse it into `Packages`. */
  'Source Package'?: string;
  /** Concrete vulnerable version of the affected package. */
  'Package Version'?: string;
  Description: string;
  Cause: string;
  'Fix Status': string;
  Published: string;
  'Vulnerability Link': string;
  /** Base score column (numeric, no vector). Config rows carry "0.00". */
  CVSS?: string;
}

/**
 * Prisma uses non-standard severity names: "important" and "moderate"
 * in addition to the standard critical/high/medium/low.
 */
const PRISMA_SEVERITY_ALIASES: Record<string, number> = {
  important: 0.9,
  moderate: 0.5,
};

function getImpact(severity: string): number {
  return PRISMA_SEVERITY_ALIASES[severity.toLowerCase()] ?? severityToImpact(severity);
}

/**
 * Returns NIST tags based on whether the finding has a CVE.
 * CVE findings get remediation tags; non-CVE compliance findings get static analysis tags.
 */
function getNistTags(cveID: string): string[] {
  if (cveID) {
    return DEFAULT_REMEDIATION_NIST_TAGS;
  }
  return DEFAULT_STATIC_ANALYSIS_NIST_TAGS;
}

/**
 * Constructs the requirement ID following the heimdall2 pattern:
 * - CVE findings: "{ComplianceID}-{CVEID}"
 * - Non-CVE compliance: "{ComplianceID}-{Distro}-{Severity}"
 */
function makeRequirementID(rec: PrismaRecord): string {
  if (rec['CVE ID']) {
    return `${rec['Compliance ID']}-${rec['CVE ID']}`;
  }
  return `${rec['Compliance ID']}-${rec.Distro}-${rec.Severity}`;
}

/**
 * Builds the code description following the heimdall2 pattern.
 */
function makeCodeDesc(rec: PrismaRecord): string {
  let result = '';
  if (rec.Type === 'image') {
    if (rec.Packages !== '') {
      result += `Version check of package: ${rec.Packages}`;
    }
  } else if (rec.Type === 'linux') {
    if (rec.Distro !== '') {
      result += `Configuration check for ${rec.Distro}`;
    }
  } else {
    result += `${rec.Type} check for ${rec.Hostname}`;
  }
  if (rec.Description) {
    result += `\n\n${rec.Description}`;
  }
  return result;
}

/**
 * Builds the result message from Fix Status and Cause fields.
 */
function makeMessage(rec: PrismaRecord): string {
  const hasFixStatus = rec['Fix Status'] !== '';
  const hasCause = rec.Cause !== '';

  if (hasFixStatus && hasCause) {
    return `Fix Status: ${rec['Fix Status']}\n\n${rec.Cause}`;
  } else if (hasFixStatus) {
    return `Fix Status: ${rec['Fix Status']}`;
  } else if (hasCause) {
    return `Cause: ${rec.Cause}`;
  }
  return 'Unknown';
}

/**
 * Builds the requirement title following the heimdall2 pattern.
 */
function makeTitle(rec: PrismaRecord): string {
  return `${rec.Hostname}-${rec.Distro}-${rec.Type}`;
}

/**
 * Renders the parsed CSV finding as the indented JSON blob carried in the
 * requirement's code field (the CODE tab), so per-row source fields survive
 * the conversion (heimdall2 sets code = JSON.stringify(row)). Fixed field-order
 * projection keyed by CSV header name — byte-identical to the Go twin's
 * json.Encoder(SetEscapeHTML(false) + 2-space indent).
 */
function rawFindingCode(rec: PrismaRecord): string {
  const projection = {
    Hostname: rec.Hostname ?? '',
    Distro: rec.Distro ?? '',
    'CVE ID': rec['CVE ID'] ?? '',
    'Compliance ID': rec['Compliance ID'] ?? '',
    Type: rec.Type ?? '',
    Severity: rec.Severity ?? '',
    Packages: rec.Packages ?? '',
    'Source Package': rec['Source Package'] ?? '',
    'Package Version': rec['Package Version'] ?? '',
    CVSS: rec.CVSS ?? '',
    'Fix Status': rec['Fix Status'] ?? '',
    Description: rec.Description ?? '',
    Cause: rec.Cause ?? '',
    Published: rec.Published ?? '',
    'Vulnerability Link': rec['Vulnerability Link'] ?? '',
  };
  return JSON.stringify(projection, null, 2);
}

/**
 * Builds a single EvaluatedRequirement from a Prisma record.
 */
function buildRequirement(rec: PrismaRecord, scanTime: Date): EvaluatedRequirement {
  const id = makeRequirementID(rec);
  const title = makeTitle(rec);
  const codeDesc = makeCodeDesc(rec);
  const message = makeMessage(rec);

  const nist = getNistTags(rec['CVE ID']);
  const cciTags = nistToCci(nist);

  const extras: Record<string, unknown> = {};
  if (rec['CVE ID']) {
    extras['cve'] = [rec['CVE ID']];
  }

  const tags = buildNistCciTags(nist, cciTags, Object.keys(extras).length > 0 ? extras : undefined);
  markUnratedSeverity(tags, rec.Severity);

  const descriptions: Description[] = [
    { label: 'default', data: rec.Description },
  ];

  const results = [
    createResult(ResultStatus.Failed, message, {
      codeDesc,
      startTime: scanTime,
    }),
  ];

  const req = createRequirement(
    id,
    title,
    descriptions,
    getImpact(rec.Severity),
    results,
    { tags },
  );
  const controlType = deriveControlTypeFromTags(nist);
  if (controlType !== undefined) {
    req.controlType = controlType;
  }
  req.verificationMethod = VerificationMethodEnum.Automated;
  req.code = rawFindingCode(rec);

  const cvss = buildCvssEntries(rec);
  if (cvss) {
    (req as EvaluatedRequirement).cvss = cvss;
  }

  if (rec['CVE ID']) {
    const pkg = buildAffectedPackageFromRecord(rec);
    if (pkg) {
      (req as EvaluatedRequirement).affectedPackages = [pkg];
    }
  }

  const refs = buildRefs(rec);
  if (refs) {
    (req as EvaluatedRequirement).refs = refs;
  }
  return req as EvaluatedRequirement;
}

/**
 * Maps the "Vulnerability Link" CSV column to a single external Reference URL.
 * Returns undefined when the column is blank.
 */
function buildRefs(rec: PrismaRecord): Reference[] | undefined {
  const url = rec['Vulnerability Link']?.trim();
  if (!url) return undefined;
  return [referenceFor(url)];
}

/**
 * Maps the CSV CVSS column to a structured cvss[] entry. Prisma emits a bare
 * base score with no vector, so version defaults to 3.1 via the shared helper.
 * Config rows carry "0.00" (or blank); only a positive score yields an entry,
 * and the source is the associated CVE when present.
 */
function buildCvssEntries(rec: PrismaRecord): Cvss[] | undefined {
  const score = parseCvssScore(rec.CVSS);
  if (score === undefined) return undefined;
  return [buildCvss({
    version: cvssVersionFromString(undefined),
    baseScore: score,
    source: rec['CVE ID'] || undefined,
  })];
}

/**
 * Parses the CVSS column, returning undefined for blank, non-numeric, or
 * non-positive scores (the placeholder value on config rows).
 */
function parseCvssScore(field: string | undefined): number | undefined {
  const s = field?.trim();
  if (!s) return undefined;
  const v = Number.parseFloat(s);
  if (!Number.isFinite(v) || v <= 0) return undefined;
  return v;
}

/**
 * Distro slugs in Prisma look like `redhat-RHEL7`, `debian-buster`,
 * `alpine-3.14`, `ubuntu-20.04`. Only the leading vendor segment is
 * mapped — unknown vendors fall back to `generic` rather than guessing.
 */
function ecosystemFromDistro(distro: string | undefined): Ecosystem {
  if (!distro) return Ecosystem.Generic;
  const head = distro.split('-')[0]?.toLowerCase();
  switch (head) {
    case 'redhat':
    case 'rhel':
    case 'centos':
    case 'rocky':
    case 'alma':
    case 'fedora':
    case 'amazon':
    case 'amazonlinux':
    case 'suse':
    case 'sles':
    case 'opensuse':
      return Ecosystem.RPM;
    case 'debian':
    case 'ubuntu':
      return Ecosystem.Deb;
    default:
      return Ecosystem.Generic;
  }
}

const FIX_VERSION_PATTERN = /fixed in\s+([^\s,;]+)/i;

function buildAffectedPackageFromRecord(rec: PrismaRecord): ReturnType<typeof buildAffectedPackage> {
  const name = rec['Source Package'] || rec.Packages;
  const version = rec['Package Version'];
  if (!name || !version) return undefined;
  const fixMatch = rec['Fix Status'] ? FIX_VERSION_PATTERN.exec(rec['Fix Status']) : null;
  return buildAffectedPackage({
    name,
    version,
    ecosystem: ecosystemFromDistro(rec.Distro),
    fixedInVersion: fixMatch ? fixMatch[1] : undefined,
  });
}

/**
 * Groups records by hostname, preserving insertion order.
 */
function groupByHostname(records: PrismaRecord[]): Map<string, PrismaRecord[]> {
  const groups = new Map<string, PrismaRecord[]>();
  for (const rec of records) {
    const existing = groups.get(rec.Hostname);
    if (existing) {
      existing.push(rec);
    } else {
      groups.set(rec.Hostname, [rec]);
    }
  }
  return groups;
}

/**
 * Builds an HDF baseline from all records for a single host.
 */
function buildBaseline(
  hostname: string,
  records: PrismaRecord[],
  resultsChecksum: Checksum,
  scanTime: Date,
): EvaluatedBaseline {
  const limitedRecords = limitArrayWithWarning(records, 'finding');

  const requirements = limitedRecords.map(rec => buildRequirement(rec, scanTime));

  const title = `Prisma Cloud Scan (${hostname})`;

  return createMinimalBaseline(
    'Prisma Cloud Scan',
    requirements,
    {
      resultsChecksum,
      title,
    },
  ) as EvaluatedBaseline;
}

/**
 * Converts Prisma Cloud CSV compliance scan output to HDF format.
 * Records are grouped by hostname, producing one baseline per host.
 *
 * @param input - Prisma Cloud CSV string
 * @returns HDF JSON string
 */
export async function convertPrismaToHdf(input: string, converterVersion = '1.0.0'): Promise<string> {
  if (!input || input.trim().length === 0) {
    throw new Error('prisma: empty input');
  }
  validateInputSize(input, 'prisma');

  // Validate required columns are present in the CSV header before any
  // data-row parsing so a headers-only Prisma export is still accepted.
  const headerLine = input.split(/\r?\n/, 1)[0] ?? '';
  const headers = headerLine.split(',').map(h => h.trim());
  for (const col of REQUIRED_COLUMNS) {
    if (!headers.includes(col)) {
      throw new Error(`prisma: missing required CSV column "${col}"`);
    }
  }

  const records = parseCsv<PrismaRecord>(input);
  const resultsChecksum = await inputChecksum(input);
  // Prisma Cloud CSV exports carry no scan-level timestamp (the `Published`
  // column is a per-finding CVE publish date), so use conversion time for
  // every result, the doc timestamp, and any no-findings placeholder.
  const scanTime = new Date();
  const baselines: EvaluatedBaseline[] = [];
  const components: HDFResults['components'] = [];

  if (records.length === 0) {
    baselines.push(createMinimalBaseline(
      'Prisma Cloud Scan',
      [buildNoFindingsRequirement(
        'prisma-no-findings',
        'Prisma Cloud scanned the workload and reported zero vulnerable components.',
        scanTime,
      )],
      {
        resultsChecksum,
        title: 'Prisma Cloud Scan',
      },
    ) as EvaluatedBaseline);
  } else {
    const hostGroups = groupByHostname(records);
    for (const [hostname, hostRecords] of hostGroups) {
      baselines.push(buildBaseline(hostname, hostRecords, resultsChecksum, scanTime));
      components.push({ name: hostname, type: TargetType.Host });
    }
  }

  return buildHdfResults({
    generatorName: 'prisma-to-hdf',
    converterVersion,
    toolName: 'Prisma Cloud',
    baselines,
    components,
    timestamp: scanTime,
  });
}
