import { parseJSON, parseTimestamp } from '@mitre/hdf-utilities';
import {
  getScoutsuiteNistControl,
  nistToCci,
} from '@mitre/hdf-mappings';
import { inputChecksum, buildNistCciTags, deriveControlTypeFromTags, limitArrayWithWarning, validateInputSize, buildHdfResults, buildNoFindingsRequirement } from '../../../shared/typescript/converterutil.js';
import type {
  EvaluatedBaseline,
  EvaluatedRequirement,
  Checksum,
  Reference,
  SourceLocation,
} from '@mitre/hdf-schema';
import {
  ResultStatus,
  TargetType,
  VerificationMethodEnum,
  createMinimalBaseline,
  createRequirement,
  createResult,
  type Description,
} from '@mitre/hdf-schema';
import { referenceFor } from '../../../shared/typescript/reference.js';

/**
 * ScoutSuite JSON output structures
 */
interface ScoutSuiteReport {
  account_id: string;
  environment?: string;
  last_run: LastRun;
  partition?: string;
  provider_code?: string;
  provider_name: string;
  services: Record<string, ServiceData>;
}

interface LastRun {
  ruleset_about?: string;
  ruleset_name: string;
  time: string;
  version: string;
}

interface ServiceData {
  findings?: Record<string, ScoutSuiteFinding>;
  [key: string]: unknown;
}

interface ScoutSuiteFinding {
  checked_items: number;
  compliance?: ComplianceItem[] | null;
  description: string;
  flagged_items: number;
  id_suffix?: string;
  items: string[];
  level: string;
  path?: string;
  rationale: string;
  references?: string[] | null;
  remediation?: string | null;
  service?: string;
}

interface ComplianceItem {
  name: string;
  reference: string;
  version: string;
}

/**
 * Renders a finding's compliance references as readable
 * "<name> <reference> (v<version>)" strings, preserving source order.
 * Returns an empty array when compliance is empty, absent, or null.
 */
function complianceStrings(compliance?: ComplianceItem[] | null): string[] {
  if (!compliance || compliance.length === 0) {
    return [];
  }
  return compliance.map((c) => `${c.name} ${c.reference} (v${c.version})`);
}

/**
 * Maps ScoutSuite level strings to HDF impact values.
 */
function getImpact(level: string): number {
  switch (level.toLowerCase()) {
    case 'danger':
      return 0.7;
    case 'warning':
      return 0.5;
    default:
      return 0.3;
  }
}

/**
 * Determines the HDF result status based on checked and flagged item counts.
 */
function getStatus(checkedItems: number, flaggedItems: number): ResultStatus {
  if (checkedItems === 0) {
    return ResultStatus.NotReviewed;
  }
  if (flaggedItems === 0) {
    return ResultStatus.Passed;
  }
  return ResultStatus.Failed;
}

/**
 * Builds the result message based on checked/flagged item counts.
 */
function getMessage(checkedItems: number, flaggedItems: number, items: string[]): string {
  if (checkedItems === 0) {
    return 'Skipped because no items were checked';
  }
  if (flaggedItems === 0) {
    return `0 flagged items out of ${checkedItems} checked items`;
  }
  let msg = `${flaggedItems} flagged items out of ${checkedItems} checked items`;
  if (items.length > 0) {
    msg += ':\n' + items.join('\n');
  }
  return msg;
}

/** Known ScoutSuite JS variable assignment prefixes. */
const SCOUTSUITE_JS_PREFIX = /^\s*(scoutsuite_results)\s*=\s*$/i;

/**
 * Strips the "scoutsuite_results = " JS variable prefix from input.
 * ScoutSuite outputs results as a JS file with this prefix on the first line.
 * Only strips prefixes matching known ScoutSuite patterns; unrecognized prefixes
 * are left intact so JSON parsing produces a descriptive error.
 */
function stripJSPrefix(input: string): string {
  const idx = input.indexOf('{');
  if (idx < 0) {
    return input;
  }
  if (idx === 0) {
    return input; // Already valid JSON
  }
  const prefix = input.substring(0, idx).trim();
  if (SCOUTSUITE_JS_PREFIX.test(prefix)) {
    return input.substring(idx);
  }
  // Unknown prefix — don't strip, let JSON parser report the error
  return input;
}

/**
 * Gets NIST controls for a ScoutSuite rule, splitting pipe-delimited values.
 */
function getNistControls(ruleID: string): string[] {
  const ctrl = getScoutsuiteNistControl(ruleID);
  if (!ctrl) {
    return ['SA-11', 'RA-5']; // fallback
  }
  return ctrl.split('|');
}

/**
 * Pairs a finding with the service that reported it, so two services reporting
 * the same rule key stay distinct. Mirrors Go's serviceFinding.
 */
interface ServiceFinding {
  service: string;
  ruleID: string;
  finding: ScoutSuiteFinding;
}

/**
 * Flattens every service's findings into one ordered list, services then rule
 * keys sorted for deterministic output. Each entry stands alone, so no finding
 * can be displaced by another service's.
 */
function collapseFindings(report: ScoutSuiteReport): ServiceFinding[] {
  const result: ServiceFinding[] = [];

  const serviceNames = Object.keys(report.services).sort();
  for (const serviceName of serviceNames) {
    const svcRaw = report.services[serviceName];
    if (!svcRaw) continue;

    // The service object may have properties beyond "findings" (filters, regions, etc.)
    // We only care about findings
    const svc = svcRaw as ServiceData;
    if (!svc.findings) continue;

    const ruleNames = Object.keys(svc.findings).sort();
    for (const ruleName of ruleNames) {
      const finding = svc.findings[ruleName];
      if (finding) {
        result.push({ service: serviceName, ruleID: ruleName, finding });
      }
    }
  }

  return result;
}

/**
 * Returns the HDF requirement ID for each finding. A rule key is the ID on its
 * own, which is what every ScoutSuite report produces: a key names one rule file,
 * whose path binds it to a single service. Should a key arrive under two services
 * anyway, both are qualified with their service so the IDs stay unique —
 * qualifying only on collision keeps ordinary output unchanged rather than
 * renaming every requirement for a case that does not occur. Mirrors Go's
 * assignRequirementIDs.
 */
function assignRequirementIDs(found: ServiceFinding[]): string[] {
  const occurrences = new Map<string, number>();
  for (const sf of found) {
    occurrences.set(sf.ruleID, (occurrences.get(sf.ruleID) ?? 0) + 1);
  }
  return found.map((sf) =>
    (occurrences.get(sf.ruleID) ?? 0) > 1 ? `${sf.service}:${sf.ruleID}` : sf.ruleID,
  );
}

/**
 * Builds a single EvaluatedRequirement from a ScoutSuite finding.
 */
function buildRequirement(
  id: string,
  ruleID: string,
  finding: ScoutSuiteFinding,
  startTime: string,
): EvaluatedRequirement {
  const nist = getNistControls(ruleID);
  const cciTags = nistToCci(nist);
  const tags = buildNistCciTags(nist, cciTags);

  // Carry compliance framework references (CIS benchmark, etc.) into tags.
  const compliance = complianceStrings(finding.compliance);
  if (compliance.length > 0) {
    tags.compliance = compliance;
  }

  const descriptions: Description[] = [
    { label: 'default', data: finding.rationale },
  ];
  if (finding.remediation) {
    descriptions.push({ label: 'fix', data: finding.remediation });
  }

  // Build external references (ScoutSuite carries a list of URL strings)
  const refs: Reference[] = [];
  for (const url of finding.references ?? []) {
    if (url) {
      refs.push(referenceFor(url));
    }
  }

  const status = getStatus(finding.checked_items, finding.flagged_items);
  const message = getMessage(finding.checked_items, finding.flagged_items, finding.items);

  const resultObj = createResult(status, message, {
    codeDesc: finding.description,
    startTime: (startTime ? parseTimestamp(startTime) : null) ?? new Date('0001-01-01T00:00:00Z'),
  });

  const req = createRequirement(
    id,
    finding.description,
    descriptions,
    getImpact(finding.level),
    [resultObj],
    { tags },
  ) as EvaluatedRequirement;

  const controlType = deriveControlTypeFromTags(nist);
  if (controlType !== undefined) {
    req.controlType = controlType;
  }
  req.verificationMethod = VerificationMethodEnum.Automated;

  if (refs.length > 0) {
    req.refs = refs;
  }

  // Promote the finding's cloud-resource locus into the structured, queryable
  // sourceLocation. ScoutSuite paths (e.g. "cloudtrail.regions.id.trails.id")
  // carry no line number, so line is omitted.
  if (finding.path) {
    const loc: SourceLocation = { ref: finding.path };
    req.sourceLocation = loc;
  }

  return req;
}

/**
 * Converts ScoutSuite output to HDF format.
 * Input may be a JS file with "scoutsuite_results = " prefix or pure JSON.
 *
 * @param input - ScoutSuite JS/JSON string
 * @returns HDF JSON string
 */
export async function convertScoutsuiteToHdf(input: string, converterVersion = '1.0.0'): Promise<string> {
  if (!input || input.trim().length === 0) {
    throw new Error('scoutsuite: empty input');
  }
  validateInputSize(input, 'scoutsuite');

  // Strip JS variable prefix if present
  const jsonStr = stripJSPrefix(input);

  const resultsChecksum: Checksum = await inputChecksum(jsonStr);

  const report = parseJSON<ScoutSuiteReport>(jsonStr);

  if (!report || typeof report !== 'object') {
    throw new Error('scoutsuite: invalid JSON');
  }

  // Collapse all service findings
  const findingPairs = collapseFindings(report);
  const limitedPairs = limitArrayWithWarning(findingPairs, 'finding');
  const ids = assignRequirementIDs(limitedPairs);

  const requirements: EvaluatedRequirement[] = limitedPairs.map((sf, i) =>
    buildRequirement(ids[i]!, sf.ruleID, sf.finding, report.last_run.time),
  );

  const targetName = `${report.last_run.ruleset_name} ruleset:${report.provider_name}:${report.account_id}`;

  if (requirements.length === 0) {
    requirements.push(buildNoFindingsRequirement(
      'scoutsuite-no-findings',
      `ScoutSuite scanned ${targetName} and reported zero findings.`,
      new Date(),
    ));
  }

  const title = `Scout Suite Report using ${report.last_run.ruleset_name} ruleset on ${report.provider_name} with account ${report.account_id}`;

  const baseline = createMinimalBaseline(
    'ScoutSuite Scan',
    requirements,
    {
      resultsChecksum,
      title,
      summary: report.last_run.ruleset_about,
    },
  ) as EvaluatedBaseline;

  return buildHdfResults({
    generatorName: 'scoutsuite-to-hdf',
    converterVersion,
    toolName: 'ScoutSuite',
    toolVersion: report.last_run.version,
    baselines: [baseline],
    components: [{
      name: targetName,
      type: TargetType.CloudAccount,
      labels: {
        account: report.account_id,
        provider: report.provider_code ?? report.provider_name,
      },
    }],
    timestamp: report.last_run.time ? (parseTimestamp(report.last_run.time) ?? new Date()) : new Date(),
  });
}
