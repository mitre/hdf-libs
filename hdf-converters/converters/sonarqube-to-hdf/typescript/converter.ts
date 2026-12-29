import { parseJSON, parseTimestamp, severityToImpactWithAliases, stripHtml } from '@mitre/hdf-utilities';
import {
  nistToCci,
  getOwaspNistControl,
} from '@mitre/hdf-mappings';
import { buildNoFindingsRequirement, deriveControlTypeFromTags, inputChecksum, limitArray, mapCWEToNIST, extractCWEIDs, validateInputSize, buildHdfResults } from '../../../shared/typescript/converterutil.js';
import type {
  EvaluatedBaseline,
  EvaluatedRequirement,
  RequirementResult,
  Checksum,
} from '@mitre/hdf-schema';
import {
  TargetType,
  ResultStatus,
  VerificationMethodEnum,
  createMinimalBaseline,
  createRequirement,
  createDescription,
  createResult,
} from '@mitre/hdf-schema';

/**
 * SonarQube /api/issues/search response structure
 */
interface SonarQubeIssuesResponse {
  total: number;
  p: number;
  ps: number;
  paging: {
    pageIndex: number;
    pageSize: number;
    total: number;
  };
  issues: SonarQubeIssue[];
  components?: SonarQubeComponent[];
  rules?: SonarQubeRule[];
  // Populated by the fetcher from /api/server/version, so it travels with the
  // data and lands on tool.version.
  serverVersion?: string;
}

type MqrSeverity = 'BLOCKER' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

/**
 * One MQR software-quality severity. SonarQube rates an issue independently per
 * quality, and in MQR mode treats these — not the deprecated top-level
 * `severity` — as authoritative.
 */
interface SonarQubeImpact {
  softwareQuality: 'SECURITY' | 'RELIABILITY' | 'MAINTAINABILITY';
  severity: MqrSeverity;
}

interface SonarQubeIssue {
  key: string;
  rule: string;
  severity: 'BLOCKER' | 'CRITICAL' | 'MAJOR' | 'MINOR' | 'INFO';
  component: string;
  project: string;
  line?: number;
  hash?: string;
  textRange?: {
    startLine: number;
    endLine: number;
    startOffset: number;
    endOffset: number;
  };
  flows?: SonarQubeFlow[];
  quickFixAvailable?: boolean;
  status: 'OPEN' | 'CONFIRMED' | 'REOPENED' | 'RESOLVED' | 'CLOSED';
  message: string;
  effort?: string;
  debt?: string;
  author?: string;
  tags?: string[];
  impacts?: SonarQubeImpact[];
  cleanCodeAttribute?: string;
  cleanCodeAttributeCategory?: string;
  creationDate: string;
  updateDate: string;
  type: 'CODE_SMELL' | 'BUG' | 'VULNERABILITY' | 'SECURITY_HOTSPOT';
}

interface SonarQubeFlow {
  locations: SonarQubeLocation[];
}

interface SonarQubeLocation {
  component: string;
  textRange?: {
    startLine: number;
    endLine: number;
  };
  msg?: string;
}

interface SonarQubeComponent {
  key: string;
  enabled?: boolean;
  qualifier?: string;
  name?: string;
  longName?: string;
  path?: string;
}

/**
 * A section of a SonarQube rule description.
 * SonarQube 26+ returns rule descriptions as structured sections
 * instead of monolithic htmlDesc/mdDesc fields.
 */
interface SonarQubeDescriptionSection {
  key: string;
  content: string;
}

interface SonarQubeRule {
  key: string;
  name: string;
  status?: string;
  lang?: string;
  langName?: string;
  htmlDesc?: string;
  mdDesc?: string;
  severity?: string;
  type?: string;
  tags?: string[];
  sysTags?: string[];
  scope?: string;
  descriptionSections?: SonarQubeDescriptionSection[];
}

/**
 * Deprecated legacy severity aliases to impact scores.
 * Canonical reference: heimdall2 sonarqube-mapper.ts IMPACT_MAPPING.
 * Note: SonarQube "CRITICAL" maps to 0.7, not the standard 1.0; INFO resolves
 * to 0.0 via the shared standard map.
 */
const SONARQUBE_ALIASES: Record<string, number> = {
  blocker: 1.0,
  critical: 0.7,
  major: 0.5,
  minor: 0.3,
};

/**
 * The one MQR severity the standard map lacks; HIGH/MEDIUM/LOW/INFO already
 * resolve to 0.7/0.5/0.3/0.0 via severityToImpactWithAliases.
 */
const MQR_ALIASES: Record<string, number> = {
  blocker: 1.0,
};

/** MQR severities ordered weakest to strongest (lowercase keys; Go parity). */
const MQR_SEVERITY_RANK: Record<string, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  blocker: 4,
};

/**
 * Which severity axis drove a requirement's severity/impact. Emitted as the
 * severitySource tag so downstream gates can pin the meaning of severity.
 */
const SEVERITY_SOURCE_MQR = 'mqr';
const SEVERITY_SOURCE_LEGACY = 'legacy';

/**
 * Order by code unit, matching Go's sort.Strings (byte order). Not
 * localeCompare: locale-aware collation would order keys differently than the Go
 * converter and break output parity between the two implementations.
 */
const byCodeUnit = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Pick the authoritative severity axis for an issue. In MQR mode SonarQube
 * deprecates the top-level severity and the UI reports impacts[], so impacts[]
 * wins whenever present; pre-MQR servers fall back to the legacy field. An issue
 * is rated per software quality, so the worst rating governs — matching how the
 * SonarQube UI buckets it. The legacy→MQR relationship is per-rule, not a
 * constant offset, so the legacy value can never be relabelled after the fact.
 */
// The parameter is structural (plain strings) rather than the wire-model
// unions: the mapping is case-insensitive at runtime, so the boundary accepts
// any casing while SonarQubeIssue/SonarQubeImpact keep documenting the API.
export function selectSeverity(issue: { severity?: string; impacts?: { severity: string }[] }): {
  severity: string;
  source: string;
  impact: number;
} {
  const impacts = issue.impacts ?? [];
  if (impacts.length > 0) {
    // Lowercase rank lookup with a 0 fallback mirrors Go's map zero value.
    const rank = (s: string): number => MQR_SEVERITY_RANK[s.toLowerCase()] ?? 0;
    const worst = impacts.reduce((a, b) => (rank(b.severity) > rank(a.severity) ? b : a));
    return {
      severity: worst.severity,
      source: SEVERITY_SOURCE_MQR,
      impact: severityToImpactWithAliases(worst.severity, MQR_ALIASES, 0.5),
    };
  }
  return {
    severity: issue.severity ?? '',
    source: SEVERITY_SOURCE_LEGACY,
    impact: severityToImpactWithAliases(issue.severity, SONARQUBE_ALIASES, 0.5),
  };
}

/**
 * Default NIST tag for SonarQube findings without CWE mappings.
 * SA-11 (Developer Security Testing and Evaluation) applies to all issue types —
 * SonarQube is fundamentally a static analysis tool. Matches heimdall2.
 */
const DEFAULT_NIST_TAGS = ['SA-11'];

// SonarQube 26+ carries no owasp-* sysTags; the OWASP Top 10 category lives in
// the rule's description "resources" section. OWASP_TAG_PATTERN matches the
// legacy owasp-a<N> tag form (heimdall2-shaped inputs); OWASP_2017_PATTERN
// matches the modern description reference "Top 10 2017 - Category A<N>". Only
// the 2017 taxonomy is folded, because the shared owasp->NIST table is keyed on
// 2017 IDs (the 2021 renumbering would map wrong).
const OWASP_TAG_PATTERN = /owasp[-:]?a0*(\d{1,2})/gi;
const OWASP_2017_PATTERN = /top 10 2017[\s\S]{0,30}?category\s*a0*(\d{1,2})/gi;

/** Records a normalized OWASP-2017 category (A1..A10) when n is in range. */
function addOwaspId(set: Set<string>, n: string | undefined): void {
  if (n === undefined) {
    return;
  }
  const v = parseInt(n, 10);
  if (v >= 1 && v <= 10) {
    set.add(`A${v}`);
  }
}

/**
 * Combines CWE-derived and OWASP-derived NIST controls. The SA-11 default
 * applies only when neither source yields a mapping.
 */
function foldNistControls(cweIds: string[], owaspIds: string[]): string[] {
  const set = new Set<string>();
  for (const c of mapCWEToNIST(cweIds, [])) {
    set.add(c);
  }
  for (const id of owaspIds) {
    const ctrl = getOwaspNistControl(id);
    if (ctrl) {
      for (const c of ctrl.split('|')) {
        set.add(c);
      }
    }
  }
  if (set.size === 0) {
    return [...DEFAULT_NIST_TAGS];
  }
  return Array.from(set).sort();
}

/**
 * Convert SonarQube issues JSON to HDF format
 *
 * @param input - JSON string from SonarQube /api/issues/search endpoint
 * @returns HDF JSON string
 */
export async function convertSonarqubeToHdf(input: string, converterVersion = '1.0.0'): Promise<string> {
  validateInputSize(input, 'sonarqube');
  // Calculate checksum of source scan data
  const resultsChecksum: Checksum = await inputChecksum(input);

  // Parse SonarQube JSON
  const sonarData = parseJSON<SonarQubeIssuesResponse>(input);

  if (!sonarData || typeof sonarData !== 'object') {
    throw new Error('Invalid SonarQube structure: not a valid JSON object');
  }

  if (!Array.isArray(sonarData.issues)) {
    throw new Error('Invalid SonarQube structure: missing or invalid issues field');
  }

  // Create lookup maps for components and rules
  const componentMap = new Map<string, SonarQubeComponent>();
  if (sonarData.components) {
    for (const component of sonarData.components) {
      componentMap.set(component.key, component);
    }
  }

  const ruleMap = new Map<string, SonarQubeRule>();
  if (sonarData.rules) {
    for (const rule of sonarData.rules) {
      ruleMap.set(rule.key, rule);
    }
  }

  // Group issues by project (each project becomes a baseline)
  const { items: limitedIssues, truncated: truncatedIssues } = limitArray(sonarData.issues);
  /* v8 ignore next -- truncation only triggers with >100K items */
  if (truncatedIssues) {
    // eslint-disable-next-line no-console
    console.warn(`WARNING: Input truncated at ${limitedIssues.length} issue items (original: ${sonarData.issues.length})`);
  }
  const issuesByProject = new Map<string, SonarQubeIssue[]>();
  for (const issue of limitedIssues) {
    const projectKey = issue.project;
    if (!issuesByProject.has(projectKey)) {
      issuesByProject.set(projectKey, []);
    }
    issuesByProject.get(projectKey)!.push(issue);
  }

  // Convert each project to a baseline, project-key sorted to match the Go converter.
  const projectKeys = Array.from(issuesByProject.keys()).sort(byCodeUnit);
  const baselines: EvaluatedBaseline[] = [];
  for (const projectKey of projectKeys) {
    const baseline = convertProjectToBaseline(
      projectKey,
      issuesByProject.get(projectKey)!,
      componentMap,
      ruleMap,
      resultsChecksum
    );
    baselines.push(baseline);
  }

  // Build components from project keys
  let components = projectKeys.map(projectKey => ({
    type: TargetType.Application,
    name: projectKey,
  }));

  if (baselines.length === 0) {
    const targetName = deriveEmptyScanTarget(sonarData.components);
    baselines.push({
      name: targetName,
      title: `SonarQube Analysis for ${targetName}`,
      requirements: [buildNoFindingsRequirement(
        'sonarqube-no-findings',
        `SonarQube scanned ${targetName} and reported zero findings.`,
        new Date(),
      )],
      resultsChecksum,
    });
    components = [{ type: TargetType.Application, name: targetName }];
  }

  // Build HDF
  return buildHdfResults({
    generatorName: 'sonarqube-to-hdf',
    converterVersion,
    toolName: 'SonarQube',
    toolVersion: sonarData.serverVersion || undefined,
    baselines,
    components,
    timestamp: new Date(),
  });
}

function deriveEmptyScanTarget(components: SonarQubeComponent[] | undefined): string {
  if (components) {
    const project = components.find(c => c.qualifier === 'TRK');
    if (project) return project.key;
    if (components.length > 0) return components[0]!.key;
  }
  return 'the SonarQube project';
}

function convertProjectToBaseline(
  projectKey: string,
  issues: SonarQubeIssue[],
  componentMap: Map<string, SonarQubeComponent>,
  ruleMap: Map<string, SonarQubeRule>,
  resultsChecksum: Checksum
): EvaluatedBaseline {
  // Group issues by rule (each rule becomes a requirement)
  const issuesByRule = new Map<string, SonarQubeIssue[]>();
  for (const issue of issues) {
    const ruleKey = issue.rule;
    if (!issuesByRule.has(ruleKey)) {
      issuesByRule.set(ruleKey, []);
    }
    issuesByRule.get(ruleKey)!.push(issue);
  }

  // Convert each rule to a requirement, rule-key sorted to match the Go converter.
  const requirements: EvaluatedRequirement[] = [];
  for (const ruleKey of Array.from(issuesByRule.keys()).sort(byCodeUnit)) {
    const requirement = convertRuleToRequirement(
      ruleKey,
      issuesByRule.get(ruleKey)!,
      componentMap,
      ruleMap
    );
    requirements.push(requirement);
  }

  return createMinimalBaseline(projectKey, requirements, {
    title: `SonarQube Analysis for ${projectKey}`,
    resultsChecksum,
  });
}

function convertRuleToRequirement(
  ruleKey: string,
  issues: SonarQubeIssue[],
  componentMap: Map<string, SonarQubeComponent>,
  ruleMap: Map<string, SonarQubeRule>
): EvaluatedRequirement {
  const rule = ruleMap.get(ruleKey);

  // Extract rule name and description
  const title = rule?.name || ruleKey;
  const description = extractDescription(rule);

  // Severity is a property of the rule, so the first issue speaks for the group.
  const firstIssue = issues[0]!;
  const { severity, source: severitySource, impact } = selectSeverity(firstIssue);

  // Extract tags and mappings
  const { cweIds, owaspIds, allTags } = extractTags(rule, issues);
  const nistControls = foldNistControls(cweIds, owaspIds);
  const cciControls = nistToCci(nistControls);

  // Create results for each issue
  const results: RequirementResult[] = issues.map(issue =>
    createResultFromIssue(issue, componentMap)
  );

  // Get source location from first issue with a line number
  const issueWithLocation = issues.find(i => i.line !== undefined);
  const sourceLocation = issueWithLocation
    ? extractSourceLocation(issueWithLocation, componentMap)
    : undefined;

  const options: {
    sourceLocation?: { ref: string; line: number };
    tags: Record<string, unknown>;
  } = {
    tags: {
      severity: severity.toLowerCase(),
      severitySource,
      type: firstIssue.type.toLowerCase(),
      cwe: cweIds,
      owasp: owaspIds,
      nist: nistControls,
      cci: cciControls,
      // Per-issue metadata SonarQube carries on every mode. Omitted when empty so
      // the golden stays clean rather than pinning "".
      ...(firstIssue.effort ? { effort: firstIssue.effort } : {}),
      ...(firstIssue.debt ? { debt: firstIssue.debt } : {}),
      ...(firstIssue.author ? { author: firstIssue.author } : {}),
      // Auxiliary per-issue metadata that has no typed HDF home, namespaced under
      // the tool name per the convention (developer-guide.md, Auxiliary Tool
      // Metadata). Each is emitted only when the source issue carries it. flows
      // passes through as the raw parsed value so it round-trips byte-for-byte
      // with the Go twin (which keeps it as raw JSON).
      ...(firstIssue.hash ? { 'sonarqube/hash': firstIssue.hash } : {}),
      ...(firstIssue.key ? { 'sonarqube/key': firstIssue.key } : {}),
      ...(firstIssue.updateDate ? { 'sonarqube/update_date': firstIssue.updateDate } : {}),
      ...(firstIssue.flows && firstIssue.flows.length > 0
        ? { 'sonarqube/flows': firstIssue.flows }
        : {}),
      ...(firstIssue.quickFixAvailable !== undefined
        ? { 'sonarqube/quick_fix_available': firstIssue.quickFixAvailable }
        : {}),
      // Language is a property of the rule, not the issue.
      ...(rule?.lang ? { lang: rule.lang } : {}),
      ...(rule?.langName ? { langName: rule.langName } : {}),
      // Keep both axes available in MQR mode so consumers can select. In legacy
      // mode tags.severity already is the legacy axis, so repeating it adds nothing.
      ...(severitySource === SEVERITY_SOURCE_MQR
        ? {
            legacySeverity: firstIssue.severity.toLowerCase(),
            impacts: firstIssue.impacts,
            ...(firstIssue.cleanCodeAttribute
              ? { cleanCodeAttribute: firstIssue.cleanCodeAttribute }
              : {}),
            ...(firstIssue.cleanCodeAttributeCategory
              ? { cleanCodeAttributeCategory: firstIssue.cleanCodeAttributeCategory }
              : {}),
          }
        : {}),
      ...allTags,
    },
  };

  if (sourceLocation) {
    options.sourceLocation = sourceLocation;
  }

  const req = createRequirement(
    ruleKey,
    title,
    [createDescription('default', description)],
    impact,
    results,
    options
  ) as EvaluatedRequirement;

  const controlType = deriveControlTypeFromTags(nistControls);
  if (controlType !== undefined) {
    req.controlType = controlType;
  }
  req.verificationMethod = VerificationMethodEnum.Automated;

  return req;
}

function extractDescription(rule: SonarQubeRule | undefined): string {
  if (!rule) {
    return '';
  }

  // Prefer markdown description, fall back to HTML (stripped), then name
  if (rule.mdDesc) {
    return rule.mdDesc;
  }

  if (rule.htmlDesc) {
    // Strip HTML tags for plain text description
    return stripHtml(rule.htmlDesc);
  }

  // Fall back to descriptionSections (SonarQube 26+ format)
  if (rule.descriptionSections && rule.descriptionSections.length > 0) {
    // Prefer root_cause section (closest to the old monolithic description)
    const rootCause = rule.descriptionSections.find(s => s.key === 'root_cause');
    if (rootCause) {
      return stripHtml(rootCause.content);
    }
    // If no root_cause, concatenate all sections
    const parts = rule.descriptionSections
      .map(s => stripHtml(s.content))
      .filter(s => s.length > 0);
    if (parts.length > 0) {
      return parts.join('\n\n');
    }
  }

  return rule.name || '';
}

function extractTags(
  rule: SonarQubeRule | undefined,
  issues: SonarQubeIssue[]
): {
  cweIds: string[];
  owaspIds: string[];
  allTags: Record<string, string[]>;
} {
  const cweSet = new Set<string>();
  const owaspSet = new Set<string>();
  const allTagsMap = new Map<string, Set<string>>();

  // Extract from rule tags
  if (rule) {
    const ruleTags = [...(rule.tags || []), ...(rule.sysTags || [])];

    for (const tag of ruleTags) {
      const lowerTag = tag.toLowerCase();

      // Check for CWE tags
      if (lowerTag.startsWith('cwe-') || lowerTag.includes('cwe')) {
        for (const id of extractCWEIDs(tag)) {
          cweSet.add(`CWE-${id}`);
        }
      }

      // Check for legacy owasp-a<N> tags (heimdall2-shaped inputs)
      for (const m of tag.matchAll(OWASP_TAG_PATTERN)) {
        addOwaspId(owaspSet, m[1]);
      }

      // Collect other tags by category
      const parts = tag.split(':');
      if (parts.length === 2) {
        const [category, value] = parts;
        if (!allTagsMap.has(category!)) {
          allTagsMap.set(category!, new Set());
        }
        allTagsMap.get(category!)!.add(value!);
      }
    }
  }

  // Extract from issue tags
  for (const issue of issues) {
    if (issue.tags) {
      for (const tag of issue.tags) {
        const lowerTag = tag.toLowerCase();

        if (lowerTag.startsWith('cwe-')) {
          for (const id of extractCWEIDs(tag)) {
            cweSet.add(`CWE-${id}`);
          }
        }

        for (const m of tag.matchAll(OWASP_TAG_PATTERN)) {
          addOwaspId(owaspSet, m[1]);
        }
      }
    }
  }

  // Also parse CWE from rule description
  if (rule?.htmlDesc || rule?.mdDesc) {
    const desc = (rule.htmlDesc || '') + (rule.mdDesc || '');
    for (const id of extractCWEIDs(desc)) {
      cweSet.add(`CWE-${id}`);
    }
  }

  // Parse CWE from descriptionSections (SonarQube 26+ format)
  if (rule?.descriptionSections) {
    for (const section of rule.descriptionSections) {
      for (const id of extractCWEIDs(section.content)) {
        cweSet.add(`CWE-${id}`);
      }
    }
  }

  // Parse OWASP Top 10 2017 categories from rule descriptions (SonarQube 26+
  // exposes them only as reference text, not as sysTags).
  if (rule) {
    const texts = [rule.htmlDesc || '', rule.mdDesc || ''];
    for (const section of rule.descriptionSections ?? []) {
      texts.push(section.content);
    }
    for (const text of texts) {
      for (const m of text.matchAll(OWASP_2017_PATTERN)) {
        addOwaspId(owaspSet, m[1]);
      }
    }
  }

  const allTags: Record<string, string[]> = {};
  for (const [category, values] of allTagsMap) {
    allTags[category] = Array.from(values);
  }

  return {
    cweIds: Array.from(cweSet),
    owaspIds: Array.from(owaspSet).sort((a, b) => parseInt(a.slice(1), 10) - parseInt(b.slice(1), 10)),
    allTags,
  };
}

function createResultFromIssue(
  issue: SonarQubeIssue,
  componentMap: Map<string, SonarQubeComponent>
): RequirementResult {
  const status = issue.status === 'RESOLVED' || issue.status === 'CLOSED'
    ? ResultStatus.Passed
    : ResultStatus.Failed;

  const component = componentMap.get(issue.component);
  const componentPath = component?.path || component?.longName || issue.component;

  const lineInfo = issue.line ? ` LINE : ${issue.line}` : '';
  const codeDesc = `${componentPath}${lineInfo}`;

  const result = createResult(status, issue.message, {
    codeDesc,
    startTime: parseTimestamp(issue.creationDate) ?? new Date('0001-01-01T00:00:00Z'),
  });
  result.sourceLocation = issue.line ? { ref: componentPath, line: issue.line } : { ref: componentPath };
  return result;
}

function extractSourceLocation(
  issue: SonarQubeIssue,
  componentMap: Map<string, SonarQubeComponent>
): { ref: string; line: number } | undefined {
  if (!issue.line) {
    return undefined;
  }

  const component = componentMap.get(issue.component);
  const ref = component?.path || component?.key || issue.component;

  return { ref, line: issue.line };
}
