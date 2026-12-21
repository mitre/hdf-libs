import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { convertSonarqubeToHdf, selectSeverity } from './converter.js';
import { runConverterContractTests } from '../../../shared/typescript/converter-contract.js';
import { expectValidResults } from '../../../test/helpers/expectValidHdf.js';
import { assertRequirementCount } from '../../../shared/typescript/anchor.js';
import type { HDFResults } from '@mitre/hdf-schema';

const __dirname = dirname(fileURLToPath(import.meta.url));

// countDistinctSonarqubeProjectRules walks the raw SonarQube document —
// deliberately NOT the converter's parser — and returns the number of distinct
// (project, rule) pairs across issues[]. The converter double-groups issues by
// project (baselines) then by rule (requirements), so the emission unit is one
// requirement per distinct (project, rule) pair; a plain issues count overshoots
// whenever two issues share both project and rule.
function countDistinctSonarqubeProjectRules(input: string): number {
  const doc = JSON.parse(input) as {
    issues?: Array<{ project?: string; rule?: string }>;
  };
  const distinct = new Set<string>();
  for (const i of doc.issues ?? []) {
    distinct.add(`${i.project ?? ''} ${i.rule ?? ''}`);
  }
  return distinct.size;
}

runConverterContractTests({
  converterName: 'sonarqube-to-hdf',
  convertFn: convertSonarqubeToHdf,
  minimalFixture: 'minimal.json',
});

// Ground-truth anchor (input-derived count; see shared/typescript/anchor.ts):
// one requirement per distinct (project, rule) pair, counted independently of
// the converter so a silent under-extraction fails even when Go/TS parity agrees.
describe('sonarqube-to-hdf ground-truth anchor', () => {
  it('emits one requirement per distinct (project, rule) pair', async () => {
    const input = readFileSync(join(__dirname, '../fixtures/input/mqr.json'), 'utf-8');
    assertRequirementCount(
      await convertSonarqubeToHdf(input),
      countDistinctSonarqubeProjectRules(input),
      'mqr.json: one requirement per distinct (project, rule) pair',
    );
  });
});

describe('SonarQube to HDF Converter', async () => {
  describe('convertSonarqubeToHdf', async () => {
    it('should convert minimal SonarQube issues to HDF', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      expect(result).toBeTruthy();

      const hdf: HDFResults = JSON.parse(result);
      expectValidResults(hdf);

      // Verify HDF structure
      expect(hdf.timestamp).toBeTruthy();
      expect(typeof hdf.timestamp === 'string' || hdf.timestamp instanceof Date).toBe(true);
      expect(hdf.baselines).toBeInstanceOf(Array);
      expect(hdf.baselines.length).toBeGreaterThan(0);
      expect(hdf.generator?.name).toBe('sonarqube-to-hdf');
      expect(hdf.generator?.version).toBe('1.0.0');
      expect(hdf.tool?.name).toBe('SonarQube');
      expect(hdf.tool?.version).toBeUndefined();
      expect(hdf.tool?.format).toBeUndefined();
    });

    it('falls back to a valid startTime when creationDate is unparseable', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8').replace(/2026-03-01T10:00:00\+0000/g, 'not-a-date');
      const hdf: HDFResults = JSON.parse(await convertSonarqubeToHdf(input));
      expectValidResults(hdf);
    });

    it('should create baselines per project', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      // Minimal fixture has 1 project
      expect(hdf.baselines.length).toBe(1);

      const baseline = hdf.baselines[0]!;
      expect(baseline.name).toBe('com.example:myproject');
      expect(baseline.requirements).toBeInstanceOf(Array);
    });

    it('should create requirements per rule', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // Minimal fixture has 2 rules
      expect(baseline.requirements.length).toBe(2);

      // Check rule IDs
      const ruleIds = baseline.requirements.map(r => r.id).sort();
      expect(ruleIds).toEqual(['java:S1144', 'java:S2259']);
    });

    it('should map severity to impact correctly', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // Find BLOCKER severity rule (java:S2259)
      const blockerRule = baseline.requirements.find(r => r.id === 'java:S2259');
      expect(blockerRule).toBeDefined();
      expect(blockerRule!.impact).toBe(1.0); // BLOCKER = 1.0

      // Find MAJOR severity rule (java:S1144)
      const majorRule = baseline.requirements.find(r => r.id === 'java:S1144');
      expect(majorRule).toBeDefined();
      expect(majorRule!.impact).toBe(0.5); // MAJOR = 0.5
    });

    it('should extract CWE tags from issues and rules', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // Find rule with CWE tag (java:S2259 has cwe-476)
      const ruleWithCwe = baseline.requirements.find(r => r.id === 'java:S2259');
      expect(ruleWithCwe).toBeDefined();
      expect(ruleWithCwe!.tags.cwe).toContain('CWE-476');
    });

    it('should map CWE to NIST controls', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // Find rule with CWE (java:S2259 has CWE-476)
      const ruleWithCwe = baseline.requirements.find(r => r.id === 'java:S2259');
      expect(ruleWithCwe).toBeDefined();
      expect(ruleWithCwe!.tags.nist).toBeDefined();
      expect(Array.isArray(ruleWithCwe!.tags.nist)).toBe(true);

      // CWE-476 should map to NIST controls
      if (Array.isArray(ruleWithCwe!.tags.nist) && (ruleWithCwe!.tags.nist as string[]).length > 0) {
        expect((ruleWithCwe!.tags.nist as string[]).length).toBeGreaterThan(0);
      }
    });

    it('should create results for each issue', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // Each requirement should have results
      for (const requirement of baseline.requirements) {
        expect(requirement.results).toBeInstanceOf(Array);
        expect(requirement.results.length).toBeGreaterThan(0);

        // Check result structure
        const firstResult = requirement.results[0]!;
        expect(firstResult.status).toBeDefined();
        expect(firstResult.codeDesc).toBeDefined();
        expect(firstResult.startTime).toBeDefined();
      }
    });

    it('should include component path in code description', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;
      const requirement = baseline.requirements[0]!;
      const result0 = requirement.results[0]!;

      // Should include file path
      expect(result0.codeDesc).toContain('src/main/java/com/example/');
      // Should include line number
      expect(result0.codeDesc).toMatch(/LINE : \d+/);
    });

    it('should include source location for issues with line numbers', async () => {
      const inputPath = join(__dirname, '../fixtures/input/minimal.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // At least one requirement should have sourceLocation
      const reqWithLocation = baseline.requirements.find(r => r.sourceLocation !== undefined);
      expect(reqWithLocation).toBeDefined();
      expect(reqWithLocation!.sourceLocation?.ref).toBeTruthy();
      expect(reqWithLocation!.sourceLocation?.line).toBeGreaterThan(0);
    });

    it('should throw error for missing issues field', async () => {
      await expect(convertSonarqubeToHdf('{"total": 0}')).rejects.toThrow('Invalid SonarQube structure: missing or invalid issues field');
    });

    it('should synthesize a passed placeholder for empty issues array', async () => {
      const inputPath = join(__dirname, '../fixtures/input/empty.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      expect(hdf.baselines).toHaveLength(1);
      const reqs = hdf.baselines[0]!.requirements;
      expect(reqs).toHaveLength(1);
      expect(reqs[0]!.id).toBe('sonarqube-no-findings');
      expect(reqs[0]!.results[0]!.status).toBe('passed');
      expect(reqs[0]!.results[0]!.codeDesc).toContain('SonarQube');
      expect(reqs[0]!.results[0]!.codeDesc).toContain('com.example:myproject');
      expect(reqs[0]!.results[0]!.codeDesc).toContain('zero findings');
    });

    it('should set default NIST tags for non-security issues', async () => {
      const input = JSON.stringify({
        total: 1,
        p: 1,
        ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [
          {
            key: 'test-key',
            rule: 'test:rule',
            severity: 'MAJOR',
            component: 'test:component',
            project: 'test:project',
            status: 'OPEN',
            message: 'Test message',
            creationDate: '2026-01-01T00:00:00+0000',
            updateDate: '2026-01-01T00:00:00+0000',
            type: 'CODE_SMELL',
          },
        ],
        components: [],
        rules: [],
      });

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;
      const requirement = baseline.requirements[0]!;

      // CODE_SMELL without CWE should get default SA-11
      expect(requirement.tags.nist).toEqual(['SA-11']);
    });

    // ---- SonarQube 26+ tests (descriptionSections format) ----

    it('should extract CWE IDs from descriptionSections (SQ 26 format)', async () => {
      const inputPath = join(__dirname, '../fixtures/input/sq26-with-sections.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // secrets:S6706 should have CWE-798 and CWE-259 from descriptionSections
      const secretsRule = baseline.requirements.find(r => r.id === 'secrets:S6706');
      expect(secretsRule).toBeDefined();
      expect(secretsRule!.tags.cwe).toContain('CWE-798');
      expect(secretsRule!.tags.cwe).toContain('CWE-259');

      // typescript:S7790 should have CWE-20 from descriptionSections
      const tsRule = baseline.requirements.find(r => r.id === 'typescript:S7790');
      expect(tsRule).toBeDefined();
      expect(tsRule!.tags.cwe).toContain('CWE-20');

      // Web rule should have no CWE IDs
      const webRule = baseline.requirements.find(r => r.id === 'Web:MouseEventWithoutKeyboardEquivalentCheck');
      expect(webRule).toBeDefined();
      expect((webRule!.tags.cwe as string[]).length).toBe(0);
    });

    it('should derive NIST controls from CWE in descriptionSections', async () => {
      const inputPath = join(__dirname, '../fixtures/input/sq26-with-sections.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // secrets:S6706 has CWE-798/259 → should have NIST from CWE mapping, not SA-11
      const secretsRule = baseline.requirements.find(r => r.id === 'secrets:S6706');
      expect(secretsRule).toBeDefined();
      expect(Array.isArray(secretsRule!.tags.nist)).toBe(true);
      expect((secretsRule!.tags.nist as string[]).length).toBeGreaterThan(0);

      // Web rule without CWE should get default SA-11
      const webRule = baseline.requirements.find(r => r.id === 'Web:MouseEventWithoutKeyboardEquivalentCheck');
      expect(webRule).toBeDefined();
      expect(webRule!.tags.nist).toContain('SA-11');
    });

    it('should fall back to descriptionSections for descriptions (SQ 26)', async () => {
      const inputPath = join(__dirname, '../fixtures/input/sq26-with-sections.json');
      const input = readFileSync(inputPath, 'utf-8');

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;

      // secrets:S6706 should get description from root_cause section
      const secretsRule = baseline.requirements.find(r => r.id === 'secrets:S6706');
      expect(secretsRule).toBeDefined();
      const desc = secretsRule!.descriptions[0]!.data;
      expect(desc).toContain('trust boundaries');
      expect(desc).not.toContain('<p>');
    });

    it('should set security NIST tags for vulnerability issues', async () => {
      const input = JSON.stringify({
        total: 1,
        p: 1,
        ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [
          {
            key: 'test-key',
            rule: 'test:rule',
            severity: 'CRITICAL',
            component: 'test:component',
            project: 'test:project',
            status: 'OPEN',
            message: 'Security issue',
            creationDate: '2026-01-01T00:00:00+0000',
            updateDate: '2026-01-01T00:00:00+0000',
            type: 'VULNERABILITY',
          },
        ],
        components: [],
        rules: [],
      });

      const result = await convertSonarqubeToHdf(input);
      const hdf: HDFResults = JSON.parse(result);

      const baseline = hdf.baselines[0]!;
      const requirement = baseline.requirements[0]!;

      // VULNERABILITY without CWE should get default SA-11
      expect(requirement.tags.nist).toEqual(['SA-11']);
    });
  });

  describe('edge cases: missing optional fields', () => {
    it('should handle issue with no rule in ruleMap (empty description)', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'unknown:rule', severity: 'MINOR',
          component: 'src/file.ts', project: 'proj',
          status: 'OPEN', message: 'msg', type: 'BUG',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      const req = hdf.baselines[0]!.requirements[0]!;
      expect(req.title).toBe('unknown:rule');
    });

    it('should handle rule with mdDesc', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'BLOCKER',
          component: 'src/file.ts', project: 'proj',
          status: 'RESOLVED', message: 'msg', type: 'VULNERABILITY',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
          tags: ['cwe-79'],
        }],
        rules: [{ key: 'r1', name: 'Rule 1', mdDesc: 'markdown description', tags: ['security'], sysTags: ['owasp-a1'] }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      expect(hdf.baselines[0]!.requirements[0]!.results[0]!.status).toBe('passed');
    });

    it('should handle rule with descriptionSections (SQ 26+ format)', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'MAJOR',
          component: 'src/file.ts', project: 'proj',
          status: 'OPEN', message: 'msg', type: 'CODE_SMELL', line: 10,
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{
          key: 'r1', name: 'Rule 1',
          descriptionSections: [
            { key: 'root_cause', content: '<p>Root cause text</p>' },
            { key: 'how_to_fix', content: '<p>Fix it</p>' },
          ],
          tags: ['cwe:123:extra'],
        }],
        components: [{ key: 'src/file.ts', path: 'src/file.ts', longName: 'src/file.ts' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      const req = hdf.baselines[0]!.requirements[0]!;
      expect(req.sourceLocation).toBeDefined();
      expect(req.sourceLocation!.line).toBe(10);
    });

    it('should handle rule with htmlDesc only (no mdDesc)', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'INFO',
          component: 'src/file.ts', project: 'proj',
          status: 'OPEN', message: 'msg', type: 'SECURITY_HOTSPOT',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{ key: 'r1', name: 'Rule 1', htmlDesc: '<p>HTML description CWE-79</p>' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      // INFO is 0.0, not the 0.5 default — nullish coalescing, since 0.0 is falsy.
      expect(hdf.baselines[0]!.requirements[0]!.impact).toBe(0.0);
    });

    it('should handle rule with name fallback (no desc at all)', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'CRITICAL',
          component: 'src/file.ts', project: 'proj',
          status: 'CONFIRMED', message: 'msg', type: 'BUG',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{ key: 'r1', name: 'Rule Name Only' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      expect(hdf.baselines[0]!.requirements[0]!.impact).toBe(0.7);
    });

    it('should handle issue with no line number', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'MAJOR',
          component: 'src/file.ts', project: 'proj',
          status: 'OPEN', message: 'msg', type: 'BUG',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{ key: 'r1', name: 'Rule' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      expect(hdf.baselines[0]!.requirements[0]!.sourceLocation).toBeUndefined();
    });

    // Mirrors TestCreateResultFromIssue_CarriesItsOwnSourceLocation.
    it("gives each result its own issue's path and line, none for a file-level issue", async () => {
      const issue = (key: string, component: string, line?: number) => ({
        key, rule: 'r1', severity: 'MAJOR', component, project: 'proj', ...(line ? { line } : {}),
        status: 'OPEN', message: 'msg', type: 'BUG',
        creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
      });
      const input = JSON.stringify({
        total: 3, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 3 },
        issues: [issue('k1', 'proj:src/a.ts', 7), issue('k2', 'proj:src/b.ts', 9), issue('k3', 'proj:legacy')],
        components: [
          { key: 'proj:src/a.ts', path: 'src/a.ts' },
          { key: 'proj:src/b.ts', path: 'src/b.ts' },
          { key: 'proj:legacy', longName: 'legacy/Main.java' },
        ],
        rules: [{ key: 'r1', name: 'Rule' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      const requirement = hdf.baselines[0]!.requirements[0]!;
      expect(requirement.sourceLocation).toEqual({ ref: 'src/a.ts', line: 7 });
      expect(requirement.results.map(r => r.sourceLocation)).toEqual([
        { ref: 'src/a.ts', line: 7 },
        { ref: 'src/b.ts', line: 9 },
        { ref: 'legacy/Main.java' },
      ]);
    });

    it('should handle no components map', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'MAJOR',
          component: 'src/file.ts', project: 'proj', line: 5,
          status: 'OPEN', message: 'msg', type: 'BUG',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{ key: 'r1', name: 'Rule' }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      expect(hdf.baselines[0]!.requirements[0]!.results[0]!.codeDesc).toContain('src/file.ts');
    });

    it('should handle descriptionSections with no root_cause', async () => {
      const input = JSON.stringify({
        total: 1, p: 1, ps: 100,
        paging: { pageIndex: 1, pageSize: 100, total: 1 },
        issues: [{
          key: 'k1', rule: 'r1', severity: 'MAJOR',
          component: 'src/file.ts', project: 'proj',
          status: 'OPEN', message: 'msg', type: 'BUG',
          creationDate: '2025-01-01T00:00:00Z', updateDate: '2025-01-01T00:00:00Z',
        }],
        rules: [{
          key: 'r1', name: 'Rule',
          descriptionSections: [{ key: 'how_to_fix', content: '<p>Fix</p>' }],
        }],
      });
      const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
      expect(hdf.baselines).toHaveLength(1);
    });
  });
});

describe('MQR (Multi-Quality-Rule / Clean Code) severity', async () => {
  const mqrInput = () =>
    readFileSync(join(__dirname, '../fixtures/input/mqr.json'), 'utf-8');
  const legacyInput = () =>
    readFileSync(join(__dirname, '../fixtures/input/minimal.json'), 'utf-8');

  const tagsById = async (input: string) => {
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    const out = new Map<string, { tags: Record<string, unknown>; impact: number }>();
    for (const req of hdf.baselines[0]!.requirements) {
      out.set(req.id, {
        tags: req.tags as Record<string, unknown>,
        impact: req.impact as number,
      });
    }
    return out;
  };

  it('drives severity and impact from impacts[], not the legacy severity', async () => {
    const byId = await tagsById(mqrInput());

    // java:S1186 is legacy CRITICAL but MQR HIGH; java:S1068 is legacy MAJOR but MQR MEDIUM.
    expect(byId.get('java:S1186')!.tags.severity).toBe('high');
    expect(byId.get('java:S1068')!.tags.severity).toBe('medium');
    expect(byId.get('java:S1128')!.tags.severity).toBe('low');
    expect(byId.get('java:S1135')!.tags.severity).toBe('info');

    expect(byId.get('java:S1186')!.impact).toBe(0.7);
    expect(byId.get('java:S1068')!.impact).toBe(0.5);
    expect(byId.get('java:S1128')!.impact).toBe(0.3);
    expect(byId.get('java:S1135')!.impact).toBe(0.0);

    for (const [id, { tags }] of byId) {
      expect(['critical', 'major', 'minor'], `${id} emitted a legacy-axis severity`)
        .not.toContain(tags.severity);
    }
  });

  it('preserves both axes so consumers can select', async () => {
    const byId = await tagsById(mqrInput());
    const { tags } = byId.get('java:S1186')!;

    expect(tags.severitySource).toBe('mqr');
    expect(tags.legacySeverity).toBe('critical');
    expect(tags.severity).toBe('high');
    expect(tags.impacts).toEqual([
      { softwareQuality: 'MAINTAINABILITY', severity: 'HIGH' },
    ]);
  });

  it('falls back to the legacy axis on pre-MQR servers (no impacts[])', async () => {
    const byId = await tagsById(legacyInput());

    for (const [, { tags }] of byId) {
      expect(tags.severitySource).toBe('legacy');
      expect(tags.impacts).toBeUndefined();
    }
    expect(byId.get('java:S1144')!.tags.severity).toBe('major');
    expect(byId.get('java:S2259')!.tags.severity).toBe('blocker');
  });

  it('takes the MQR severity when the axes rank-diverge (real scan output)', async () => {
    const input = readFileSync(join(__dirname, '../fixtures/input/mqr-divergent.json'), 'utf-8');
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    const byId = new Map(
      hdf.baselines[0]!.requirements.map(r => [r.id, r as unknown as {
        impact: number; tags: Record<string, unknown>;
      }])
    );

    // Legacy MINOR (0.3) but MQR MEDIUM (0.5) — the legacy axis under-rates these.
    for (const rule of ['typescript:S7772', 'javascript:S7772', 'typescript:S7776']) {
      expect(byId.get(rule)!.tags.severity, rule).toBe('medium');
      expect(byId.get(rule)!.tags.legacySeverity, rule).toBe('minor');
      expect(byId.get(rule)!.impact, rule).toBe(0.5);
    }

    // S7773 is rated on two qualities (MAINTAINABILITY=LOW, RELIABILITY=MEDIUM);
    // the worst governs, so taking impacts[0] would under-rate it.
    expect(byId.get('typescript:S7773')!.tags.severity).toBe('medium');
    expect(byId.get('typescript:S7773')!.impact).toBe(0.5);

    expect(byId.get('go:S3776')!.tags.severity).toBe('high');
    expect(byId.get('go:S3776')!.tags.legacySeverity).toBe('critical');
    expect(byId.get('go:S3776')!.impact).toBe(0.7);
  });
});

describe('backfilled source metadata tags', async () => {
  const byId = async (fixture: string) => {
    const input = readFileSync(join(__dirname, `../fixtures/input/${fixture}`), 'utf-8');
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    return new Map(
      hdf.baselines[0]!.requirements.map(r => [r.id, r.tags as Record<string, unknown>]),
    );
  };

  it('pins effort/debt/author/lang/langName/cleanCodeAttributeCategory (mqr.json)', async () => {
    const tags = (await byId('mqr.json')).get('java:S1186')!;
    expect(tags.effort).toBe('5min');
    expect(tags.debt).toBe('5min');
    expect(tags.author).toBe('dev@example.com');
    expect(tags.lang).toBe('java');
    expect(tags.langName).toBe('Java');
    expect(tags.cleanCodeAttributeCategory).toBe('INTENTIONAL');
    // The existing cleanCodeAttribute tag must remain untouched.
    expect(tags.cleanCodeAttribute).toBe('COMPLETE');
  });

  it('omits author (empty in source) and cleanCodeAttributeCategory (legacy mode) — minimal.json', async () => {
    const map = await byId('minimal.json');
    for (const [, tags] of map) {
      expect(tags).not.toHaveProperty('author');
      expect(tags).not.toHaveProperty('cleanCodeAttributeCategory');
      expect(tags.lang).toBe('java');
      expect(tags.langName).toBe('Java');
    }
    const s1144 = map.get('java:S1144')!;
    expect(s1144.effort).toBe('5min');
    expect(s1144.debt).toBe('5min');
  });

  it('omits lang/langName when the rule is not in rules[]', async () => {
    const input = JSON.stringify({
      total: 1, p: 1, ps: 100,
      paging: { pageIndex: 1, pageSize: 100, total: 1 },
      issues: [{
        key: 'k1', rule: 'unknown:rule', severity: 'MAJOR',
        component: 'proj:file', project: 'proj', status: 'OPEN', message: 'msg',
        effort: '3min', type: 'CODE_SMELL',
        creationDate: '2026-01-01T00:00:00+0000', updateDate: '2026-01-01T00:00:00+0000',
      }],
      components: [], rules: [],
    });
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    const tags = hdf.baselines[0]!.requirements[0]!.tags as Record<string, unknown>;
    expect(tags).not.toHaveProperty('lang');
    expect(tags).not.toHaveProperty('langName');
    expect(tags.effort).toBe('3min');
  });
});

describe('auxiliary per-issue metadata tags (sonarqube/ namespace)', async () => {
  const byId = async (fixture: string) => {
    const input = readFileSync(join(__dirname, `../fixtures/input/${fixture}`), 'utf-8');
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    return new Map(
      hdf.baselines[0]!.requirements.map(r => [r.id, r.tags as Record<string, unknown>]),
    );
  };

  it('pins hash/key/update_date/quick_fix_available and omits empty flows (mqr.json)', async () => {
    const tags = (await byId('mqr.json')).get('java:S1186')!;
    expect(tags['sonarqube/hash']).toBe('4fa436e830f0433a248778dafd40f373');
    expect(tags['sonarqube/key']).toBe('02e8e9bf-5d42-4729-a087-8b7e56e0e908');
    expect(tags['sonarqube/update_date']).toBe('2026-03-24T03:20:30+0000');
    expect(tags['sonarqube/quick_fix_available']).toBe(true);
    expect(tags).not.toHaveProperty('sonarqube/flows');
  });

  it('preserves quick_fix_available=false and emits populated flows (mqr.json)', async () => {
    const tags = (await byId('mqr.json')).get('java:S1192')!;
    expect(tags['sonarqube/quick_fix_available']).toBe(false);
    const flows = tags['sonarqube/flows'] as unknown[];
    expect(Array.isArray(flows)).toBe(true);
    expect(flows.length).toBe(3);
  });

  it('carries hash/key/update_date but omits flows and quick_fix_available (minimal.json)', async () => {
    const map = await byId('minimal.json');
    for (const [, tags] of map) {
      expect(tags).toHaveProperty('sonarqube/hash');
      expect(tags).toHaveProperty('sonarqube/key');
      expect(tags).toHaveProperty('sonarqube/update_date');
      expect(tags).not.toHaveProperty('sonarqube/flows');
      expect(tags).not.toHaveProperty('sonarqube/quick_fix_available');
    }
  });

  it('omits every aux tag when the issue carries none', async () => {
    const input = JSON.stringify({
      total: 1, p: 1, ps: 100,
      paging: { pageIndex: 1, pageSize: 100, total: 1 },
      issues: [{
        rule: 'java:S100', severity: 'MAJOR',
        component: 'proj:file', project: 'proj', status: 'OPEN', message: 'msg',
        type: 'CODE_SMELL', creationDate: '2026-01-01T00:00:00+0000',
      }],
      components: [], rules: [],
    });
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    const tags = hdf.baselines[0]!.requirements[0]!.tags as Record<string, unknown>;
    for (const key of ['sonarqube/hash', 'sonarqube/key', 'sonarqube/update_date', 'sonarqube/flows', 'sonarqube/quick_fix_available']) {
      expect(tags).not.toHaveProperty(key);
    }
  });

  it('treats an empty flows array as no flows but still emits quick_fix_available=false', async () => {
    const input = JSON.stringify({
      total: 1, p: 1, ps: 100,
      paging: { pageIndex: 1, pageSize: 100, total: 1 },
      issues: [{
        key: 'k1', rule: 'java:S100', severity: 'MAJOR',
        component: 'proj:file', project: 'proj', status: 'OPEN', message: 'msg',
        flows: [], quickFixAvailable: false,
        type: 'CODE_SMELL', creationDate: '2026-01-01T00:00:00+0000',
      }],
      components: [], rules: [],
    });
    const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;
    const tags = hdf.baselines[0]!.requirements[0]!.tags as Record<string, unknown>;
    expect(tags).not.toHaveProperty('sonarqube/flows');
    expect(tags['sonarqube/quick_fix_available']).toBe(false);
  });
});

describe('selectSeverity', () => {
  // The legacy→MQR relationship is per-rule, not a constant offset: a rule can be
  // legacy MAJOR yet MQR LOW (over-rated) or legacy MAJOR yet MQR HIGH (under-rated).
  it.each([
    ['legacy MAJOR but MQR LOW (previously over-rated)',
      { severity: 'MAJOR' as const, impacts: [{ softwareQuality: 'MAINTAINABILITY' as const, severity: 'LOW' as const }] },
      'LOW', 'mqr', 0.3],
    ['legacy MAJOR but MQR HIGH (previously under-rated)',
      { severity: 'MAJOR' as const, impacts: [{ softwareQuality: 'SECURITY' as const, severity: 'HIGH' as const }] },
      'HIGH', 'mqr', 0.7],
    ['legacy CRITICAL but MQR MEDIUM',
      { severity: 'CRITICAL' as const, impacts: [{ softwareQuality: 'MAINTAINABILITY' as const, severity: 'MEDIUM' as const }] },
      'MEDIUM', 'mqr', 0.5],
    ['MQR BLOCKER',
      { severity: 'MAJOR' as const, impacts: [{ softwareQuality: 'SECURITY' as const, severity: 'BLOCKER' as const }] },
      'BLOCKER', 'mqr', 1.0],
    ['multiple impacts take the highest severity',
      { severity: 'MINOR' as const, impacts: [
        { softwareQuality: 'MAINTAINABILITY' as const, severity: 'LOW' as const },
        { softwareQuality: 'SECURITY' as const, severity: 'HIGH' as const },
        { softwareQuality: 'RELIABILITY' as const, severity: 'MEDIUM' as const },
      ] },
      'HIGH', 'mqr', 0.7],
    ['no impacts falls back to legacy',
      { severity: 'CRITICAL' as const },
      'CRITICAL', 'legacy', 0.7],
    ['empty impacts array falls back to legacy',
      { severity: 'BLOCKER' as const, impacts: [] },
      'BLOCKER', 'legacy', 1.0],
  ])('%s', (_name, issue, wantSeverity, wantSource, wantImpact) => {
    const got = selectSeverity(issue as Parameters<typeof selectSeverity>[0]);
    expect(got.severity).toBe(wantSeverity);
    expect(got.source).toBe(wantSource);
    expect(got.impact).toBe(wantImpact);
  });

  // Go lowercases before lookup on both axes (Go parity: case-insensitive).
  it('maps lowercase legacy blocker to 1.0', () => {
    const got = selectSeverity(
      { severity: 'blocker', impacts: [] },
    );
    expect(got.source).toBe('legacy');
    expect(got.impact).toBe(1.0);
  });

  it('ranks and maps lowercase MQR severities', () => {
    const got = selectSeverity({
      severity: 'MINOR',
      impacts: [
        { softwareQuality: 'MAINTAINABILITY', severity: 'low' },
        { softwareQuality: 'SECURITY', severity: 'blocker' },
      ],
    });
    expect(got.severity).toBe('blocker');
    expect(got.source).toBe('mqr');
    expect(got.impact).toBe(1.0);
  });
});

// Mirrors the Go TestConvertSonarqubeToHDF_OwaspNistFold value-pins. Modern
// SonarQube carries no owasp-* sysTags; the category lives in the rule
// description ("Top 10 2017 - Category A#"), so the fold parses it there and
// maps via @mitre/hdf-mappings getOwaspNistControl.
describe('OWASP-2017 -> NIST fold', async () => {
  const input = readFileSync(join(__dirname, '../fixtures/input/sq26-owasp.json'), 'utf-8');
  const hdf = JSON.parse(await convertSonarqubeToHdf(input)) as HDFResults;

  function reqById(id: string) {
    for (const b of hdf.baselines ?? []) {
      const r = (b.requirements ?? []).find(x => x.id === id);
      if (r) return r;
    }
    throw new Error(`requirement ${id} not found`);
  }

  it.each([
    ['secrets:S6706', 'A3', 'SI-11'],
    ['typescript:S6437', 'A2', 'SC-23'],
    ['typescript:S7639', 'A2', 'SC-23'],
    ['javascript:S2486', 'A10', 'AU-12'],
    ['typescript:S2486', 'A10', 'AU-12'],
    ['typescript:S7790', 'A1', 'SI-10'],
  ])('%s folds %s -> %s', (ruleId, owaspId, nistCtrl) => {
    const tags = reqById(ruleId).tags as { owasp?: string[]; nist?: string[] };
    expect(tags.owasp).toContain(owaspId);
    expect(tags.nist).toContain(nistCtrl);
  });

  it('drops the SA-11 fallback once OWASP contributes a control', () => {
    const tags = reqById('secrets:S6706').tags as { nist?: string[] };
    expect(tags.nist).not.toContain('SA-11');
  });
});
