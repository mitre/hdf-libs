import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { convertSarifToHdf } from './converter.js';
import { expectValidResults } from '../../../test/helpers/expectValidHdf.js';
import { assertRequirementCount } from '../../../shared/typescript/anchor.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(__dirname, '..', 'fixtures');

function loadFixture(type: 'input' | 'expected', filename: string): string {
  return readFileSync(join(fixturesDir, type, filename), 'utf-8');
}

// Ground-truth anchor (input-derived count; see shared/typescript/anchor.ts).
// Golden parity proves Go and TS AGREE, not that either is CORRECT. This anchor
// asserts the converter emits exactly the requirement count predicted by a
// source-derived count computed INDEPENDENTLY of the converter's own parser and
// types. sarif emits one requirement per DISTINCT rule referenced by results:
// the set of result.ruleId (falling back to result.rule.id when ruleId is
// absent) across every runs[].results[].
function countDistinctSarifRules(input: string): number {
  const doc = JSON.parse(input) as {
    runs?: Array<{ results?: Array<{ ruleId?: string; rule?: { id?: string } }> }>;
  };
  const distinct = (doc.runs ?? []).reduce((set, run) => {
    for (const r of run.results ?? []) set.add(r.ruleId ?? r.rule?.id ?? '');
    return set;
  }, new Set<string>());
  return distinct.size;
}

describe('sarif-to-hdf ground-truth anchor', () => {
  it('emits one requirement per distinct rule (spotbugs)', async () => {
    const input = loadFixture('input', 'spotbugs.sarif');
    const result = await convertSarifToHdf(input);
    // +1: the run declares executionSuccessful: false, which contributes a
    // requirement of its own beside the per-rule ones.
    assertRequirementCount(
      result,
      countDistinctSarifRules(input) + 1,
      'spotbugs.sarif: one requirement per distinct result ruleId, plus the run-failed requirement',
    );
  });
});

// --- Backward compatibility tests ---

describe('SARIF Converter', async () => {
  describe('Basic conversion', async () => {
    it('should convert real Flawfinder SARIF to HDF', async () => {
      const input = loadFixture('input', 'sarif_input.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));
      expectValidResults(result);

      expect(result.tool?.format).toBe('SARIF');
      expect(result.tool?.name).toBe('Flawfinder');
      expect(result.tool?.version).toBe('2.0.15');
      expect(result.baselines).toHaveLength(1);
      expect(result.baselines[0].name).toBe('Flawfinder');
      expect(result.baselines[0].version).toBe('2.1.0');
      expect(result.baselines[0].requirements).toHaveLength(21);

      // Verify FF1014 requirement (buffer/gets, error level)
      const ff1014 = result.baselines[0].requirements.find((r: any) => r.id === 'FF1014');
      expect(ff1014).toBeDefined();
      expect(ff1014.title).toBe('buffer/gets');
      expect(ff1014.descriptions[0].data).toContain('Does not check for buffer overflows');
      expect(ff1014.impact).toBe(0.7);
      expect(ff1014.tags['sarif-level']).toBe('error');
      expect(ff1014.tags.cwe).toContain('CWE-120');
      expect(ff1014.tags.cwe).toContain('CWE-20');
      expect(ff1014.tags.nist).toContain('SI-10');
      expect(ff1014.results.length).toBeGreaterThan(0);
      expect(ff1014.results[0].status).toBe('failed');
      expect(ff1014.results[0].codeDesc).toContain('test/test-patched.c');
    });

    it('should synthesize a passed placeholder for empty results array', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'TestTool', version: '1.0.0' } },
          results: []
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines).toHaveLength(1);
      expect(result.baselines[0].requirements).toHaveLength(1);
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('TestTool-no-findings');
      expect(req.results).toHaveLength(1);
      expect(req.results[0].status).toBe('passed');
      expect(req.results[0].codeDesc).toContain('TestTool');
      expect(req.results[0].codeDesc).toContain('zero findings');
      expect(req.results[0].startTime).toBe(result.timestamp);
    });

    it('should synthesize a placeholder from the empty-results fixture', async () => {
      const input = loadFixture('input', 'empty-results.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines).toHaveLength(1);
      expect(result.baselines[0].requirements).toHaveLength(1);
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('ExampleAnalyzer-no-findings');
      expect(req.results[0].status).toBe('passed');
      expect(req.results[0].codeDesc).toContain('ExampleAnalyzer');
      expect(req.results[0].codeDesc).toContain('zero findings');
    });

    // §3.14.23 makes null the default for an absent results array, and Appendix I
    // gives that null a meaning: the tool "either failed to start or failed to begin
    // its analysis". An empty array is the opposite. This implementation threw on the
    // null case entirely; Go reported it as a clean pass.
    // The fixture can only carry the absent form, since a literal null fails the
    // vendored schema. Pin literal null against the fixture's own output so the
    // golden covers both spellings rather than only one.
    it('produces the same requirement for literal null as for the absent fixture', async () => {
      const absent = loadFixture('input', 'results-absent.sarif');
      const doc = JSON.parse(absent);
      doc.runs[0].results = null;
      const fromAbsent = JSON.parse(await convertSarifToHdf(absent));
      const fromNull = JSON.parse(await convertSarifToHdf(JSON.stringify(doc)));
      const a = fromAbsent.baselines[0].requirements[0];
      const n = fromNull.baselines[0].requirements[0];
      expect(n.id).toBe(a.id);
      expect(n.title).toBe(a.title);
      expect(n.impact).toBe(a.impact);
      expect(n.results[0].status).toBe(a.results[0].status);
      expect(n.results[0].codeDesc).toBe(a.results[0].codeDesc);
    });

    // The fixture carries executionSuccessful: false as well as an absent results
    // array, and the declared failure is the more specific of the two signals.
    it('treats the results-absent fixture as a failed run', async () => {
      const input = loadFixture('input', 'results-absent.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].requirements).toHaveLength(1);
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('ExampleAnalyzer-run-failed');
      expect(req.results[0].status).toBe('error');
      expect(req.results[0].codeDesc).toContain('exit code 127');
      expect(req.results[0].codeDesc).not.toContain('zero findings');
      // A baseline is a policy document; per-run health does not belong on it.
      expect(result.baselines[0].statusMessage).toBeUndefined();
    });

    // The absent-results rung in isolation: no invocation, so nothing contradicts
    // the reading that the run simply never analyzed.
    it('keeps absent results without an invocation as not analyzed', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: 'ExampleAnalyzer'}}}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('ExampleAnalyzer-not-analyzed');
      expect(req.results[0].status).toBe('notReviewed');
      expect(result.baselines[0].requirements).toHaveLength(1);
    });

    // The card's defect: a failed run whose results array is [] converted to a pass.
    it('converts a failed run with an empty results array to an error', async () => {
      const input = loadFixture('input', 'failed-run.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines).toHaveLength(1);
      expect(result.baselines[0].requirements).toHaveLength(1);
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('eslint-run-failed');
      expect(req.title).toBe('Run failed');
      expect(req.results[0].status).toBe('error');
      expect(req.results[0].codeDesc).not.toContain('zero findings');
      expect(result.baselines[0].statusMessage).toBeUndefined();
    });

    // Ruling: a failed run that still produced findings keeps them. Incomplete
    // coverage is not a reason to restyle sound findings as errors.
    it('keeps the findings of a failed run that still reported some', async () => {
      const input = loadFixture('input', 'spotbugs.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));
      const baseline = result.baselines[0];
      // N results where x < N carry error: the findings stand as reported, and the
      // run's own failure is one more requirement beside them.
      let failedReqs = 0;
      let findingReqs = 0;
      for (const req of baseline.requirements) {
        if (req.id === 'SpotBugs-run-failed') {
          failedReqs++;
          expect(req.results[0].status).toBe('error');
          expect(req.results[0].codeDesc).toContain('exit code 3');
          expect(req.results[0].codeDesc).toContain('ERROR,MISSING CLASS,BUGS FOUND');
          continue;
        }
        findingReqs++;
        for (const res of req.results) {
          expect(res.status).not.toBe('error');
        }
      }
      expect(failedReqs).toBe(1);
      expect(findingReqs).toBeGreaterThan(0);
      expect(baseline.statusMessage).toBeUndefined();
    });

    // invocations is an array and SARIF does not say the entries must agree. Any
    // failure counts, because a run that failed one of its invocations did not wholly
    // succeed; reading only [0] would let a later failure disappear. Mirrors Go's
    // TestConvertSarifToHDF_AnyFailedInvocationCounts.
    it.each([
      ['first of two failed', [{executionSuccessful: false}, {executionSuccessful: true}]],
      ['second of two failed', [{executionSuccessful: true}, {executionSuccessful: false}]],
      ['both failed', [{executionSuccessful: false}, {executionSuccessful: false}]],
    ] as [string, Record<string, unknown>[]][])('%s: any failed invocation counts', async (_name, invocations) => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: 'ExampleAnalyzer'}}, invocations, results: []}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('ExampleAnalyzer-run-failed');
      expect(req.results[0].status).toBe('error');
    });

    it('keeps a run whose invocations all succeeded a pass', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'ExampleAnalyzer'}},
          invocations: [{executionSuccessful: true}, {executionSuccessful: true}],
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].requirements[0].results[0].status).toBe('passed');
      expect(result.baselines[0].requirements).toHaveLength(1);
    });

    // An invocation that omits the property says nothing; absence is not failure.
    it('does not read an invocation without executionSuccessful as a failure', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'ExampleAnalyzer'}},
          invocations: [{exitCode: 0}],
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].requirements[0].results[0].status).toBe('passed');
      expect(result.baselines[0].statusMessage).toBeUndefined();
    });

    // exitCode: null is not an exit code. Go's *int skips it, so this must too or the
    // two languages print different messages. Mirrors Go's
    // TestConvertSarifToHDF_NullExitCodeIsNotRendered.
    it('does not render a null exitCode', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'ExampleAnalyzer'}},
          invocations: [{executionSuccessful: false, exitCode: null}],
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const codeDesc = result.baselines[0].requirements[0].results[0].codeDesc;
      expect(codeDesc).toBe('ExampleAnalyzer reported that its run did not complete successfully.');
      expect(codeDesc).not.toContain('null');
    });

    it('takes the failure detail from the first failing invocation', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'ExampleAnalyzer'}},
          invocations: [
            {executionSuccessful: true, exitCode: 0},
            {executionSuccessful: false, exitCode: 7, exitCodeDescription: 'first failure'},
            {executionSuccessful: false, exitCode: 9, exitCodeDescription: 'second failure'},
          ],
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const codeDesc = result.baselines[0].requirements[0].results[0].codeDesc;
      expect(codeDesc).toContain('exit code 7: first failure');
      expect(codeDesc).not.toContain('second failure');
    });

    // The driver name is read at six places across the two languages and must mean the
    // same thing at every one. It did not: Go trimmed at none of its three sites, this
    // side trimmed at two of its three, so a whitespace-only name produced a baseline
    // called '   ' holding a requirement called 'sarif-run-failed' — an id that does not
    // name its own baseline. Mirrors Go's
    // TestConvertSarifToHDF_DriverNameIsTrimmedEverywhere.
    const placeholderKinds = [
      ['no-findings', {}, {results: []}, '-no-findings'],
      ['not-analyzed', {}, {}, '-not-analyzed'],
      ['run-failed', {invocations: [{executionSuccessful: false}]}, {results: []}, '-run-failed'],
    ] as [string, Record<string, unknown>, Record<string, unknown>, string][];

    it.each(placeholderKinds)('%s: a whitespace-only driver name falls back', async (_k, inv, res, suffix) => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: '   '}}, ...inv, ...res}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const baseline = result.baselines[0];
      expect(baseline.name).toBe('SARIF');
      expect(baseline.requirements).toHaveLength(1);
      expect(baseline.requirements[0].id).toBe('sarif' + suffix);
    });

    it.each(placeholderKinds)('%s: a padded real driver name is trimmed', async (_k, inv, res, suffix) => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: '  gosec  '}}, ...inv, ...res}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const baseline = result.baselines[0];
      expect(baseline.name).toBe('gosec');
      expect(baseline.requirements).toHaveLength(1);
      expect(baseline.requirements[0].id).toBe('gosec' + suffix);
      expect(baseline.requirements[0].results[0].codeDesc).toContain('gosec');
      expect(baseline.requirements[0].results[0].codeDesc).not.toContain('  gosec');
    });

    // The SEVENTH site. tool.name is read at the document level through firstDriver?.name
    // rather than the helper, which is why a grep missed it and the first pass at this
    // card left it untrimmed. Mirrors Go's
    // TestConvertSarifToHDF_DocumentToolNameIsTrimmedToo.
    it.each([
      ['  gosec  ', 'gosec', 'gosec'],
      ['   ', undefined, 'SARIF'],
      ['gosec', 'gosec', 'gosec'],
    ])('document tool.name for driver %s', async (name, wantTool, wantBaseline) => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name, version: '1.2.3'}}, results: []}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.tool?.name).toBe(wantTool);
      expect(result.baselines[0].name).toBe(wantBaseline);
      expect(result.tool?.version).toBe('1.2.3');
    });

    // Whatever the name, the baseline and the id it holds must agree about the driver.
    it.each(['gosec', '  gosec  ', '   ', ''])('requirement id names its own baseline (name=%s)', async name => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name}}, invocations: [{executionSuccessful: false}], results: []}],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const baseline = result.baselines[0];
      const wantPrefix = baseline.name === 'SARIF' ? 'sarif' : baseline.name;
      expect(baseline.requirements[0].id).toBe(wantPrefix + '-run-failed');
    });

    it('gives a successful invocation no run-failed requirement', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'ExampleAnalyzer'}},
          invocations: [{executionSuccessful: true}],
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('ExampleAnalyzer-no-findings');
      expect(req.results[0].status).toBe('passed');
      expect(result.baselines[0].requirements).toHaveLength(1);
    });

    it('treats results:null with a failed invocation as an error, not a pass', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {driver: {name: 'TestTool', version: '1.0.0'}},
          invocations: [{executionSuccessful: false}],
          results: null,
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      // This input declares executionSuccessful: false as well, and a tool that says
      // it failed to start is an error rather than merely unreviewed.
      expect(req.results[0].status).toBe('error');
      expect(req.results[0].codeDesc).not.toContain('zero findings');
    });

    it('treats an absent results array the same as results:null', async () => {
      const absent = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: 'TestTool'}}}],
      });
      const nulled = JSON.stringify({
        version: '2.1.0',
        runs: [{tool: {driver: {name: 'TestTool'}}, results: null}],
      });
      const a = JSON.parse(await convertSarifToHdf(absent));
      const n = JSON.parse(await convertSarifToHdf(nulled));
      expect(a.baselines[0].requirements[0].results[0].status)
        .toBe(n.baselines[0].requirements[0].results[0].status);
      expect(a.baselines[0].requirements[0].results[0].status).toBe('notReviewed');
    });

    it('distinguishes a run that found nothing from one that never ran', async () => {
      const tool = {driver: {name: 'TestTool'}};
      const ranClean = JSON.stringify({version: '2.1.0', runs: [{tool, results: []}]});
      const neverRan = JSON.stringify({version: '2.1.0', runs: [{tool, results: null}]});
      const clean = JSON.parse(await convertSarifToHdf(ranClean));
      const never = JSON.parse(await convertSarifToHdf(neverRan));
      expect(clean.baselines[0].requirements[0].results[0].status).toBe('passed');
      expect(never.baselines[0].requirements[0].results[0].status).toBe('notReviewed');
    });

    it('should synthesize a per-run placeholder for each empty baseline', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [
          { tool: { driver: { name: 'ToolA', version: '1.0' } }, results: [] },
          { tool: { driver: { name: 'ToolB', version: '2.0' } }, results: [] },
        ],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines).toHaveLength(2);
      expect(result.baselines[0].requirements).toHaveLength(1);
      expect(result.baselines[0].requirements[0].id).toBe('ToolA-no-findings');
      expect(result.baselines[1].requirements).toHaveLength(1);
      expect(result.baselines[1].requirements[0].id).toBe('ToolB-no-findings');
    });

    it('should fall back to SARIF analyzer target when driver name is empty', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: '', version: '1.0' } },
          results: [],
        }],
      });
      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.id).toBe('sarif-no-findings');
      expect(req.results[0].codeDesc).toContain('SARIF analyzer');
      expect(req.results[0].codeDesc).toContain('zero findings');
    });

    // A location with a file but no region is still a location: osv-scanner
    // reports lockfile findings this way. Go keeps the reference; TS must too.
    it('keeps the file reference when the region carries no line', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'osv-scanner', version: '2.5.1' } },
          results: [{
            ruleId: 'CVE-2026-0001',
            level: 'error',
            message: { text: 'vulnerable dependency' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'file:///work/pnpm-lock.yaml', index: -1 } } }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.sourceLocation).toEqual({ ref: 'file:///work/pnpm-lock.yaml' });
    });

    it('should handle missing locations', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'TestTool', version: '1.0.0' } },
          results: [{
            ruleId: 'TEST-001',
            level: 'error',
            message: { text: 'test/issue: Test issue description (CWE-79).' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.sourceLocation).toBeUndefined();
      expect(req.results).toHaveLength(1);
      expect(req.results[0].status).toBe('failed');
      expect(req.results[0].codeDesc).toBe('No source location');
    });
  });

  // --- Level resolution / impact tests ---

  describe('Impact mapping', async () => {
    it('should map error level to 0.7', async () => {
      const result = await convertWithLevel('error');
      expect(result.baselines[0].requirements[0].impact).toBe(0.7);
    });

    it('should map warning level to 0.5', async () => {
      const result = await convertWithLevel('warning');
      expect(result.baselines[0].requirements[0].impact).toBe(0.5);
    });

    it('should map note level to 0.3', async () => {
      const result = await convertWithLevel('note');
      expect(result.baselines[0].requirements[0].impact).toBe(0.3);
    });

    // Go parity: getImpact lowercases the level, checks the SARIF aliases,
    // falls through to the shared standard severity map, then floors a 0.0
    // impact to 0.1.
    it('should map an off-spec "critical" level through the shared standard map (Go parity)', async () => {
      const result = await convertWithLevel('critical');
      expect(result.baselines[0].requirements[0].impact).toBe(0.9);
    });

    it('should lowercase the level before mapping (Go parity)', async () => {
      const result = await convertWithLevel('Error');
      expect(result.baselines[0].requirements[0].impact).toBe(0.7);
    });

    it('should floor a zero-impact "info" level to 0.1 (Go parity)', async () => {
      const result = await convertWithLevel('info');
      expect(result.baselines[0].requirements[0].impact).toBe(0.1);
    });

    it('should default to warning (0.5) for missing level', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            message: { text: 'test: description' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].requirements[0].impact).toBe(0.5);
    });
  });

  describe('Level fallback to rule default', async () => {
    it('should use rule defaultConfiguration.level when result level is absent', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{
                id: 'R1',
                name: 'TestRule',
                defaultConfiguration: { level: 'error' }
              }]
            }
          },
          results: [{
            ruleId: 'R1',
            ruleIndex: 0,
            message: { text: 'Something bad happened' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.impact).toBe(0.7);
      expect(req.tags['sarif-level']).toBe('error');
    });
  });

  // --- CWE extraction priority tests ---

  describe('CWE extraction', async () => {
    it('should extract CWE IDs from message text with commas', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: description (CWE-79, CWE-89).' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const cwes = result.baselines[0].requirements[0].tags.cwe;
      expect(cwes).toContain('CWE-79');
      expect(cwes).toContain('CWE-89');
    });

    it('should extract CWE IDs from message text with !/', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'note',
            message: { text: 'test: description (CWE-119!/CWE-120).' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const cwes = result.baselines[0].requirements[0].tags.cwe;
      expect(cwes).toContain('CWE-119');
      expect(cwes).toContain('CWE-120');
    });

    it('should handle message with no CWE IDs', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: description without CWE.' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].requirements[0].tags.cwe).toEqual([]);
    });

    it('should prefer CWE from rule relationships over message', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{
                id: 'R1',
                name: 'TestRule',
                relationships: [{
                  target: { id: '89', toolComponent: { name: 'CWE' } },
                  kinds: ['superset']
                }],
                properties: { tags: ['CWE-999'] }
              }]
            }
          },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test (CWE-111).' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const cwes = result.baselines[0].requirements[0].tags.cwe;
      expect(cwes).toEqual(['CWE-89']);
    });

    it('should fall back to CWE from properties.tags', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{
                id: 'R1',
                name: 'TestRule',
                properties: { tags: ['security', 'CWE-798', 'credentials'] }
              }]
            }
          },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const cwes = result.baselines[0].requirements[0].tags.cwe;
      expect(cwes).toEqual(['CWE-798']);
    });

    it('should fall back to default NIST when no CWE anywhere', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{ id: 'R1', name: 'NoRelationships' }]
            }
          },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'No CWE reference here' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const nist = result.baselines[0].requirements[0].tags.nist;
      expect(nist).toContain('SA-11');
      expect(nist).toContain('RA-5');
    });
  });

  // --- Message parsing tests ---

  describe('Message parsing', async () => {
    it('should split title and description on first colon', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'buffer/strcpy: Does not check for buffer overflows (CWE-120).' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.title).toBe('buffer/strcpy');
      expect(req.descriptions[0].data).toBe('Does not check for buffer overflows (CWE-120).');
    });

    it('should handle message without colon', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'Simple message without colon' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.title).toBe('Simple message without colon');
      expect(req.descriptions[0].data).toBe('');
    });
  });

  // --- Multiple locations tests ---

  describe('Multiple locations', async () => {
    it('should create one result per location', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: description (CWE-120).' },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: 'file1.c' },
                  region: { startLine: 10, startColumn: 5 }
                }
              },
              {
                physicalLocation: {
                  artifactLocation: { uri: 'file2.c' },
                  region: { startLine: 20, startColumn: 3 }
                }
              }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];

      expect(req.sourceLocation.ref).toBe('file1.c');
      expect(req.sourceLocation.line).toBe(10);
      expect(req.results).toHaveLength(2);
      expect(req.results[0].codeDesc).toContain('file1.c');
      expect(req.results[0].codeDesc).toContain('LINE : 10');
      expect(req.results[1].codeDesc).toContain('file2.c');
      expect(req.results[1].codeDesc).toContain('LINE : 20');
    });
  });

  // --- Kind → status mapping tests ---

  describe('Kind to status mapping', async () => {
    // Impact is now determined at rule level, not per-result kind.
    // Without a rule definition, resolveRuleLevel falls back to first fail-kind
    // result's level or "warning". Non-fail-only results get "warning" → 0.5.
    const kindTests = [
      { kind: 'pass', expectedStatus: 'passed', expectedImpact: 0.5 },
      { kind: 'fail', expectedStatus: 'failed', expectedImpact: 0.7 },
      { kind: undefined, expectedStatus: 'failed', expectedImpact: 0.7 },
      { kind: 'open', expectedStatus: 'failed', expectedImpact: 0.5 },
      { kind: 'review', expectedStatus: 'notReviewed', expectedImpact: 0.5 },
      { kind: 'informational', expectedStatus: 'notApplicable', expectedImpact: 0.5 },
      { kind: 'notApplicable', expectedStatus: 'notApplicable', expectedImpact: 0.5 },
    ];

    for (const tt of kindTests) {
      it(`should map kind="${tt.kind ?? 'undefined'}" to status=${tt.expectedStatus}`, async () => {
        const input = JSON.stringify({
          version: '2.1.0',
          runs: [{
            tool: { driver: { name: 'Test', version: '1.0' } },
            results: [{
              ruleId: 'TEST',
              kind: tt.kind,
              level: 'error',
              message: { text: 'test message' },
              locations: [{
                physicalLocation: {
                  artifactLocation: { uri: 'file.go' },
                  region: { startLine: 1, startColumn: 1 }
                }
              }]
            }]
          }]
        });

        const result = JSON.parse(await convertSarifToHdf(input));
        const req = result.baselines[0].requirements[0];
        expect(req.impact).toBe(tt.expectedImpact);
        expect(req.results).toHaveLength(1);
        expect(req.results[0].status).toBe(tt.expectedStatus);
      });
    }
  });

  // --- Suppression tests ---

  describe('Suppressions', async () => {
    it('should turn a non-false-positive accepted suppression into a waiver override', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: suppressed finding' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [
              { kind: 'inSource', status: 'accepted', justification: 'validated against allowlist' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      // De-laundering: raw result status stays the tool's failed.
      expect(req.results).toHaveLength(1);
      expect(req.results[0].status).toBe('failed');
      expect(req.results[0].message).toContain('validated against allowlist');

      expect(req.statusOverrides).toHaveLength(1);
      const ov = req.statusOverrides[0];
      expect(ov.type).toBe('waiver');
      expect(ov.status).toBe('passed');
      expect(ov.reason).toBe('validated against allowlist');
      expect(ov.appliedBy.identifier).toBe('sarif suppression');
      expect(ov.appliedBy.type).toBe('other');
      expect(typeof ov.appliedAt).toBe('string');
      expect(new Date(ov.expiresAt).getUTCFullYear()).toBe(new Date(ov.appliedAt).getUTCFullYear() + 1);

      expect(req.effectiveStatus).toBe('passed');
      expect(req.disposition).toBe('waiver');
    });

    it('should turn a false-positive accepted suppression into a falsePositive override', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: suppressed finding' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [
              { kind: 'external', status: 'accepted', justification: 'Confirmed false positive' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results[0].status).toBe('failed');
      expect(req.statusOverrides).toHaveLength(1);
      expect(req.statusOverrides[0].type).toBe('falsePositive');
      expect(req.statusOverrides[0].status).toBe('notApplicable');
      expect(req.effectiveStatus).toBe('notApplicable');
      expect(req.disposition).toBe('falsePositive');
    });

    it('should treat a suppression with no status as accepted per the SARIF default', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: suppressed finding' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [{ kind: 'inSource' }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results[0].status).toBe('failed');
      expect(req.statusOverrides).toHaveLength(1);
      expect(req.statusOverrides[0].type).toBe('waiver');
      expect(req.statusOverrides[0].reason).toBe('Suppressed in SARIF source');
      expect(req.effectiveStatus).toBe('passed');
    });

    it('should NOT override an underReview suppression', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: under review' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [
              { kind: 'inSource', status: 'underReview', justification: 'reviewing' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results[0].status).toBe('failed');
      expect(req.results[0].message).toBeUndefined();
      expect(req.statusOverrides).toBeUndefined();
      expect(req.effectiveStatus).toBeUndefined();
      expect(req.disposition).toBeUndefined();
    });

    it('should record the override but keep failed when an unsuppressed sibling remains', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [
            {
              ruleId: 'SEC',
              level: 'error',
              message: { text: 'accepted one' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'a.go' }, region: { startLine: 1 } } }],
              suppressions: [{ kind: 'inSource', status: 'accepted', justification: 'test key in dev' }]
            },
            {
              ruleId: 'SEC',
              level: 'error',
              message: { text: 'unsuppressed sibling' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'b.go' }, region: { startLine: 2 } } }]
            }
          ]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.statusOverrides).toHaveLength(1);
      expect(req.statusOverrides[0].type).toBe('waiver');
      expect(req.effectiveStatus).toBeUndefined();
      expect(req.disposition).toBeUndefined();
    });

    it('should keep BOTH accepted and underReview suppressions in the tag but emit one override', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: mixed suppressions' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [
              { kind: 'inSource', status: 'underReview', justification: 'Reviewing whether this token is still active' },
              { kind: 'external', status: 'accepted', justification: 'Marked as false positive by security team' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];

      // Exactly one override — from the accepted suppression only.
      expect(req.statusOverrides).toHaveLength(1);
      expect(req.statusOverrides[0].type).toBe('falsePositive');

      // BOTH suppressions preserved losslessly in the tag.
      expect(req.tags.suppressions).toHaveLength(2);
      expect(req.tags.suppressions[0].status).toBe('underReview');
      expect(req.tags.suppressions[0].justification).toBe('Reviewing whether this token is still active');
      expect(req.tags.suppressions[1].status).toBe('accepted');
      expect(req.tags.suppressions[1].justification).toBe('Marked as false positive by security team');
    });

    it('should keep failed status for rejected suppression', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test: not suppressed' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }],
            suppressions: [
              { kind: 'external', status: 'rejected' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results).toHaveLength(1);
      expect(req.results[0].status).toBe('failed');
    });

    it('should store suppressions in tags', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'TEST',
            level: 'error',
            message: { text: 'test finding' },
            locations: [],
            suppressions: [
              { kind: 'inSource', status: 'accepted', justification: 'test' },
              { kind: 'external', status: 'rejected' }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      const supps = req.tags.suppressions;
      expect(supps).toHaveLength(2);
      expect(supps[0].kind).toBe('inSource');
      expect(supps[0].status).toBe('accepted');
      expect(supps[1].kind).toBe('external');
      expect(supps[1].status).toBe('rejected');
    });
  });

  // --- Rule metadata tests ---

  describe('Rule metadata', async () => {
    it('should use rule name as title when available', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{
                id: 'R1',
                name: 'SqlInjection',
                shortDescription: { text: 'SQL Injection vulnerability' },
                fullDescription: { text: 'Full description of the SQL injection issue.' },
                helpUri: 'https://example.com/rules/R1',
                help: { text: 'Use parameterized queries.' }
              }]
            }
          },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'User input used in SQL query.' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];

      expect(req.title).toBe('SqlInjection');
      expect(req.descriptions[0].label).toBe('default');
      expect(req.descriptions[0].data).toBe('User input used in SQL query.');

      const rationale = req.descriptions.find((d: { label: string }) => d.label === 'rationale');
      expect(rationale).toBeDefined();
      expect(rationale.data).toBe('Full description of the SQL injection issue.');

      const check = req.descriptions.find((d: { label: string }) => d.label === 'check');
      expect(check).toBeDefined();
      expect(check.data).toBe('Use parameterized queries.');

      expect(req.tags.helpUri).toBe('https://example.com/rules/R1');
    });

    it('should fall back to message parsing when rule has no name', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Test', version: '1.0',
              rules: [{ id: 'R1' }]
            }
          },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'category/name: Description here.' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.title).toBe('category/name');
      expect(req.descriptions[0].data).toBe('Description here.');
    });

    it('should use tool name as baseline name', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'gosec', version: '2.18.2' } },
          results: []
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].name).toBe('gosec');
    });

    it('should fall back to SARIF when tool name is empty', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: '', version: '1.0' } },
          results: []
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      expect(result.baselines[0].name).toBe('SARIF');
    });
  });

  // --- Fix tests ---

  describe('Fixes', async () => {
    it('should add fix description when present', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: [],
            fixes: [
              { description: { text: 'Replace with safe alternative.' } }
            ]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      const fix = req.descriptions.find((d: { label: string }) => d.label === 'fix');
      expect(fix).toBeDefined();
      expect(fix.data).toBe('Replace with safe alternative.');
    });

    it('should not add fix description when absent', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      const fix = req.descriptions.find((d: { label: string }) => d.label === 'fix');
      expect(fix).toBeUndefined();
    });
  });

  // --- Code flow / backtrace tests ---

  describe('Code flows', async () => {
    it('should build backtrace from code flow', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'data flow issue' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'sink.go' },
                region: { startLine: 50, startColumn: 1 }
              }
            }],
            codeFlows: [{
              threadFlows: [{
                locations: [
                  {
                    location: {
                      physicalLocation: {
                        artifactLocation: { uri: 'source.go' },
                        region: { startLine: 10, startColumn: 1 }
                      },
                      message: { text: 'User input received' }
                    },
                    importance: 'essential'
                  },
                  {
                    location: {
                      physicalLocation: {
                        artifactLocation: { uri: 'sink.go' },
                        region: { startLine: 50, startColumn: 1 }
                      },
                      message: { text: 'Unsanitized use' }
                    },
                    importance: 'essential'
                  }
                ]
              }]
            }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results).toHaveLength(1);
      const bt = req.results[0].backtrace;
      expect(bt).toHaveLength(2);
      expect(bt[0]).toBe('source.go:10 - User input received');
      expect(bt[1]).toBe('sink.go:50 - Unsanitized use');
    });

    it('should omit backtrace when no code flows', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'no code flow' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 1, startColumn: 1 }
              }
            }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results).toHaveLength(1);
      expect(req.results[0].backtrace).toBeUndefined();
    });
  });

  // --- Snippet tests ---

  describe('Snippets', async () => {
    it('should include snippet in codeDesc when present', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: {
                  startLine: 42,
                  startColumn: 5,
                  snippet: { text: 'db.Query(sql + input)' }
                }
              }
            }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results).toHaveLength(1);
      expect(req.results[0].codeDesc).toContain('URL : file.go LINE : 42 COLUMN : 5');
      expect(req.results[0].codeDesc).toContain('db.Query(sql + input)');
    });

    it('should not include snippet when absent', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: [{
              physicalLocation: {
                artifactLocation: { uri: 'file.go' },
                region: { startLine: 42, startColumn: 5 }
              }
            }]
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.results).toHaveLength(1);
      expect(req.results[0].codeDesc).toBe('URL : file.go LINE : 42 COLUMN : 5');
    });
  });

  // --- Fingerprint tests ---

  describe('Fingerprints', async () => {
    it('should store fingerprints in tags', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: [],
            fingerprints: { primaryLocationHash: 'abc123' },
            partialFingerprints: { lineHash: 'def456' }
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.tags.fingerprints).toBeDefined();
      expect(req.tags.fingerprints.fingerprints.primaryLocationHash).toBe('abc123');
      expect(req.tags.fingerprints.partialFingerprints.lineHash).toBe('def456');
    });

    it('should not include fingerprints when absent', async () => {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'Test', version: '1.0' } },
          results: [{
            ruleId: 'R1',
            level: 'error',
            message: { text: 'test finding' },
            locations: []
          }]
        }]
      });

      const result = JSON.parse(await convertSarifToHdf(input));
      const req = result.baselines[0].requirements[0];
      expect(req.tags.fingerprints).toBeUndefined();
    });
  });

  // --- Error handling ---

  describe('Error handling', async () => {
    it('should error on invalid JSON', async () => {
      await expect(convertSarifToHdf('not valid json')).rejects.toThrow();
    });

    it('should error on missing runs', async () => {
      const input = JSON.stringify({ version: '2.1.0' });
      await expect(convertSarifToHdf(input)).rejects.toThrow('Invalid SARIF structure');
    });

    it('should error on non-array runs', async () => {
      const input = JSON.stringify({ version: '2.1.0', runs: {} });
      await expect(convertSarifToHdf(input)).rejects.toThrow('Invalid SARIF structure');
    });
  });

  // --- Integration tests with fixtures ---

  describe('Rich fixture integration', async () => {
    it('should convert rich.sarif with all enriched fields', async () => {
      const input = loadFixture('input', 'rich.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      expect(result.baselines).toHaveLength(1);
      const baseline = result.baselines[0];
      expect(baseline.name).toBe('SecurityScanner');
      expect(baseline.requirements).toHaveLength(5);

      // SEC-001: SqlInjection — 3 SARIF results (fail, informational, open)
      const sec001 = baseline.requirements[0];
      expect(sec001.id).toBe('SEC-001');
      expect(sec001.title).toBe('SqlInjection');
      expect(sec001.impact).toBe(0.7); // error → 0.7 (rule-level)
      expect(sec001.tags.cwe).toContain('CWE-89');
      expect(sec001.tags.helpUri).toBe('https://example.com/rules/SEC-001');
      const fix = sec001.descriptions.find((d: { label: string }) => d.label === 'fix');
      expect(fix).toBeDefined();
      expect(fix.data).toContain('parameterized query');
      expect(sec001.results).toHaveLength(3);
      expect(sec001.results[0].status).toBe('failed');
      expect(sec001.results[0].codeDesc).toContain('db.Query');
      expect(sec001.results[0].backtrace).toHaveLength(3);
      expect(sec001.results[0].backtrace[0]).toContain('src/handlers/user.go:22');
      expect(sec001.results[1].status).toBe('notApplicable'); // informational
      expect(sec001.results[2].status).toBe('failed'); // open

      // SEC-002: WeakCrypto — 1 result, rule default level "warning"
      const sec002 = baseline.requirements[1];
      expect(sec002.id).toBe('SEC-002');
      expect(sec002.title).toBe('WeakCrypto');
      expect(sec002.impact).toBe(0.5);
      expect(sec002.tags['sarif-level']).toBe('warning');
      expect(sec002.results).toHaveLength(1);
      expect(sec002.results[0].status).toBe('failed');

      // SEC-003: HardcodedCredential — 3 results (accepted supp, rejected supp, multiple supps).
      // De-laundering: raw statuses all stay failed; accepted suppressions become
      // structured overrides. The unsuppressed rejected sibling keeps the
      // requirement effectively failed, so no effectiveStatus/disposition is set.
      const sec003 = baseline.requirements[2];
      expect(sec003.id).toBe('SEC-003');
      expect(sec003.impact).toBe(0.7); // error
      expect(sec003.results).toHaveLength(3);
      expect(sec003.results[0].status).toBe('failed'); // accepted suppression → waiver override
      expect(sec003.results[0].message).toContain('test API key');
      expect(sec003.results[1].status).toBe('failed'); // rejected suppression → no override
      expect(sec003.results[2].status).toBe('failed'); // underReview + accepted → falsePositive override
      // Two accepted suppressions (results 0 and 2) → two overrides.
      expect(sec003.statusOverrides).toHaveLength(2);
      expect(sec003.statusOverrides[0].type).toBe('waiver');
      expect(sec003.statusOverrides[1].type).toBe('falsePositive');
      expect(sec003.effectiveStatus).toBeUndefined();
      expect(sec003.disposition).toBeUndefined();

      // SEC-004: InfoLeak — 2 results (pass, review)
      const sec004 = baseline.requirements[3];
      expect(sec004.id).toBe('SEC-004');
      expect(sec004.impact).toBe(0.3); // note
      expect(sec004.results).toHaveLength(2);
      expect(sec004.results[0].status).toBe('passed');
      expect(sec004.results[1].status).toBe('notReviewed');

      // SEC-005: DeprecatedAPI — 1 result (notApplicable)
      const sec005 = baseline.requirements[4];
      expect(sec005.id).toBe('SEC-005');
      expect(sec005.impact).toBe(0.3); // note
      expect(sec005.results).toHaveLength(1);
      expect(sec005.results[0].status).toBe('notApplicable');
    });
  });

  // --- Multi-tool fixture tests (DefectDojo-sourced, schema-validated) ---

  describe('CodeQL fixture integration', async () => {
    it('should convert codeQL-output.sarif with grouping, codeFlows, and fingerprints', async () => {
      const input = loadFixture('input', 'codeQL-output.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      const baseline = result.baselines[0];
      expect(baseline.name).toBe('CodeQL');
      expect(baseline.version).toBe('2.1.0');
      expect(baseline.requirements).toHaveLength(13);

      // py/sql-injection — has codeFlows
      const sqlInj = baseline.requirements.find((r: any) => r.id === 'py/sql-injection');
      expect(sqlInj).toBeDefined();
      expect(sqlInj.results).toHaveLength(2);
      expect(sqlInj.results[0].backtrace.length).toBeGreaterThan(0);
      expect(sqlInj.impact).toBe(0.7); // defaultConfiguration.level = "error"

      // Fingerprints from CodeQL
      expect(sqlInj.tags.fingerprints).toBeDefined();
      expect(sqlInj.tags.fingerprints.partialFingerprints).toBeDefined();

      // py/unused-import — heaviest grouping: 40 results
      const unusedImport = baseline.requirements.find((r: any) => r.id === 'py/unused-import');
      expect(unusedImport).toBeDefined();
      expect(unusedImport.results).toHaveLength(40);
    });
  });

  describe('Gitleaks fixture integration', async () => {
    it('should handle results with no ruleId (all grouped under empty string)', async () => {
      const input = loadFixture('input', 'gitleaks_7.5.0.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      const baseline = result.baselines[0];
      expect(baseline.name).toBe('Gitleaks');

      // All 8 results lack ruleId. Should group by message text:
      // 6x "AWS Access Key secret detected" → 1 requirement
      // 2x "Asymmetric Private Key secret detected" → 1 requirement
      expect(baseline.requirements).toHaveLength(2);

      const awsReq = baseline.requirements.find((r: any) => r.id === 'AWS Access Key secret detected');
      expect(awsReq).toBeDefined();
      expect(awsReq.results).toHaveLength(6);

      const asymReq = baseline.requirements.find((r: any) => r.id === 'Asymmetric Private Key secret detected');
      expect(asymReq).toBeDefined();
      expect(asymReq.results).toHaveLength(2);

      // Results should have location info with snippets
      for (const r of awsReq.results) {
        expect(r.codeDesc).toContain('URL :');
        expect(r.codeDesc).toContain('LINE :');
      }
    });
  });

  describe('SpotBugs fixture integration', async () => {
    it('should convert spotbugs.sarif with all note-level rules', async () => {
      const input = loadFixture('input', 'spotbugs.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      const baseline = result.baselines[0];
      expect(baseline.name).toBe('SpotBugs');
      // 9 rules, plus one synthesized requirement for the run's own declared failure.
      expect(baseline.requirements).toHaveLength(10);

      // All SpotBugs results are note level → 0.3 impact
      for (const req of baseline.requirements) {
        if (req.id === 'SpotBugs-run-failed') continue;
        expect(req.impact).toBe(0.3);
        expect(req.tags['sarif-level']).toBe('note');
      }

      // NM_METHOD_NAMING_CONVENTION — 33 results
      const nmMethod = baseline.requirements.find((r: any) => r.id === 'NM_METHOD_NAMING_CONVENTION');
      expect(nmMethod).toBeDefined();
      expect(nmMethod.results).toHaveLength(33);
      expect(nmMethod.tags.helpUri).toBeDefined();

      // SpotBugs uses message.id + arguments instead of message.text.
      // The converter should resolve messageStrings templates.
      const dmiRule = baseline.requirements.find((r: any) => r.id === 'DMI_HARDCODED_ABSOLUTE_FILENAME');
      expect(dmiRule).toBeDefined();
      // messageStrings.default.text = "Hard coded reference to an absolute pathname in {0}."
      // arguments = ["Boot.main(String[])"]
      expect(dmiRule.descriptions[0].data).toContain('Boot.main(String[])');
    });
  });

  describe('Dockle fixture integration', async () => {
    it('should handle results with no locations (0 RequirementResults)', async () => {
      const input = loadFixture('input', 'dockle_0_3_15.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      const baseline = result.baselines[0];
      expect(baseline.name).toBe('Dockle');
      expect(baseline.requirements).toHaveLength(4);

      // All Dockle results have 0 locations (container-level findings).
      // Each should still produce 1 RequirementResult with a generic codeDesc.
      for (const req of baseline.requirements) {
        expect(req.results).toHaveLength(1);
        expect(req.results[0].status).toBe('failed');
      }

      // CIS-DI-0010 is error, others are note
      const cis0010 = baseline.requirements.find((r: any) => r.id === 'CIS-DI-0010');
      expect(cis0010.impact).toBe(0.7);
      const cis0005 = baseline.requirements.find((r: any) => r.id === 'CIS-DI-0005');
      expect(cis0005.impact).toBe(0.3);

      // Dockle rules have help → check description
      const check = cis0010.descriptions.find((d: any) => d.label === 'check');
      expect(check).toBeDefined();
      expect(check.data).toContain('CHECKPOINT');
    });
  });

  describe('Gosec fixture integration', async () => {
    it('should convert gosec.sarif with CWE taxonomy', async () => {
      const input = loadFixture('input', 'gosec.sarif');
      const result = JSON.parse(await convertSarifToHdf(input));

      const baseline = result.baselines[0];
      expect(baseline.name).toBe('gosec');
      expect(baseline.requirements).toHaveLength(4);

      // G201 — CWE from relationships
      const r0 = baseline.requirements[0];
      expect(r0.id).toBe('G201');
      expect(r0.tags.cwe).toContain('CWE-89');
      expect(r0.impact).toBe(0.7);
      expect(r0.results[0].codeDesc).toContain('fmt.Sprintf');

      // G304 — accepted #nosec suppression → waiver override. Raw stays failed,
      // effectiveStatus passed, disposition waiver (single-result group).
      const r1 = baseline.requirements[1];
      expect(r1.id).toBe('G304');
      expect(r1.results[0].status).toBe('failed');
      expect(r1.statusOverrides).toHaveLength(1);
      expect(r1.statusOverrides[0].type).toBe('waiver');
      expect(r1.statusOverrides[0].appliedBy.identifier).toBe('sarif suppression');
      expect(r1.effectiveStatus).toBe('passed');
      expect(r1.disposition).toBe('waiver');
      expect(r1.tags.cwe).toContain('CWE-22');

      // G401 — CWE from relationships
      const r2 = baseline.requirements[2];
      expect(r2.tags.cwe).toContain('CWE-326');

      // G101 — CWE from properties.tags
      const r3 = baseline.requirements[3];
      expect(r3.tags.cwe).toContain('CWE-798');
    });
  });

  describe('SCA-shaped SARIF (result.properties package identity)', () => {
    async function convertWithProps(props: Record<string, unknown>) {
      const input = JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'TestSCA', version: '1.0' } },
          results: [{
            ruleId: 'CVE-2026-1234',
            level: 'error',
            message: { text: 'vulnerable package detected' },
            locations: [],
            properties: props,
          }],
        }],
      });
      return JSON.parse(await convertSarifToHdf(input));
    }

    it('extracts purl into affectedPackages and decomposes ecosystem', async () => {
      const result = await convertWithProps({ purl: 'pkg:npm/lodash@4.17.20' });
      const req = result.baselines[0].requirements[0];
      expect(req.affectedPackages).toHaveLength(1);
      expect(req.affectedPackages[0].purl).toBe('pkg:npm/lodash@4.17.20');
      expect(req.affectedPackages[0].ecosystem).toBe('npm');
    });

    it('extracts packageName + packageVersion into name+version+generic', async () => {
      const result = await convertWithProps({
        packageName: 'openssl',
        packageVersion: '1.1.1k',
      });
      const req = result.baselines[0].requirements[0];
      expect(req.affectedPackages[0]).toMatchObject({
        name: 'openssl',
        version: '1.1.1k',
        ecosystem: 'generic',
      });
    });

    it('emits cpe-only when only cpe is present', async () => {
      const result = await convertWithProps({
        cpe: 'cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*',
      });
      const req = result.baselines[0].requirements[0];
      expect(req.affectedPackages[0]).toEqual({
        cpe: 'cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*',
      });
    });

    it('honors fixedInVersion from properties', async () => {
      const result = await convertWithProps({
        purl: 'pkg:npm/lodash@4.17.20',
        fixedInVersion: '4.17.21',
      });
      const req = result.baselines[0].requirements[0];
      expect(req.affectedPackages[0].fixedInVersion).toBe('4.17.21');
    });

    it('omits affectedPackages on pure SAST results (empty properties)', async () => {
      const result = await convertWithProps({});
      const req = result.baselines[0].requirements[0];
      expect(req.affectedPackages).toBeUndefined();
    });
  });
});

describe('requirement.code from region.snippet.text', async () => {
  it('sets requirement.code to the raw source snippet', async () => {
    const input = loadFixture('input', 'rich.sarif');
    const result = JSON.parse(await convertSarifToHdf(input));
    const findReq = (id: string) =>
      result.baselines
        .flatMap((b: any) => b.requirements)
        .find((r: any) => r.id === id);

    const sec001 = findReq('SEC-001');
    expect(sec001).toBeDefined();
    expect(sec001.code).toBe(
      `db.Query("SELECT * FROM users WHERE name = '" + userInput + "'")`,
    );
  });

  it('leaves requirement.code unset when no snippet is present (NOT-IN-SOURCE)', async () => {
    const input = loadFixture('input', 'spotbugs.sarif');
    const result = JSON.parse(await convertSarifToHdf(input));
    for (const baseline of result.baselines) {
      for (const req of baseline.requirements) {
        expect(req.code).toBeUndefined();
      }
    }
  });
});

// --- Helpers ---

async function convertWithLevel(level: string) {
  const input = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Test', version: '1.0' } },
      results: [{
        ruleId: 'TEST',
        level,
        message: { text: 'test: description' },
        locations: []
      }]
    }]
  });

  return JSON.parse(await convertSarifToHdf(input));
}

describe('security-severity (CVSS) impact and severity', () => {
  // Builds a one-rule, one-result SARIF so precedence between the rule's
  // security-severity and the result's level can be asserted directly.
  function sarifWith(level: string, securitySeverity?: unknown): string {
    const properties: Record<string, unknown> = {};
    if (securitySeverity !== undefined) properties['security-severity'] = securitySeverity;
    return JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'Test', version: '1.0', rules: [{ id: 'TEST', properties }] } },
        results: [{ ruleId: 'TEST', level, message: { text: 'test: description' }, locations: [] }]
      }]
    });
  }

  const firstRequirement = async (input: string) =>
    JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];

  // Real grype output: every result is level "warning" while the rules carry
  // distinct CVSS scores — the shape that collapses when only level is read.
  it('derives impact from the rule CVSS, not its level', async () => {
    const result = JSON.parse(await convertSarifToHdf(loadFixture('input', 'grype.sarif')));
    const byId = new Map<string, { impact: number; severity?: string }>(
      result.baselines[0].requirements.map((r: { id: string; impact: number; severity?: string }) => [r.id, r])
    );
    for (const [id, impact] of [
      ['CVE-2025-12781-python-3.12', 0.63],
      ['CVE-2025-15366-python-3.12', 0.59],
      ['CVE-2025-15367-python-3.12', 0.59],
      ['CVE-2026-2297-python-3.12', 0.57]
    ] as Array<[string, number]>) {
      expect(byId.get(id)?.impact, id).toBe(impact);
      expect(byId.get(id)?.severity, id).toBe('medium');
    }
  });

  it.each([
    ['error', 0.7, 'high'],
    ['warning', 0.5, 'medium'],
    ['note', 0.3, 'low']
  ])('populates severity for level-only SARIF (%s)', async (level, impact, severity) => {
    const req = await firstRequirement(sarifWith(level as string));
    expect(req.impact).toBe(impact);
    expect(req.severity).toBe(severity);
  });

  // An unusable score must not produce a nonsense impact — it falls back to the
  // level mapping it would have used had the property been absent.
  it.each([
    ['non-numeric', 'abc'],
    ['empty', ''],
    ['blank', '   '],
    ['negative', '-1'],
    ['above the CVSS ceiling', '10.1'],
    ['not a number', 'NaN'],
    ['infinity', 'Infinity'],
    // Neither language may accept a literal the other rejects: Number() takes hex
    // and binary integers, Go's strconv.ParseFloat takes hex floats. None is a
    // CVSS score, so both reject all three.
    ['hex integer literal', '0x8'],
    ['binary integer literal', '0b101'],
    ['hex float literal', '0x1p3'],
    // Passes the decimal shape but overflows to infinity when parsed.
    ['exponent overflow', '1e999'],
    ['wrong type', { score: 7 }]
  ])('falls back to level when security-severity is %s', async (_name, value) => {
    const req = await firstRequirement(sarifWith('error', value));
    expect(req.impact).toBe(0.7);
    expect(req.severity).toBe('high');
  });

  // security-severity is GitHub's property, so GitHub's reading governs, and it
  // documents that "a value of 0.0 or any other value outside the given range is
  // regarded as having no security severity" — an absent rating, not a rating of
  // none, so the level mapping applies. Replaces an earlier reading that treated 0.0
  // as a CVSS "none" which won and was then floored to 0.1.
  it('treats security-severity 0.0 as absent and falls back to level', async () => {
    const req = await firstRequirement(sarifWith('error', '0.0'));
    expect(req.impact).toBe(0.7);
    expect(req.severity).toBe('high');
  });

  it('accepts a JSON number as well as the conventional string', async () => {
    const req = await firstRequirement(sarifWith('warning', 9.1));
    expect(req.impact).toBe(0.91);
    expect(req.severity).toBe('critical');
  });

  it.each([
    ['7', 0.7], ['7.', 0.7], ['7.5', 0.75], ['.5', 0.05], ['+7.5', 0.75], ['7.5e0', 0.75], ['75E-1', 0.75],
  ])('accepts the decimal form %s', async (value, impact) => {
    expect((await firstRequirement(sarifWith('note', value))).impact).toBe(impact);
  });

  it('rejects a long non-decimal score in linear time', async () => {
    const input = sarifWith('error', '1'.repeat(50_000) + 'x');
    const start = performance.now();
    const req = await firstRequirement(input);
    expect(performance.now() - start).toBeLessThan(200);
    expect(req.impact).toBe(0.7);
  });
});

describe('rules defined on tool.extensions', () => {
  // fixtures/input/codeql-extensions.sarif is real CodeQL 2.17.4 output taken
  // verbatim from SecureCodeWarrior/github-action-add-sarif-contextual-training
  // (MIT) at commit 5b832744d3228f5fdea93c403514c2457e3485c4, path
  // fixtures/codeql-extension-rules.sarif. Its tool.driver.rules is EMPTY and both
  // rules live on tool.extensions[0].rules — the shape modern CodeQL emits, in
  // which a driver-only rule map resolves nothing.
  it('resolves extension-defined rules, with everything they carry', async () => {
    const result = JSON.parse(await convertSarifToHdf(loadFixture('input', 'codeql-extensions.sarif')));
    const byId = new Map<string, {
      impact: number; severity?: string;
      descriptions?: Array<{ label: string; data: string }>;
      tags: Record<string, unknown>;
    }>(result.baselines[0].requirements.map((r: { id: string }) => [r.id, r]));

    const pathInj = byId.get('py/path-injection');
    expect(pathInj).toBeDefined();
    // The rationale is the rule's fullDescription — only a resolved rule supplies it.
    expect(pathInj!.descriptions?.find((d) => d.label === 'rationale')?.data)
      .toBe('Accessing paths influenced by users can allow an attacker to access unexpected resources.');
    expect(pathInj!.impact).toBe(0.75);
    expect(pathInj!.severity).toBe('high');
    expect(pathInj!.tags.cwe).toContain('CWE-022');
    expect(pathInj!.tags.nist).toEqual(['SI-10']);

    const cmdInj = byId.get('py/command-line-injection');
    expect(cmdInj).toBeDefined();
    expect(cmdInj!.impact).toBe(0.98);
    expect(cmdInj!.severity).toBe('critical');
    expect(cmdInj!.tags.cwe).toContain('CWE-078');
  });

  // The real CodeQL fixture's rules carry no helpUri, so the tag that only a
  // resolved rule can populate is pinned synthetically instead of left unproven.
  it('populates helpUri from a rule defined only on an extension', async () => {
    const input = JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {
          driver: { name: 'Test', version: '1.0' },
          extensions: [{
            name: 'ext',
            rules: [{
              id: 'EXT-1',
              shortDescription: { text: 'defined only by the extension' },
              helpUri: 'https://example.invalid/rules/EXT-1'
            }]
          }]
        },
        results: [{ ruleId: 'EXT-1', level: 'warning', message: { text: 'ext: description' }, locations: [] }]
      }]
    });
    const req = JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];
    expect(req.tags.helpUri).toBe('https://example.invalid/rules/EXT-1');
    expect(req.title).toBe('defined only by the extension');
  });

  // SARIF permits the same rule id on the driver and on an extension. The driver is
  // the primary tool component, so it wins; an extension must never silently shadow
  // the tool's own definition.
  it('prefers the driver rule when an extension defines the same id', async () => {
    const input = JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: 'Test',
            version: '1.0',
            rules: [{ id: 'DUP', shortDescription: { text: 'from the driver' } }]
          },
          extensions: [{ name: 'ext', rules: [{ id: 'DUP', shortDescription: { text: 'from the extension' } }] }]
        },
        results: [{ ruleId: 'DUP', level: 'warning', message: { text: 'dup: description' }, locations: [] }]
      }]
    });
    const result = JSON.parse(await convertSarifToHdf(input));
    expect(result.baselines[0].requirements[0].title).toBe('from the driver');
  });
});

describe('severity resolution (§3.27.9, §3.27.10, §3.50.3)', () => {
  const doc = (rules: string, result: string): string =>
    `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[${rules}]}},
      "results":[{"ruleId":"R1",${result},"message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.c"},"region":{"startLine":1}}}]}]}]}`;

  const req = async (rules: string, result: string) => {
    const out = JSON.parse(await convertSarifToHdf(doc(rules, result)));
    return out.baselines[0].requirements[0];
  };

  // §3.27.10: a rule's defaultConfiguration.level applies only to a result "which
  // does not itself specify a level property".
  it("honours the result's own level over the rule default", async () => {
    const r = await req('{"id":"R1","defaultConfiguration":{"level":"note"}}', '"level":"error","kind":"fail"');
    expect(r.impact).toBe(0.7);
    expect(r.tags['sarif-level']).toBe('error');
  });

  // §3.27.10: "none" means the concept of severity does not apply.
  it('honours an explicit none when nothing else specifies a severity', async () => {
    const r = await req('{"id":"R1"}', '"level":"none","kind":"informational"');
    expect(r.impact).toBe(0);
    expect(r.tags['sarif-level']).toBe('none');
  });

  // §3.27.10 defines "none" as severity not applying BECAUSE kind is not "fail", so a
  // "none" on a failing result contradicts the definition and must not be honoured.
  // Honouring it would put a reported failure in the informational band,
  // understating a real finding's severity everywhere a consumer reads it.
  it('does not honour a none carried by a failing result', async () => {
    const r = await req('{"id":"R1","defaultConfiguration":{"level":"error"}}', '"level":"none","kind":"fail"');
    expect(r.impact).toBe(0.7);
    expect(r.tags['sarif-level']).toBe('error');
    expect(r.results[0].status).toBe('failed');
  });

  // The case that actually guards the hazard: with no rule default to fall back on,
  // honouring a failing result's "none" would resolve the group to none and put a
  // reported failure at impact 0. The rule-default branch masks that.
  it('falls through to the default level for a none on a failing result', async () => {
    const r = await req('{"id":"R1"}', '"level":"none","kind":"fail"');
    expect(r.impact).toBe(0.5);
    expect(r.tags['sarif-level']).toBe('warning');
    expect(r.tags['sarif-severity-source']).toBe('fallback');
  });

  // A "none" on a passing result is only spec compliance, so it must not discard a
  // rule's declared severity.
  it('lets a rule default beat a none carried by a passing result', async () => {
    const r = await req('{"id":"R1","defaultConfiguration":{"level":"note"}}', '"level":"none","kind":"pass"');
    expect(r.impact).toBe(0.3);
    expect(r.tags['sarif-level']).toBe('note');
  });

  it('replaces tags.severity with tags.sarif-level', async () => {
    const r = await req('{"id":"R1","defaultConfiguration":{"level":"note"}}', '"kind":"fail"');
    expect(r.tags['sarif-level']).toBe('note');
    expect(r.tags).not.toHaveProperty('severity');
  });

  it.each([
    ['{"id":"R1","properties":{"security-severity":"8.6"}}', '"kind":"fail"', 'security-severity'],
    ['{"id":"R1"}', '"level":"error","kind":"fail"', 'result-level'],
    ['{"id":"R1","defaultConfiguration":{"level":"note"}}', '"kind":"fail"', 'rule-default'],
    ['{"id":"R1"}', '"kind":"fail"', 'fallback'],
  ])('records severity provenance (%#)', async (rules, result, want) => {
    const r = await req(rules, result);
    expect(r.tags['sarif-severity-source']).toBe(want);
  });

  // A note listed before an error must not present the group as a note.
  it('takes the worst failing level in a mixed group', async () => {
    const input = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1"}]}},
      "results":[
        {"ruleId":"R1","level":"note","kind":"fail","message":{"text":"low"},
          "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.c"},"region":{"startLine":1}}}]},
        {"ruleId":"R1","level":"error","kind":"fail","message":{"text":"high"},
          "locations":[{"physicalLocation":{"artifactLocation":{"uri":"b.c"},"region":{"startLine":2}}}]}]}]}`;
    const out = JSON.parse(await convertSarifToHdf(input));
    const r = out.baselines[0].requirements[0];
    expect(r.impact).toBe(0.7);
    expect(r.tags['sarif-level']).toBe('error');
  });
});

describe('per-result carriage (§3.27.2, §3.27.12, §3.27.16)', () => {
  const twoResults = (a: string, b: string): string =>
    `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "results":[${a},${b}]}]}`;
  const res = (kind: string, fp: string, uri: string) =>
    `{"ruleId":"R1","kind":"${kind}","message":{"text":"${fp}"},"partialFingerprints":{"h":"${fp}"},
      "locations":[{"physicalLocation":{"artifactLocation":{"uri":"${uri}"},"region":{"startLine":1}}}]}`;

  const firstReq = async (doc: string) => {
    const out = JSON.parse(await convertSarifToHdf(doc));
    return out.baselines[0].requirements[0];
  };

  // Results sharing a ruleId become one requirement, and everything past the first was
  // dropped. Fingerprints are the identity cross-run correlation depends on.
  it('keeps every result\'s fingerprints, not just the first', async () => {
    const r = await firstReq(twoResults(res('fail', 'first', 'a.c'), res('fail', 'second', 'b.c')));
    expect(r.results).toHaveLength(2);
    const per = r.tags['sarif-results'];
    expect(per).toHaveLength(2);
    expect(per.map((e: {partialFingerprints?: {h?: string}}) => e.partialFingerprints?.h).sort())
      .toEqual(['first', 'second']);
  });

  it('does not claim one kind for a group that mixes them', async () => {
    const r = await firstReq(twoResults(res('pass', 'p', 'a.c'), res('fail', 'f', 'b.c')));
    expect(r.tags).not.toHaveProperty('kind');
    expect(r.tags['sarif-results'].map((e: {kind: string}) => e.kind).sort()).toEqual(['fail', 'pass']);
  });

  it('keeps the aggregate kind when the group agrees', async () => {
    const r = await firstReq(twoResults(res('fail', 'a', 'a.c'), res('fail', 'b', 'b.c')));
    expect(r.tags['kind']).toBe('fail');
  });

  // ADR-0017 scoped rawSourceRecord to the result because records merged onto a
  // requirement collide and one has to be discarded — this card's defect.
  it('gives each result its own verbatim native record', async () => {
    const r = await firstReq(twoResults(res('fail', 'alpha', 'a.c'), res('fail', 'beta', 'b.c')));
    for (const [i, want] of ['alpha', 'beta'].entries()) {
      const rec = r.results[i].rawSourceRecord;
      expect(rec.mediaType).toBe('application/json');
      expect(rec.encoding).toBe('utf-8');
      expect(rec.content).toContain(want);
      expect(JSON.parse(rec.content).ruleId).toBe('R1');
      expect(rec.pointer).toBe(`/runs/0/results/${i}`);
    }
  });

  // §3.27.12: locations are not distinct occurrences, but one HDF result per location
  // is what a consumer can act on, so the source count must stay recoverable.
  it('publishes the source result count so cardinality survives the expansion', async () => {
    const doc = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},"locations":[
        {"physicalLocation":{"artifactLocation":{"uri":"a.c"},"region":{"startLine":1}}},
        {"physicalLocation":{"artifactLocation":{"uri":"b.c"},"region":{"startLine":2}}},
        {"physicalLocation":{"artifactLocation":{"uri":"c.c"},"region":{"startLine":3}}}]}]}]}`;
    const r = await firstReq(doc);
    expect(r.results).toHaveLength(3);
    expect(r.tags['sarif-source-result-count']).toBe(1);
  });
});

describe('Go/TypeScript conformance parity (§3.13.4, §3.4.5)', () => {
  // §3.13.4 makes an empty runs array conformant, and a zero-baseline HDF document is
  // schema-valid, so Go no longer rejects what this side has always accepted.
  it('accepts an empty runs array', async () => {
    const out = JSON.parse(await convertSarifToHdf('{"version":"2.1.0","runs":[]}'));
    expect(out.baselines).toEqual([]);
    expect(out.generator).toBeDefined();
  });

  // §3.4.5 permits an artifactLocation with only an index. region — which carries the
  // line and column — is a SIBLING of artifactLocation, so filtering on a truthy uri
  // discarded a position that was known.
  it('keeps the region of a uri-less location', async () => {
    const input = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":5,"startColumn":7}}}]}]}]}`;
    const req = JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];
    expect(req.results).toHaveLength(1);
    expect(req.results[0].codeDesc).toContain('LINE : 5');
    expect(req.results[0].codeDesc).toContain('COLUMN : 7');
    expect(req.results[0].codeDesc).not.toContain('URL :');
    expect(req.results[0].codeDesc).not.toBe('No source location');
    expect(req.sourceLocation.line).toBe(5);
    expect(req.sourceLocation.ref).toBeUndefined();
  });

  // SARIF 2.0's resources.rules was never reachable in Go either, because the
  // normalization required tool.driver, which 2.1 introduced. Both languages now
  // simply do not look for rules there.
  it('does not normalize SARIF 2.0 resources.rules', async () => {
    const input = `{"version":"2.0.0","runs":[{"tool":{"driver":{"name":"T"}},
      "resources":{"rules":[{"id":"R1","name":"RuleOne","defaultConfiguration":{"level":"error"}}]},
      "results":[{"ruleId":"R1","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.c"},"region":{"startLine":1}}}]}]}]}`;
    const req = JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];
    expect(req.title).toBe('m');
    expect(req.impact).toBe(0.5);
  });

  // Both languages emit a zero-offset time. Go carried the host's zone from a bare
  // time.Now(); this side has always produced Z via toISOString.
  it('emits a zero-offset timestamp', async () => {
    const input = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.c"},"region":{"startLine":1}}}]}]}]}`;
    const out = JSON.parse(await convertSarifToHdf(input));
    expect(out.timestamp).toMatch(/Z$/);
    expect(out.baselines[0].requirements[0].results[0].startTime).toMatch(/Z$/);
  });
});

describe('artifactLocation.index resolution (§3.4.5)', () => {
  const doc = (artifacts: string, loc: string): string =>
    `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "artifacts":${artifacts},
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":${loc},
          "region":{"startLine":42,"startColumn":9}}}]}]}]}`;
  const req = async (artifacts: string, loc: string) =>
    JSON.parse(await convertSarifToHdf(doc(artifacts, loc))).baselines[0].requirements[0];

  it('resolves an index to the artifact path', async () => {
    const r = await req('[{"location":{"uri":"src/indexed.c"}},{"location":{"uri":"src/other.c"}}]', '{"index":0}');
    expect(r.sourceLocation.ref).toBe('src/indexed.c');
    expect(r.results[0].codeDesc).toContain('URL : src/indexed.c');
  });

  it('selects the artifact the index names, not the first', async () => {
    const r = await req('[{"location":{"uri":"src/first.c"}},{"location":{"uri":"src/second.c"}}]', '{"index":1}');
    expect(r.sourceLocation.ref).toBe('src/second.c');
  });

  // THE TYPING HAZARD: §3.4.5 gives index a default of -1, so treating an absent one as
  // 0 would resolve every uri-less location to artifacts[0] and invent a path.
  it.each([
    ['index absent', '{}'],
    ['index -1', '{"index":-1}'],
    ['out of range', '{"index":7}'],
    ['negative other', '{"index":-5}'],
  ])('does not resolve to the first artifact when %s', async (_name, loc) => {
    const r = await req('[{"location":{"uri":"src/first.c"}}]', loc);
    expect(r.sourceLocation?.ref).toBeUndefined();
    expect(r.results[0].codeDesc).not.toContain('URL :');
    expect(r.results[0].codeDesc).toContain('LINE : 42');
  });

  it('falls back when the run carries no artifacts table', async () => {
    const input = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"index":0},
          "region":{"startLine":42,"startColumn":9}}}]}]}]}`;
    const r = JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];
    expect(r.results[0].codeDesc).not.toContain('URL :');
    expect(r.results[0].codeDesc).toContain('LINE : 42');
  });

  it('prefers an explicit uri over the index', async () => {
    const r = await req('[{"location":{"uri":"src/indexed.c"}}]', '{"uri":"src/explicit.c","index":0}');
    expect(r.sourceLocation.ref).toBe('src/explicit.c');
  });

  it('does not follow an artifact whose own location is index-addressed', async () => {
    const r = await req('[{"location":{"index":1}},{"location":{"uri":"src/real.c"}}]', '{"index":0}');
    expect(r.results[0].codeDesc).not.toContain('URL :');
    expect(r.results[0].codeDesc).toContain('LINE : 42');
  });

  // Resolution rewrites the parsed result in place, and this side builds
  // rawSourceRecord from those objects — so without a pre-resolution snapshot the record
  // would report a uri THIS CONVERTER inferred rather than what the tool wrote. Caught
  // by the Go/TS golden parity test, which Go passes because it captures unparsed bytes.
  // extractBacktrace reads code-flow step locations for their uri, and those steps may
  // be index-addressed too. Resolving only a result's own locations left a backtrace
  // entry as ":7" — an empty path with a bare line.
  it('resolves an index on a code-flow step', async () => {
    const input = `{"version":"2.1.0","runs":[{
      "tool":{"driver":{"name":"T","rules":[{"id":"R1","defaultConfiguration":{"level":"error"}}]}},
      "artifacts":[{"location":{"uri":"src/sink.c"}},{"location":{"uri":"src/flow.c"}}],
      "results":[{"ruleId":"R1","kind":"fail","message":{"text":"m"},
        "locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":42}}}],
        "codeFlows":[{"threadFlows":[{"locations":[
          {"location":{"physicalLocation":{"artifactLocation":{"index":1},"region":{"startLine":7}}}}]}]}]}]}]}`;
    const r = JSON.parse(await convertSarifToHdf(input)).baselines[0].requirements[0];
    expect(r.results[0].codeDesc).toContain('URL : src/sink.c');
    expect(r.results[0].backtrace[0]).toContain('src/flow.c');
    expect(r.results[0].backtrace[0]).not.toBe(':7');
  });

  it('keeps the inferred uri out of the native record', async () => {
    const r = await req('[{"location":{"uri":"src/indexed.c"}}]', '{"index":0}');
    expect(r.results[0].codeDesc).toContain('URL : src/indexed.c');
    const record = JSON.parse(r.results[0].rawSourceRecord.content);
    const loc = record.locations[0].physicalLocation.artifactLocation;
    expect(loc).toEqual({index: 0});
    expect(loc.uri).toBeUndefined();
  });
});

describe('worst-wins across inherited levels', () => {
  // SARIF 3.27.10 resolves a level PER FAILING RESULT -- its own level, else the rule
  // default, else warning -- and worst-wins ranks those. Ranking the raw result levels
  // instead lets an explicit note outrank the error a level-less sibling inherited.
  const doc = (ruleLevel: string | undefined, levels: (string | undefined)[]) =>
    JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {
          driver: {
            name: 'T',
            rules: [{
              id: 'R1',
              ...(ruleLevel ? {defaultConfiguration: {level: ruleLevel}} : {}),
            }],
          },
        },
        results: levels.map(l => ({
          ruleId: 'R1',
          ruleIndex: 0,
          message: {text: 'm'},
          ...(l ? {level: l} : {}),
          locations: [],
        })),
      }],
    });

  it.each([
    ['level-less failing result inherits a higher rule default', 'error', ['note', undefined], 'error', 'rule-default'],
    ['an explicit level still wins when it outranks the default', 'note', ['error', undefined], 'error', 'result-level'],
    ['no rule default: a level-less failing result falls back to warning', undefined, ['note', undefined], 'warning', 'fallback'],
    ['every failing result level-less: the rule default governs', 'error', [undefined, undefined], 'error', 'rule-default'],
  ])('%s', async (_name, ruleLevel, levels, wantLevel, wantSource) => {
    const out = JSON.parse(await convertSarifToHdf(doc(ruleLevel as string | undefined, levels as (string | undefined)[])));
    const req = out.baselines[0].requirements[0];
    expect(req.tags['sarif-level']).toBe(wantLevel);
    expect(req.tags['sarif-severity-source']).toBe(wantSource);
  });
});

describe('address locations keep only what is representable', () => {
  // physicalLocation.anyOf is [{required:[address]},{required:[artifactLocation]}], so a
  // conformant location may carry an address and no artifactLocation. Go and TypeScript
  // disagreed here on schema-valid input, in opposite directions.
  const doc = (physical: Record<string, unknown>) =>
    JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
        results: [{ruleId: 'R1', ruleIndex: 0, level: 'error', message: {text: 'm'}, locations: [{physicalLocation: physical}]}],
      }],
    });

  it('keeps the position when an address carries a region', async () => {
    const out = JSON.parse(await convertSarifToHdf(doc({address: {absoluteAddress: 4198400}, region: {startLine: 42, startColumn: 7}})));
    expect(out.baselines[0].requirements[0].results[0].codeDesc).toBe('LINE : 42 COLUMN : 7');
  });

  it('reports no location when an address carries no region', async () => {
    const out = JSON.parse(await convertSarifToHdf(doc({address: {absoluteAddress: 4198400}})));
    expect(out.baselines[0].requirements[0].results[0].codeDesc).toBe('No source location');
  });
});

describe('null location elements', () => {
  // Go decodes a null element of locations to an empty location; the rows match.
  const doc = (locations: unknown[]) => JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
      results: [{ruleId: 'R1', level: 'error', message: {text: 'm'}, locations}],
    }],
  });

  it.each([
    ['null then a real location', [null, {physicalLocation: {artifactLocation: {uri: 'src/a.c'}, region: {startLine: 3, startColumn: 5}}}], 'URL : src/a.c LINE : 3 COLUMN : 5'],
    ['only null', [null], 'No source location'],
  ] as const)('%s', async (_name, locations, want) => {
    const out = JSON.parse(await convertSarifToHdf(doc([...locations])));
    const results = out.baselines[0].requirements[0].results;
    expect(results).toHaveLength(1);
    expect(results[0].codeDesc).toBe(want);
    expectValidResults(out);
  });
});

describe('a rule with neither description', () => {
  // Nothing to put in the default description; it must still be present and empty.
  it('keeps a schema-valid empty default description', async () => {
    const out = JSON.parse(await convertSarifToHdf(JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
        results: [{ruleId: 'R1', level: 'error', message: {text: 'm'}}],
      }],
    })));
    expect(out.baselines[0].requirements[0].descriptions).toEqual([{label: 'default', data: ''}]);
    expectValidResults(out);
  });
});

describe('null location parts', () => {
  // Go decodes a JSON null location part to a nil pointer and skips it; the rows match.
  it('skips a null physicalLocation and a physicalLocation of nulls', async () => {
    const out = JSON.parse(await convertSarifToHdf(JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
        results: [{ruleId: 'R1', level: 'error', message: {text: 'm'}, locations: [
          {physicalLocation: null},
          {physicalLocation: {artifactLocation: null, region: null}},
          {physicalLocation: {artifactLocation: {uri: 'src/a.c'}, region: {startLine: 3, startColumn: 5}}},
        ]}],
      }],
    })));
    const results = out.baselines[0].requirements[0].results;
    expect(results).toHaveLength(1);
    expect(results[0].codeDesc).toBe('URL : src/a.c LINE : 3 COLUMN : 5');
  });
});

describe('rawSourceRecord numeric tokens', () => {
  // JSON.parse rounds any integer above 2^53 and re-formats 1.0, 1e5 and -0, so a
  // record built from a plain parse both diverges from its Go peer and reports a value
  // the source never contained. These are the exact tokens Go's json.Number preserves.
  const input = JSON.stringify({
    version: '2.1.0',
    runs: [{
      tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
      results: [{ruleId: 'R1', ruleIndex: 0, level: 'error', message: {text: 'm'}}],
    }],
  // properties is injected as raw text so the big integer is never a JS number here
  }).replace('"message":{"text":"m"}',
    '"message":{"text":"m"},"properties":{"big":9007199254740993,"flt":1.0,"exp":1e5,"negz":-0,"tiny":0.1}');

  it('preserves every token exactly, matching Go', async () => {
    const out = JSON.parse(await convertSarifToHdf(input));
    const content = out.baselines[0].requirements[0].results[0].rawSourceRecord.content as string;
    for (const want of ['"big":9007199254740993', '"exp":1e5', '"flt":1.0', '"negz":-0', '"tiny":0.1']) {
      expect(content).toContain(want);
    }
    expect(content).not.toContain('9007199254740992');
  });
});

describe('rawSourceRecord cardinality', () => {
  // One SARIF result with several locations expands to several HDF results sharing ONE
  // source record, so exactly one carries it. Copying it onto each made the output grow
  // with the square of the location count, since the record contains the locations array.
  it('carries the record once per source result', async () => {
    const loc = (uri: string, line: number) => ({physicalLocation: {artifactLocation: {uri}, region: {startLine: line}}});
    const input = JSON.stringify({
      version: '2.1.0',
      runs: [{
        tool: {driver: {name: 'T', rules: [{id: 'R1'}]}},
        results: [{ruleId: 'R1', ruleIndex: 0, level: 'error', message: {text: 'm'},
          locations: [loc('a.c', 1), loc('b.c', 2), loc('c.c', 3)]}],
      }],
    });
    const out = JSON.parse(await convertSarifToHdf(input));
    const rows = out.baselines[0].requirements[0].results;
    expect(rows).toHaveLength(3);
    expect(rows.filter((r: {rawSourceRecord?: unknown}) => r.rawSourceRecord !== undefined)).toHaveLength(1);
    expect(rows[0].rawSourceRecord.pointer).toBe('/runs/0/results/0');
  });
});
