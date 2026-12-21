import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

import { describe, it, expect } from 'vitest';
import {
  REGION_TAG,
  asMap,
  asArr,
  carriedResultLocation,
  hasOwnLocation,
  impactOverrideInForce,
  resultLocation,
  addBaselineMetadata,
  buildHDFBlock,
  buildHDFBlockFromStatus,
  getStr,
  setIf,
  stringSlice,
  worstOfResults,
  statusOf,
  isFailing,
  firstComponent,
  firstResultStartTime,
  defaultDescription,
  firstRefURL,
  eventID,
  canonicalize,
  stringifyDocument,
  stringifyLine,
  runExport,
  firstCVE,
  epochSeconds,
  epochMillis,
  floatNumber,
  governingOverrideIndexOf,
  governingOverrideOf,
  disposition,
} from './exportmap.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

function mkResults(...statuses: string[]): Record<string, unknown> {
  return { results: statuses.map((s) => ({ status: s })) };
}

describe('exportmap status roll-up', () => {
  it('worstOfResults picks the most-significant status', () => {
    expect(worstOfResults(mkResults('passed', 'failed'))).toBe('failed');
    expect(worstOfResults(mkResults('passed', 'passed'))).toBe('passed');
    expect(worstOfResults(mkResults('error', 'passed'))).toBe('error');
    expect(worstOfResults(mkResults('notApplicable'))).toBe('notApplicable');
    expect(worstOfResults(mkResults())).toBe('notReviewed');
  });

  const governing = (status: string) => [
    { type: 'waiver', status, appliedAt: '2026-01-02T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z' },
  ];

  it('statusOf resolves rollup + overridden + suppressed via the canonical ladder', () => {
    let st = statusOf(mkResults('failed'));
    expect(st).toEqual({ raw: 'failed', rollup: 'failed', overridden: false, suppressed: false });

    // Stored effectiveStatus is an output cache and is never read: with no
    // override records the rollup stays the results roll-up.
    st = statusOf({ ...mkResults('failed'), effectiveStatus: 'passed' });
    expect(st.raw).toBe('failed'); // lossless roll-up preserved
    expect(st.rollup).toBe('failed'); // stale stored value ignored
    expect(st.overridden).toBe(false);
    expect(st.suppressed).toBe(false);

    // A governing (non-expired) override drives the rollup and suppresses.
    st = statusOf({ ...mkResults('failed'), statusOverrides: governing('passed') });
    expect(st.overridden).toBe(true);
    expect(st.rollup).toBe('passed');
    expect(st.suppressed).toBe(true); // raw-failing driven non-failing

    // override present but not governing (statusless): not suppressed
    st = statusOf({ ...mkResults('failed'), statusOverrides: [{ type: 'waiver' }] });
    expect(st.overridden).toBe(true);
    expect(st.rollup).toBe('failed');
    expect(st.suppressed).toBe(false);
  });

  it('suppressed axis: governing waiver/FP suppress, riskAdjustment stays actionable', () => {
    for (const eff of ['passed', 'notApplicable']) {
      expect(statusOf({ ...mkResults('failed'), statusOverrides: governing(eff) }).suppressed).toBe(true);
    }
    // riskAdjustment: no status override — the finding stays actionable
    const ra = statusOf({
      ...mkResults('failed'),
      statusOverrides: [{ type: 'riskAdjustment', impact: { value: 0.2 } }],
    });
    expect(ra.overridden).toBe(true);
    expect(ra.suppressed).toBe(false);
    // A notApplicable RESULT is a scope claim, not an acceptance decision, so it
    // is not suppression either — and an impact of 0 alone changes nothing.
    expect(statusOf({ ...mkResults('notApplicable'), impact: 0 }).suppressed).toBe(false);
    expect(statusOf({ ...mkResults('notApplicable'), impact: 0 }).rollup).toBe('notApplicable');
    expect(statusOf({ ...mkResults('failed'), impact: 0 }).suppressed).toBe(false);
    expect(statusOf({ ...mkResults('failed'), impact: 0 }).rollup).toBe('failed');
    // passing / errored findings are never suppressed
    expect(statusOf({ ...mkResults('passed'), statusOverrides: governing('passed') }).suppressed).toBe(false);
    expect(statusOf({ ...mkResults('error'), statusOverrides: governing('passed') }).suppressed).toBe(false);
    expect(isFailing('failed')).toBe(true);
    expect(isFailing('error')).toBe(false);
    expect(isFailing('passed')).toBe(false);
  });
});

describe('exportmap generic access', () => {
  it('asMap / asArr distinguish shapes', () => {
    expect(asMap({ a: 1 })).toEqual({ a: 1 });
    expect(asMap([1])).toBeUndefined();
    expect(asArr([1, 2])).toHaveLength(2);
    expect(asArr({})).toBeUndefined();
  });

  it('getStr returns "" for non-string / missing / undefined map', () => {
    expect(getStr({ a: 'x' }, 'a')).toBe('x');
    expect(getStr({ a: 1 }, 'a')).toBe('');
    expect(getStr(undefined, 'a')).toBe('');
  });

  it('setIf skips empty values', () => {
    const m: Record<string, unknown> = {};
    setIf(m, 'keep', 'v');
    setIf(m, 'drop', '');
    expect(m).toEqual({ keep: 'v' });
  });

  it('stringSlice coerces string or string[]', () => {
    expect(stringSlice('x')).toEqual(['x']);
    expect(stringSlice(['a', 1, 'b'])).toEqual(['a', 'b']);
    expect(stringSlice(42)).toEqual([]);
  });
});

describe('exportmap extraction', () => {
  it('pulls first component / start time / default description / ref url', () => {
    const doc = { components: [{ name: 'web' }] };
    expect(getStr(firstComponent(doc), 'name')).toBe('web');
    expect(firstComponent({})).toBeUndefined();

    const req = {
      results: [{ startTime: '2024-01-01T00:00:00Z' }],
      descriptions: [{ label: 'default', data: 'desc' }],
      refs: [{ url: 'https://x' }],
    };
    expect(firstResultStartTime(req, 'fb')).toBe('2024-01-01T00:00:00Z');
    expect(firstResultStartTime({}, 'fb')).toBe('fb');
    expect(defaultDescription(req)).toBe('desc');
    expect(firstRefURL(req)).toBe('https://x');
  });

  it('eventID joins component | baseline | control', () => {
    expect(eventID({ componentId: 'c1' }, 'base', 'V-1')).toBe('c1|base|V-1');
    expect(eventID(undefined, 'base', 'V-1')).toBe('|base|V-1');
  });
});

describe('exportmap canonical serialization', () => {
  it('canonicalize sorts keys deeply and stringifyLine leaves & unescaped', () => {
    const out = stringifyLine(canonicalize({ b: 1, a: { d: 2, c: 'x&y' } }));
    expect(out).toBe('{"a":{"c":"x&y","d":2},"b":1}');
  });
});

describe('exportmap shared driver + helpers', () => {
  it('runExport fans out one canonical line per requirement, in order', () => {
    const input = JSON.stringify({
      timestamp: '2024-01-01T00:00:00Z',
      baselines: [
        { name: 'b1', requirements: [{ id: 'A' }, { id: 'B' }] },
        { name: 'b2', requirements: [{ id: 'C' }] },
      ],
    });
    const out = runExport(input, 'test-exporter', (req, baseline, docTimestamp) => ({
      id: getStr(req, 'id'),
      baseline: getStr(baseline, 'name'),
      ts: docTimestamp,
    }));
    expect(out).toBe(
      '{"baseline":"b1","id":"A","ts":"2024-01-01T00:00:00Z"}\n' +
        '{"baseline":"b1","id":"B","ts":"2024-01-01T00:00:00Z"}\n' +
        '{"baseline":"b2","id":"C","ts":"2024-01-01T00:00:00Z"}\n',
    );
  });

  it('runExport threads doc-level context to the builder', () => {
    let seen = false;
    runExport(
      JSON.stringify({ tool: { name: 't' }, components: [{ name: 'h' }], baselines: [{ requirements: [{ id: 'X' }] }] }),
      'x',
      (_req, _baseline, _ts, tool, _generator, component) => {
        expect(getStr(tool, 'name')).toBe('t');
        expect(getStr(component, 'name')).toBe('h');
        seen = true;
        return {};
      },
    );
    expect(seen).toBe(true);
  });

  it('runExport throws on invalid/structureless input and returns "" for empty baselines', () => {
    const noop = () => ({});
    expect(() => runExport('', 'x', noop)).toThrow();
    expect(() => runExport('not json', 'x', noop)).toThrow();
    expect(() => runExport('{"foo":1}', 'x', noop)).toThrow(/missing baselines/);
    expect(runExport('{"baselines":[]}', 'x', noop)).toBe('');
  });

  it('firstCVE finds the first CVE-prefixed source (case-insensitive)', () => {
    expect(firstCVE([{ source: 'GHSA-xxxx' }, { source: 'cve-2024-1234' }])).toBe('cve-2024-1234');
    expect(firstCVE([{ source: 'NOTCVE' }])).toBe('');
    expect(firstCVE([])).toBe('');
  });

  it('epoch helpers scale the canonical parse, undefined when unparseable', () => {
    expect(epochSeconds('2024-01-01T00:00:00Z')).toBe(1704067200);
    expect(epochSeconds('')).toBeUndefined();
    expect(epochMillis('2024-01-01T00:00:00Z')).toBe(1704067200000);
    expect(epochMillis('')).toBeUndefined();
  });
});

describe('exportmap non-BMP key parity + JSONP escaping (Go byte-for-byte)', () => {
  it('preserves prototype-named JSON members as ordinary source data', () => {
    const value: unknown = JSON.parse('{"__proto__":{"source":"kept"},"constructor":null}');
    expect(stringifyLine(canonicalize(value))).toBe(
      '{"__proto__":{"source":"kept"},"constructor":null}',
    );
  });

  // Go's encoding/json sorts object keys bytewise (UTF-8), which equals
  // code-point order. A supplementary-plane key (U+1F600) has a UTF-16 lead
  // surrogate (0xD83D) that sorts BEFORE a BMP key in [0xE000,0xFFFF] under
  // JS's default .sort(), but AFTER it under UTF-8/code-point order. canonicalize
  // must match Go: expected order is a < U+E000 < U+1F600.
  it('sorts non-BMP keys in Go/UTF-8 (code-point) order, not UTF-16', () => {
    const obj = { a: 1, '': 2, '\u{1F600}': 3 };
    expect(stringifyLine(canonicalize(obj))).toBe('{"a":1,"":2,"\u{1F600}":3}');
  });

  it('escapes U+2028/U+2029 in values identically to Go', () => {
    const obj = { k: 'line sep end' };
    expect(stringifyLine(canonicalize(obj))).toBe('{"k":"line\\u2028sep\\u2029end"}');
  });
});

describe('exportmap stringifyDocument (indented JSON documents)', () => {
  // Two-space indentation, and otherwise everything stringifyLine guarantees:
  // key-sorted, & unescaped, negative zero normalized away by JSON.stringify.
  // The Go peer asserts these exact bytes in TestEncodeDocument.
  it('indents while staying byte-identical to Go EncodeDocument', () => {
    const obj = { b: [1, 'x&y'], a: { z: -0, sep: 'plain' } };
    expect(stringifyDocument(canonicalize(obj))).toBe(
      '{\n  "a": {\n    "sep": "plain",\n    "z": 0\n  },\n  "b": [\n    1,\n    "x&y"\n  ]\n}',
    );
  });

  // The Go peer asserts the same in TestEncodeDocument_RawNumberTokensSurvive.
  it('keeps RawNumber tokens bare at any indentation', () => {
    expect(stringifyDocument({ score: floatNumber(8) })).toBe('{\n  "score": 8.0\n}');
  });
});

describe('exportmap RawNumber float tokens (OCSF float_t)', () => {
  it('preserves strings that resemble numeric placeholders', () => {
    const text = '\u00019007199254740993\u0001';
    const value = { text, score: floatNumber(8) };
    expect(JSON.parse(stringifyLine(value))).toEqual({ text, score: 8 });
    expect(JSON.parse(stringifyDocument(value))).toEqual({ text, score: 8 });
    expect(stringifyLine(value)).toContain('"score":8.0');
  });

  it('floatNumber renders a bare decimal token, byte-identical to Go json.Number', () => {
    expect(stringifyLine({ base_score: floatNumber(0) })).toBe('{"base_score":0.0}');
    expect(stringifyLine({ base_score: floatNumber(7.5) })).toBe('{"base_score":7.5}');
    expect(stringifyLine({ base_score: floatNumber(8) })).toBe('{"base_score":8.0}');
    expect(stringifyLine({ base_score: floatNumber(10) })).toBe('{"base_score":10.0}');
    // canonicalize preserves the wrapper (does not treat it as an object to sort)
    expect(stringifyLine(canonicalize({ base_score: floatNumber(8) }))).toBe('{"base_score":8.0}');
    // a normal string containing digits is untouched (marker cannot collide)
    expect(stringifyLine({ desc: 'score 10 ok' })).toBe('{"desc":"score 10 ok"}');
  });
});

// Parity: TestGoverningOverrideIndex_MapShaped in shared/go/exportmap.
// The map-shaped resolver for the exporters that work on generically-parsed
// JSON. Same rule as the typed twin: most recently applied non-expired override,
// never array position — this repo's writers append, so position is the opposite
// of recency on a document amended twice.
describe('governingOverrideIndexOf', () => {
  const older = {
    type: 'waiver', status: 'passed', reason: 'older',
    appliedAt: '2024-06-01T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z',
  };
  const newer = {
    type: 'riskAdjustment', reason: 'newer',
    appliedAt: '2025-01-01T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z',
  };
  const expired = {
    type: 'riskAdjustment', reason: 'expired',
    appliedAt: '2026-01-01T00:00:00Z', expiresAt: '2020-01-01T00:00:00Z',
  };
  const NOW = '2026-06-01T00:00:00Z';

  it('takes the newest even when append put it last', () => {
    expect(governingOverrideIndexOf([older, newer], NOW)).toBe(1);
  });

  it('gives the same answer in the order the schema used to ask for', () => {
    expect(governingOverrideIndexOf([newer, older], NOW)).toBe(0);
  });

  it('never lets an expired override govern, however recently applied', () => {
    expect(governingOverrideIndexOf([older, newer, expired], NOW)).toBe(1);
  });

  it('returns -1 when there is nothing to govern', () => {
    expect(governingOverrideIndexOf([], NOW)).toBe(-1);
  });

  // The robustness guarantee the Go comment states: a malformed override must
  // not govern and must not take a whole document's conversion down.
  it('skips an entry that is not an object rather than throwing', () => {
    expect(governingOverrideIndexOf(['not an object', newer], NOW)).toBe(1);
    expect(governingOverrideIndexOf([null, undefined, 42], NOW)).toBe(-1);
    expect(governingOverrideOf([older, newer], NOW)?.reason).toBe('newer');
  });
});

// Parity: TestDisposition_FallbackBoundary in shared/go/exportmap.
describe('disposition', () => {
  const governing = {
    type: 'riskAdjustment', reason: 'r',
    appliedAt: '2025-01-01T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z',
  };
  const expired = {
    type: 'waiver', reason: 'r',
    appliedAt: '2024-01-01T00:00:00Z', expiresAt: '2020-01-01T00:00:00Z',
  };
  const NOW = '2026-06-01T00:00:00Z';

  it('lets the governing override beat a disagreeing stored field', () => {
    expect(disposition({ disposition: 'waiver', statusOverrides: [governing] }, NOW)).toBe('riskAdjustment');
  });

  it('falls back to the stored field only when there are no overrides at all', () => {
    expect(disposition({ disposition: 'waiver' }, NOW)).toBe('waiver');
  });

  // The boundary that matters: an expired override still means the document
  // carries overrides, so it suppresses the fallback rather than triggering it.
  it('lets an expired override suppress the fallback', () => {
    expect(disposition({ disposition: 'waiver', statusOverrides: [expired] }, NOW)).toBe('');
  });

  it('yields empty for nothing at all, and for a type-less override', () => {
    expect(disposition({}, NOW)).toBe('');
    expect(disposition({ statusOverrides: [{ reason: 'r' }] }, NOW)).toBe('');
  });
});

interface ExportmapStatusCase {
  name: string;
  note: string;
  want: { raw: string; rollup: string; overridden: boolean; suppressed: boolean };
  requirement: Record<string, unknown>;
}

const statusCases = (
  JSON.parse(readFileSync(join(__dirname, '..', 'exportmap-status-cases.json'), 'utf-8')) as {
    cases: ExportmapStatusCase[];
  }
).cases;

// statusOf builds the canonical override input from raw JSON itself rather than
// through the requirement bridge, so the Go zero time has to be normalized here
// too or the suppression axis flips between languages on the same document.
describe('statusOf: shared Go/TypeScript case table', () => {
  it.each(statusCases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    expect(statusOf(c.requirement), c.note).toEqual(c.want);
  });
});

describe('buildHDFBlock — requirement fields the bag used to drop', () => {
  it('keeps the raw verdict distinct from the effective rollup', () => {
    const fixture = JSON.parse(readFileSync(join(__dirname, '../../converters/hdf-to-ecs/fixtures/input/override.json'), 'utf8'));
    const req = fixture.baselines[0].requirements[0];
    const status = statusOf(req);
    expect(status).toEqual({ raw: 'failed', rollup: 'passed', overridden: true, suppressed: true });
    const hdf = buildHDFBlockFromStatus(req, fixture.baselines[0], status, undefined, undefined, '0.1.0');
    expect(hdf.status).toBe('failed');
    expect(hdf.effective_status).toBe('passed');
    expect(hdf.overridden).toBe(true);
    expect(hdf.suppressed).toBe(true);
  });

  // Schema-valid on Evaluated_Requirement but absent from the passthrough map, so
  // every exporter using this block dropped them. Asserted by value: a presence-only
  // check passes when the wrong value is carried.
  it('carries all five', () => {
    const req = {
      id: 'V-2',
      evidence: [{ type: 'log', data: 'bG9n' }],
      effectiveChecksum: { algorithm: 'sha256', value: 'abc' },
      controlType: 'technical',
      verificationMethod: 'automated',
      applicability: 'required',
    };
    const hdf = buildHDFBlockFromStatus(req, { name: 'b' }, { raw: 'passed', overridden: false, suppressed: false }, undefined, undefined, '0.1.0');

    expect(hdf.evidence).toEqual([{ type: 'log', data: 'bG9n' }]);
    expect(hdf.effective_checksum).toEqual({ algorithm: 'sha256', value: 'abc' });
    expect(hdf.control_type).toBe('technical');
    expect(hdf.verification_method).toBe('automated');
    expect(hdf.applicability).toBe('required');
  });

  // externalReferences is declared on Requirement_Core, which Evaluated_Requirement
  // composes, so it is a requirement field as well as a document-root one.
  it('carries requirement-level externalReferences', () => {
    const refs = [{ sourceName: 'NVD', href: 'https://nvd.nist.gov/vuln/detail/CVE-2021-1', kind: 'advisory' }];
    const hdf = buildHDFBlockFromStatus({ id: 'V-4', externalReferences: refs }, { name: 'b' }, { raw: 'passed', overridden: false, suppressed: false }, undefined, undefined, '0.1.0');
    expect(hdf.external_references).toEqual(refs);
  });

  it('adds no empty keys when the requirement omits them', () => {
    const hdf = buildHDFBlockFromStatus({ id: 'V-3' }, { name: 'b' }, { raw: 'passed', overridden: false, suppressed: false }, undefined, undefined, '0.1.0');
    for (const k of ['evidence', 'effective_checksum', 'control_type', 'verification_method', 'applicability']) {
      expect(k in hdf, `absent field ${k} must not appear`).toBe(false);
    }
  });
});

describe('addBaselineMetadata', () => {
  // Integrity goes whole: a consumer verifying a profile hash needs the
  // algorithm and any signature with it.
  it('carries the declared baseline fields by value', () => {
    const integrity = {
      algorithm: 'sha256',
      checksum: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      signature: 'MEUCIQ',
      signedBy: 'release@example.com',
    };
    const hdf: Record<string, unknown> = {};
    addBaselineMetadata(hdf, { name: 'b', title: 'B Baseline', version: '2.1.0', integrity });
    expect(hdf).toEqual({ baseline_title: 'B Baseline', baseline_version: '2.1.0', baseline_integrity: integrity });
  });

  it('omits what the baseline lacks', () => {
    const hdf: Record<string, unknown> = {};
    addBaselineMetadata(hdf, { name: 'b' });
    expect(hdf).toEqual({});
  });
});

describe('buildHDFBlock — deprecated three-argument form', () => {
  it('produces exactly what the Status form does', () => {
    const req = { id: 'V-9', effectiveStatus: 'passed', impact: 0.7, tags: { nist: ['AC-1'] } };
    const baseline = { name: 'b' };
    for (const st of [
      { raw: 'failed', rollup: 'passed', overridden: true, suppressed: true },
      { raw: 'passed', rollup: 'passed', overridden: false, suppressed: false },
      { raw: 'error', rollup: 'error', overridden: true, suppressed: false },
    ]) {
      const want = buildHDFBlockFromStatus(req, baseline, st, { name: 'g' }, { name: 't' }, '0.1.0');
      const got = buildHDFBlock(req, baseline, st.raw, st.overridden, st.suppressed, { name: 'g' }, { name: 't' }, '0.1.0');
      expect(got).toEqual(want);
    }
  });
});

it('sorts numeric-looking member names by code point, matching Go map encoding', () => {
  const value = JSON.parse('{"2":"two","10":"ten","nested":{"3":true,"20":null}}');
  expect(stringifyLine(canonicalize(value))).toBe('{"10":"ten","2":"two","nested":{"20":null,"3":true}}');
});

// Mirrors TestResultLocation_* in go/exportmap/location_test.go.
describe('resultLocation', () => {
  it('prefers the location carried for that result', () => {
    const req = {
      sourceLocation: { ref: 'first.go', line: 1 },
      tags: {
        [REGION_TAG]: { endLine: 9, sourceLanguage: 'go' },
        'sarif-results': [
          { location: { ref: 'first.go', region: { startLine: 1 } } },
          { location: { ref: 'second.go', region: { startLine: 7, endLine: 8, snippet: { text: 'x := 1' } } } },
        ],
      },
    };
    const { source, region } = resultLocation(req, 1);
    expect(getStr(source, 'ref')).toBe('second.go');
    expect(region).toEqual({ startLine: 7, endLine: 8, sourceLanguage: 'go', snippet: { text: 'x := 1' } });
  });

  // Mirrors Go's TestResultLocation_PrefersTheResultsOwnSourceLocation.
  it("prefers the result's own sourceLocation, then sarif-results, then the requirement's", () => {
    const req = {
      sourceLocation: { ref: 'src/a.ts', line: 7 },
      tags: {
        [REGION_TAG]: { startLine: 7, endLine: 8, sourceLanguage: 'typescript' },
        'sarif-results': [{}, { location: { ref: 'src/c.ts', region: { startLine: 3 } } }],
      },
      results: [
        { status: 'failed' },
        { status: 'failed', sourceLocation: { ref: 'src/b.ts', line: 9 } },
        { status: 'failed', sourceLocation: { ref: 'src/d.ts' } },
      ],
    };
    const own = resultLocation(req, 1);
    expect(own.source).toEqual({ ref: 'src/b.ts', line: 9 });
    expect(own.region).toEqual({ startLine: 9, sourceLanguage: 'typescript' });
    const noLine = resultLocation(req, 2);
    expect(getStr(noLine.source, 'ref')).toBe('src/d.ts');
    expect(noLine.region).toEqual({ sourceLanguage: 'typescript' });
    expect(getStr(resultLocation(req, 0).source, 'ref')).toBe('src/a.ts');
  });

  // Mirrors TestHasOwnLocation.
  it('says whether a result carries a location of its own', () => {
    const req = {
      sourceLocation: { ref: 'src/a.ts', line: 7 },
      tags: { 'sarif-results': [{}, { location: { ref: 'src/c.ts' } }] },
      results: [
        { status: 'failed', sourceLocation: {} },
        { status: 'failed' },
        { status: 'failed', sourceLocation: { ref: 'src/b.ts' } },
        'not a result',
      ],
    };
    expect(hasOwnLocation(req, 0)).toBe(false);
    expect(hasOwnLocation(req, 1)).toBe(true);
    expect(hasOwnLocation(req, 2)).toBe(true);
    expect(hasOwnLocation(req, 3)).toBe(false);
    expect(hasOwnLocation(req, -1)).toBe(false);
    expect(hasOwnLocation({}, 0)).toBe(false);
  });

  it('falls back to sourceLocation and the region tag, dropping positions that are not whole', () => {
    const req = {
      sourceLocation: { ref: 'app.py', line: 12 },
      tags: { [REGION_TAG]: { endLine: 14, startColumn: 2.5, endColumn: -1, snippet: { text: 'eval(x)' } } },
    };
    const { source, region } = resultLocation(req, 3);
    expect(getStr(source, 'ref')).toBe('app.py');
    expect(region).toEqual({ startLine: 12, endLine: 14, snippet: { text: 'eval(x)' } });
  });

  it('finds nothing when nothing was carried', () => {
    const { source, region } = resultLocation({ tags: { 'sarif-results': 'not a list' } }, 0);
    expect(source).toBeUndefined();
    expect(region).toEqual({});
    expect(carriedResultLocation({}, 0)).toBeUndefined();
    expect(carriedResultLocation({ tags: { 'sarif-results': ['x'] } }, 0)).toBeUndefined();
    expect(carriedResultLocation({ tags: { 'sarif-results': [{}] } }, 0)).toBeUndefined();
    expect(carriedResultLocation({ tags: { 'sarif-results': [] } }, -1)).toBeUndefined();
  });
});

// Mirrors TestImpactOverrideInForce in go/exportmap/location_test.go.
describe('impactOverrideInForce', () => {
  const override = (appliedAt: string, expiresAt: string, impact?: unknown) => ({
    type: 'riskAdjustment',
    appliedAt,
    expiresAt,
    ...(impact === undefined ? {} : { impact: { value: impact } }),
  });
  it('is the governing re-score, ignoring newer overrides that carry none', () => {
    const req = {
      statusOverrides: [
        override('2020-01-01T00:00:00Z', '2099-12-31T00:00:00Z', 0.2),
        override('2021-01-01T00:00:00Z', '2099-12-31T00:00:00Z'),
        'not an override',
        { appliedAt: '2022-01-01T00:00:00Z', expiresAt: '2099-12-31T00:00:00Z', impact: 0.9 },
      ],
    };
    expect(impactOverrideInForce(req)).toBeCloseTo(0.2, 9);
  });
  it('is undefined when the re-score lapsed or there is none', () => {
    expect(impactOverrideInForce({ statusOverrides: [override('2019-01-01T00:00:00Z', '2020-01-01T00:00:00Z', 0.9)] })).toBeUndefined();
    expect(impactOverrideInForce({})).toBeUndefined();
  });
});
