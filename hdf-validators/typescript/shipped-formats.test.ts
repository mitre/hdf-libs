/**
 * Pins the shipped TypeScript validator to its Go peer on JSON Schema `format`.
 *
 * The two are a public API pair: a document one accepts, the other must accept.
 * gojsonschema's format checkers broke that in four ways at once — rejecting an
 * uppercase UUID and a lowercase RFC 3339 `t`, rejecting a legal leap second,
 * and accepting a bare date as a date-time — so `hdf validate` disagreed with
 * validateResults on documents that are valid HDF. Both languages read
 * ../testdata/shipped-format-cases.json, which names the RFC clause settling
 * each case.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { escapeFirstSegmentColon, isUri, isUriReference, validateResults } from './index.js';

interface ShippedFormatCase {
  name: string;
  field: 'componentId' | 'startTime' | 'systemRef' | 'repositoryUrl';
  value: string;
  valid: boolean;
  why: string;
}

const cases = (
  JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'shipped-format-cases.json'),
      'utf-8',
    ),
  ) as { cases: ShippedFormatCase[] }
).cases;

function componentsFor(tc: ShippedFormatCase): Record<string, unknown>[] {
  if (tc.field === 'componentId') return [{ componentId: tc.value, type: 'host', name: 'h' }];
  if (tc.field === 'repositoryUrl') return [{ type: 'repository', name: 'r', url: tc.value }];
  return [];
}

/**
 * Places the case's value at a real format-bearing site in hdf-results: systemRef
 * at the root is uri-reference, and a repository component's url is uri.
 */
function documentFor(tc: ShippedFormatCase): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    baselines: [
      {
        name: 'Format Test Baseline',
        integrity: { algorithm: 'sha256', checksum: 'abc123' },
        requirements: [
          {
            id: 'SV-1',
            impact: 0.5,
            tags: {},
            descriptions: [{ label: 'default', data: 'Test' }],
            results: [
              {
                status: 'passed',
                codeDesc: 'Test',
                startTime: tc.field === 'startTime' ? tc.value : '2025-01-01T00:00:00Z',
              },
            ],
          },
        ],
      },
    ],
    components: componentsFor(tc),
    statistics: {},
  };
  if (tc.field === 'systemRef') doc.systemRef = tc.value;
  return doc;
}

describe('shipped validators agree on format', () => {
  it('covers every format-bearing field', () => {
    expect(new Set(cases.map((c) => c.field))).toEqual(
      new Set(['componentId', 'startTime', 'systemRef', 'repositoryUrl']),
    );
  });

  it.each(cases.map((c) => [c.name, c] as const))('%s', (_name, tc) => {
    const result = validateResults(documentFor(tc));
    expect(result.valid, `${tc.why}\ngot: ${JSON.stringify(result.errors ?? [])}`).toBe(tc.valid);
  });
});

describe('isUri and isUriReference agree with the schema format', () => {
  const checks = { systemRef: isUriReference, repositoryUrl: isUri } as const;
  const rows = cases.filter((c): c is ShippedFormatCase & { field: keyof typeof checks } =>
    c.field in checks,
  );

  it('the table carries the uri-reference and uri cases', () => {
    expect(rows.filter((c) => c.field === 'systemRef')).toHaveLength(33);
    expect(rows.filter((c) => c.field === 'repositoryUrl')).toHaveLength(9);
  });

  it.each(rows.map((c) => [c.name, c] as const))('%s', (_name, tc) => {
    const verdict = checks[tc.field](tc.value);
    expect(verdict, tc.why).toBe(tc.valid);
    expect(verdict, 'the exported check and the schema validator must agree').toBe(
      validateResults(documentFor(tc)).valid,
    );
  });
});

interface FirstSegmentColonCase {
  name: string;
  input: string;
  escaped: string;
  why: string;
}

const colonCases = (
  JSON.parse(
    readFileSync(
      join(
        dirname(fileURLToPath(import.meta.url)),
        '..',
        'testdata',
        'first-segment-colon-cases.json',
      ),
      'utf-8',
    ),
  ) as { cases: FirstSegmentColonCase[] }
).cases;

/**
 * Pins escapeFirstSegmentColon to its Go peer. The rule lived in three places
 * before — the SARIF exporter in both languages and the CLI's evidence reference
 * encoder — each with its own copy and its own prose for it.
 */
describe('escapeFirstSegmentColon matches the shared table', () => {
  it.each(colonCases.map((c) => [c.name, c] as const))('%s', (_name, tc) => {
    const got = escapeFirstSegmentColon(tc.input);
    expect(got, tc.why).toBe(tc.escaped);
    // A row whose escaped form is not a uri-reference is itself wrong. Not airtight —
    // 'a:b' left bare would pass here, as an absolute URI with scheme 'a' — so the
    // equality above is what carries the spec.
    expect(isUriReference(got), `${tc.why}: ${got} is not a uri-reference`).toBe(true);
    expect(escapeFirstSegmentColon(got), 'must be idempotent').toBe(got);
  });
});
