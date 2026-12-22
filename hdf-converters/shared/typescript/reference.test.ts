import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import { describe, it, expect } from 'vitest';
import type { Reference } from '@mitre/hdf-schema';
import { isAbsoluteUri, referenceFor } from './reference.js';

interface ReferenceCase {
  value: string;
  member: 'url' | 'ref';
  ajv: boolean;
  why: string;
}

const here = dirname(fileURLToPath(import.meta.url));
const cases = (
  JSON.parse(readFileSync(join(here, '..', 'reference-url-cases.json'), 'utf-8')) as { cases: ReferenceCase[] }
).cases;

const ajv = new Ajv2020();
addFormats(ajv);
const ajvUri = ajv.compile<string>({ type: 'string', format: 'uri' });

function expectMember(value: string, member: 'url' | 'ref', got: Reference): void {
  expect(got).toStrictEqual(member === 'url' ? { url: value } : { ref: value });
}

// Built from URI fragments on the boundaries where ajv-formats and Go's net/url
// disagree; a fixed-seed LCG keeps the corpus identical on every run.
function referenceCorpus(n: number): string[] {
  const parts = [
    'a', '1', ':', '/', '//', '[', ']', '::1', 'v1.x', '%41', '%25', '%c3%a9', '%zz',
    '@', '?', '#', 'https', 'https://', '1.2.3.4', '01.2', 'ff', '.', '-', ':80',
    '!', "'", '~', 'fe80::1', '[::1]', '[v1.ab]', '[v1.a:b]', '[::ffff:1.2.3.4]',
    'user:pw@', '+', ' ', '|', '\\', 'é',
  ];
  let seed = 678;
  const next = (bound: number): number => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % bound;
  };
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    let s = '';
    const count = 1 + next(7);
    for (let j = 0; j < count; j++) s += parts[next(parts.length)];
    out.push(s);
  }
  return out;
}

describe('referenceFor', () => {
  it('carries a scheme-less value in ref and an absolute URL in url', () => {
    expectMember('access.redhat.com/downloads/content/package-browser', 'ref',
      referenceFor('access.redhat.com/downloads/content/package-browser'));
    expectMember('https://nvd.nist.gov/vuln/detail/CVE-2021-44228', 'url',
      referenceFor('https://nvd.nist.gov/vuln/detail/CVE-2021-44228'));
  });

  describe.each(cases)('shared case: $why', (c) => {
    it('lands in the expected member, verbatim', () => {
      expectMember(c.value, c.member, referenceFor(c.value));
      expect(isAbsoluteUri(c.value)).toBe(c.member === 'url');
    });

    it("matches the table's ajv verdict", () => {
      expect(ajvUri(c.value)).toBe(c.ajv);
    });
  });

  it('chooses url only for values ajv-formats accepts', () => {
    const values = [...referenceCorpus(100000), ...cases.map((c) => c.value)];
    const urls = values.filter((v) => isAbsoluteUri(v));
    expect(urls.length).toBeGreaterThan(0);
    expect(urls.filter((v) => !ajvUri(v))).toStrictEqual([]);
  });

  it("keeps the Go copy of ajv-formats' uri regex verbatim", () => {
    const require = createRequire(import.meta.url);
    const formats = readFileSync(require.resolve('ajv-formats/dist/formats.js'), 'utf-8');
    const upstream = /^const URI = \/(.+)\/i;$/m.exec(formats)?.[1];
    const goSource = readFileSync(join(here, '..', 'go', 'reference.go'), 'utf-8');
    const copied = /^const ajvURIPattern = `(.+)`$/m.exec(goSource)?.[1];
    expect(upstream).toBeDefined();
    expect(copied).toBe(upstream);
  });
});
