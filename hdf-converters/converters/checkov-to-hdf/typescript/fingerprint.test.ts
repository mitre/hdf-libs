import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { describe, it, expect } from 'vitest';
import { checkovFingerprint } from './fingerprint.js';

const fp = checkovFingerprint.fingerprint;
const QUIET = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures', 'input', 'quiet.json');

function withResults(results: unknown): unknown {
  return { check_type: 'terraform', results, summary: { checkov_version: '3.4.15' } };
}

describe('checkov fingerprint', () => {
  it('detects --quiet output, which has failed_checks and no passed_checks', () => {
    const quiet: unknown = JSON.parse(readFileSync(QUIET, 'utf-8'));
    expect(fp(quiet)).toBe(1.0);
    expect(fp([quiet])).toBe(1.0);
  });

  it.each([
    ['passed only', { passed_checks: [] }, 1.0],
    ['failed only', { failed_checks: [] }, 1.0],
    ['neither', { skipped_checks: [] }, 0],
    ['failed not an array', { passed_checks: [], failed_checks: {} }, 0],
    ['passed not an array', { passed_checks: null, failed_checks: [] }, 0],
  ])('scores results with %s', (_name, results, want) => {
    expect(fp(withResults(results))).toBe(want);
  });
});
