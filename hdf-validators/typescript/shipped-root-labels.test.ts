/**
 * Pins the shipped TypeScript validator to its Go peer on the root `labels`
 * and `externalIds` maps of hdf-results and hdf-system. Both languages read
 * ../testdata/shipped-root-labels-cases.json.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, it, expect } from 'vitest';
import { validateResults, validateSystem, type ValidationResult } from './index.js';

interface ShippedRootLabelsCase {
  name: string;
  document: 'results' | 'system';
  field: string;
  value: unknown;
  valid: boolean;
  errorField?: string;
  why: string;
}

const cases = (
  JSON.parse(
    readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'shipped-root-labels-cases.json'),
      'utf-8',
    ),
  ) as { cases: ShippedRootLabelsCase[] }
).cases;

const documents: Record<ShippedRootLabelsCase['document'], () => Record<string, unknown>> = {
  results: () => ({ baselines: [], components: [], statistics: {} }),
  system: () => ({
    name: 'Enterprise Portal Production',
    components: [
      { name: 'AppTier', type: 'application', componentId: 'f47ac10b-58cc-4372-a567-0e02b2c3d479' },
    ],
  }),
};

const validators: Record<ShippedRootLabelsCase['document'], (d: unknown) => ValidationResult> = {
  results: validateResults,
  system: validateSystem,
};

describe('shipped validator: root labels and externalIds', () => {
  it('reads the whole shared case table', () => {
    expect(cases).toHaveLength(18);
  });

  it.each(cases)('$name', (tc) => {
    const doc = { ...documents[tc.document](), [tc.field]: tc.value };
    const result = validators[tc.document](doc);
    expect(result.valid, `${tc.why}\ngot: ${JSON.stringify(result.errors)}`).toBe(tc.valid);
    if (!tc.valid) {
      expect(result.errors.map((e) => e.field)).toContain(tc.errorField);
    }
  });
});
