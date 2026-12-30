import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TargetType, type Component } from '@mitre/hdf-schema';
import { matchComponent, type ComponentMatch } from '../src/selector.js';
import * as engine from '../src/index.js';

interface ComponentMatchCase {
  name: string;
  resultsComponent: Component;
  systemComponents: Component[];
  expect: Pick<ComponentMatch, 'index' | 'rule' | 'reason' | 'warnings'>;
}

const table = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata', 'component-match-cases.json'), 'utf-8')
) as { cases: ComponentMatchCase[] };

// Parity: go/selector_test.go reads the same table and runs the same cases.
describe('matchComponent shared cases', () => {
  it('has cases, so the table cannot pass vacuously', () => {
    expect(table.cases.length).toBe(17);
  });

  for (const tc of table.cases) {
    it(tc.name, () => {
      const got = matchComponent(tc.resultsComponent, tc.systemComponents);
      expect(got).toEqual({ ...tc.expect, matched: tc.expect.rule !== '' });
    });
  }
});

describe('matchComponent', () => {
  it("reads the results component's own labels only", () => {
    const got = matchComponent({ type: TargetType.Host, name: 'web-01' }, [
      { type: TargetType.Host, name: 'Web tier', targetSelector: { 'labels.component': 'WebTier' } },
      { type: TargetType.Host, name: 'App tier', labels: { component: 'WebTier' } },
    ]);
    expect(got.index).toBe(-1);
    expect(got.reason).toBe('noMatch');
  });

  it('is exported from the package index', () => {
    expect(engine.matchComponent).toBe(matchComponent);
  });
});
