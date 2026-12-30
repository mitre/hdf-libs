import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Component, HDFResults, HDFSystem } from '@mitre/hdf-schema';
import { effectiveLabelsOf, resolveEffectiveLabels } from '../src/index.js';
import type { EffectiveLabels, LabelSet } from '../src/index.js';

const testdata = join(dirname(fileURLToPath(import.meta.url)), '..', 'testdata');

// The same table go/labels_test.go reads, so the two languages cannot disagree
// about which value a component sees or whether it was inherited.
interface EffectiveLabelsCases {
  cases: { name: string; root: LabelSet; components: LabelSet[]; want: EffectiveLabels[] }[];
}
const table = JSON.parse(
  readFileSync(join(testdata, 'effective-labels-cases.json'), 'utf-8'),
) as EffectiveLabelsCases;

function components(sets: LabelSet[]): Component[] {
  return sets.map((s) => ({ name: 'c', type: 'host', labels: s.labels, externalIds: s.externalIds }) as Component);
}

describe('resolveEffectiveLabels', () => {
  it('has cases to run', () => {
    expect(table.cases.length).toBe(13);
  });

  it.each(table.cases)('$name', ({ root, components: comps, want }) => {
    expect(comps.map((c) => resolveEffectiveLabels(root, c))).toEqual(want);
  });

  it('leaves its inputs unchanged and shares no object with them', () => {
    const root: LabelSet = { labels: { system: 'Portal-Prod' }, externalIds: { emass: '1234' } };
    const comp: LabelSet = { labels: { role: 'web' } };
    const got = resolveEffectiveLabels(root, comp);

    expect(comp).toEqual({ labels: { role: 'web' } });
    expect(root).toEqual({ labels: { system: 'Portal-Prod' }, externalIds: { emass: '1234' } });
    got.labels.role = { value: 'changed', inherited: false };
    expect(comp.labels?.role).toBe('web');
  });

  it('keeps a __proto__ key as an own property, not a prototype', () => {
    const root = JSON.parse('{"labels":{"__proto__":"root-value"}}') as LabelSet;
    const got = resolveEffectiveLabels(root, {});
    expect(Object.getPrototypeOf(got.labels)).toBe(Object.prototype);
    expect(Object.keys(got.labels)).toEqual(['__proto__']);
  });
});

describe('effectiveLabelsOf', () => {
  it.each(table.cases)('results: $name', ({ root, components: comps, want }) => {
    const doc = { ...root, components: components(comps) } as unknown as HDFResults;
    expect(effectiveLabelsOf(doc)).toEqual(want);
  });

  it.each(table.cases)('system: $name', ({ root, components: comps, want }) => {
    const doc = { name: 'sys', ...root, components: components(comps) } as unknown as HDFSystem;
    expect(effectiveLabelsOf(doc)).toEqual(want);
  });

  it('returns no entries for a results document without a components key', () => {
    const doc = { labels: { system: 'Portal-Prod' } } as unknown as HDFResults;
    expect(effectiveLabelsOf(doc)).toEqual([]);
  });
});
