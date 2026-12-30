// Component matcher (peer of hdf-engine/go/selector.go; ADR-0029 Decision 5).

import type { Component } from '@mitre/hdf-schema';
import { compareCodePoint } from '@mitre/hdf-utilities';

/** The rule that matched; '' when none gave exactly one. */
export type MatchRule = '' | 'componentId' | 'targetSelector' | 'soleComponent';

/** Why no system component matched; '' on a match. */
export type NoMatchReason = '' | 'noMatch' | 'ambiguous';

/** Outcome of matchComponent. index is the matched system component's position, or -1. */
export interface ComponentMatch {
  index: number;
  rule: MatchRule;
  reason: NoMatchReason;
  matched: boolean;
  warnings: string[];
}

const SELECTOR_LABEL_PREFIX = 'labels.';

/**
 * Matches a results component to one of a system's components: by the same
 * componentId, then by targetSelector read as labels.<key> pairs (AND) against the
 * results component's own labels, then by the system's only component, stopping at
 * the first rule that gives exactly one. A selector with any other key form matches
 * nothing and is warned; no match or several is warned too.
 */
export function matchComponent(results: Component, system: Component[]): ComponentMatch {
  const warnings: string[] = [];
  const steps: [Exclude<MatchRule, ''>, () => number[]][] = [
    ['componentId', () => byComponentId(results, system)],
    ['targetSelector', () => bySelector(results, system, warnings)],
    ['soleComponent', () => (system.length === 1 ? [0] : [])],
  ];

  let ambiguous: { found: number[]; rule: MatchRule } | undefined;
  for (const [rule, candidates] of steps) {
    const found = candidates();
    const [only] = found;
    if (only !== undefined && found.length === 1) {
      return { index: only, rule, reason: '', matched: true, warnings };
    }
    if (found.length > 1 && ambiguous === undefined) ambiguous = { found, rule };
  }

  if (ambiguous !== undefined) {
    const { found } = ambiguous;
    const names = system
      .filter((_, i) => found.includes(i))
      .map((c) => quoted(c.name))
      .join(', ');
    warnings.push(
      `results component ${describeComponent(results)}: matches ${String(ambiguous.found.length)} ` +
        `system components by ${ambiguous.rule} (${names}), so only the system's root values apply`
    );
    return { index: -1, rule: '', reason: 'ambiguous', matched: false, warnings };
  }
  warnings.push(
    `results component ${describeComponent(results)}: matches no system component, ` +
      "so only the system's root values apply"
  );
  return { index: -1, rule: '', reason: 'noMatch', matched: false, warnings };
}

function byComponentId(results: Component, system: Component[]): number[] {
  const id = results.componentId;
  if (id === undefined || id === '') return [];
  return system.flatMap((c, i) => (c.componentId === id ? [i] : []));
}

function bySelector(results: Component, system: Component[], warnings: string[]): number[] {
  return system.flatMap((c, i) => (selectorMatches(c, results.labels ?? {}, warnings) ? [i] : []));
}

// An empty selector matches nothing: AND over no pairs is vacuously true and
// would claim every results component.
function selectorMatches(c: Component, labels: Record<string, string>, warnings: string[]): boolean {
  const selector = c.targetSelector ?? {};
  const keys = Object.keys(selector).sort(compareCodePoint);
  if (keys.length === 0) return false;

  let valid = true;
  let matches = true;
  for (const key of keys) {
    const label = key.startsWith(SELECTOR_LABEL_PREFIX) ? key.slice(SELECTOR_LABEL_PREFIX.length) : '';
    if (label === '') {
      valid = false;
      warnings.push(
        `system component ${describeComponent(c)}: targetSelector key ${quoted(key)} ` +
          'is not of the form labels.<key>, so the selector matches nothing'
      );
      continue;
    }
    if (labels[label] !== selector[key]) matches = false;
  }
  return valid && matches;
}

function describeComponent(c: Component): string {
  const id = c.componentId;
  return id === undefined || id === '' ? quoted(c.name) : `${quoted(c.name)} (componentId ${id})`;
}

function quoted(s: string): string {
  return `"${s}"`;
}
