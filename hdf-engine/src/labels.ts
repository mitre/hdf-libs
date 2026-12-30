// Effective labels and external IDs: root values apply to every component and a
// component's own value wins per key, resolved on read so the root is never
// copied into components. Parity: go/labels.go, one shared case table.

import type { HDFResults, HDFSystem } from '@mitre/hdf-schema';

/** The labels and external IDs authored at one level: a document root or a component. */
export interface LabelSet {
  labels?: Record<string, string>;
  externalIds?: Record<string, string>;
}

/** One key's value as a component sees it; `inherited` when it came from the root. */
export interface EffectiveValue {
  value: string;
  inherited: boolean;
}

/** A component's labels and external IDs with the root's values applied. */
export interface EffectiveLabels {
  labels: Record<string, EffectiveValue>;
  externalIds: Record<string, EffectiveValue>;
}

function resolveEffectiveMap(
  root: Record<string, string> | undefined,
  own: Record<string, string> | undefined,
): Record<string, EffectiveValue> {
  // A Map, then fromEntries: assigning a "__proto__" key on a plain object would
  // set its prototype instead of adding the key.
  const out = new Map<string, EffectiveValue>();
  for (const [k, v] of Object.entries(root ?? {})) out.set(k, { value: v, inherited: true });
  for (const [k, v] of Object.entries(own ?? {})) out.set(k, { value: v, inherited: false });
  return Object.fromEntries(out);
}

/**
 * Applies the root's values to one component: a root value applies unless the
 * component has its own value for the same key. Neither input is modified.
 */
export function resolveEffectiveLabels(root: LabelSet, component: LabelSet): EffectiveLabels {
  return {
    labels: resolveEffectiveMap(root.labels, component.labels),
    externalIds: resolveEffectiveMap(root.externalIds, component.externalIds),
  };
}

/**
 * The effective labels and external IDs of each component of a results or system
 * document, in component order.
 */
export function effectiveLabelsOf(doc: HDFResults | HDFSystem): EffectiveLabels[] {
  const root: LabelSet = { labels: doc.labels, externalIds: doc.externalIds };
  return (doc.components ?? []).map((c) => resolveEffectiveLabels(root, c));
}
