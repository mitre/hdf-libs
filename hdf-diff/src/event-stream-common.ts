import { compareCodePoint } from '@mitre/hdf-utilities';
import { foldEffectiveState } from './effective-checksum.js';

type Doc = Record<string, unknown>;

/** Extract the priorChecksum hex from an event ('' when null/absent). */
/**
 * The entries an event's `after` carries, or null when it carries none a caller
 * can use. `after` holds every entry of the requirement id; before the fold it
 * was one object, so a stream written by an older producer still reaches the
 * chainGap warning its callers emit instead of refusing the whole run. Go gets
 * this from unmarshalling into []map, which fails softly the same way.
 */
export function afterEntries(ev: Doc): Doc[] | null {
  const after = ev['after'];
  if (!Array.isArray(after)) {
    return null;
  }
  const entries = after.filter((e) => e !== null && typeof e === 'object' && !Array.isArray(e));
  return entries.length === after.length ? (entries as Doc[]) : null;
}

export function eventPriorValue(ev: Doc): string {
  const prior = ev['priorChecksum'] as { value?: string } | null | undefined;
  return prior?.value ?? '';
}

/** Effective checksum of a requirement ('' when absent). */
export async function requirementChecksum(
  reqs: readonly Doc[] | null,
  referenceTimestamp: string,
): Promise<string> {
  if (!reqs || reqs.length === 0) return '';
  // Folded, because an event's key covers every entry it carries: the chain link has to be
  // the value foldEffectiveState gives the seed's entries for that id.
  const folded = await foldEffectiveState(reqs, referenceTimestamp);
  return folded ? folded.checksum.value : '';
}

/**
 * Drop duplicate (source, eventId) deliveries — the fold contract's
 * idempotency key (ADR-0005 §4). Go parity: dedupEvents.
 */
export function dedupEvents(events: Doc[]): Doc[] {
  const seen = new Set<string>();
  const deduped: Doc[] = [];
  for (const ev of events) {
    if (!ev) continue;
    const key = `${String(ev['source'])}|${String(ev['eventId'])}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(ev);
  }
  return deduped;
}

/**
 * Group events per entity key, each chain ordered by sequence (eventId
 * tie-break), keys sorted for deterministic iteration. Go parity:
 * groupEventChains.
 */
export function groupEventChains(events: Doc[]): { byKey: Map<string, Doc[]>; keys: string[] } {
  const byKey = new Map<string, Doc[]>();
  for (const ev of events) {
    const id = ev['requirementId'] as string;
    const chain = byKey.get(id) ?? [];
    chain.push(ev);
    byKey.set(id, chain);
  }
  const keys = [...byKey.keys()].sort(compareCodePoint);
  for (const [, chain] of byKey) {
    chain.sort((a, b) => {
      const seqA = a['sequence'] as number;
      const seqB = b['sequence'] as number;
      if (seqA !== seqB) return seqA - seqB;
      return compareCodePoint(String(a['eventId']), String(b['eventId']));
    });
  }
  return { byKey, keys };
}

/**
 * Walk a per-key chain's priorChecksum links from the seed posture forward,
 * reporting anomalies through keyWarn. Best-effort: expiry anchored to each
 * event's occurrence time. Unanchored chains (key not in seed, first event
 * not new) are left to the caller's application outcome. Go parity:
 * verifyEventChain.
 */
export async function verifyEventChain(
  chain: Doc[],
  seedReqs: readonly Doc[] | null,
  inSeed: boolean,
  keyWarn: (kind: string, message: string) => void,
): Promise<void> {
  const first = chain[0];
  if (!first) return;
  if (!inSeed && first['state'] !== 'new') return;

  let expected = '';
  if (seedReqs && seedReqs.length > 0) {
    expected = await requirementChecksum(seedReqs, first['timestamp'] as string);
  }
  for (const ev of chain) {
    const prior = eventPriorValue(ev);
    if (ev['state'] === 'new') {
      if (inSeed) {
        keyWarn('newOnExisting', 'state new for a key already present in the seed');
      } else if (prior !== '') {
        keyWarn('chainGap', 'new-state event carries a non-null priorChecksum');
      }
    } else if (prior !== expected) {
      // Two indistinguishable causes: events genuinely missing from the chain,
      // or a chain derived under an older effective-status semantics (a
      // checksum epoch — the resolved status the checksum hashes changed
      // across binary versions).
      keyWarn(
        'chainGap',
        `priorChecksum "${prior}" does not match expected chain state "${expected}" — either events are missing from this chain, or it was derived under an older effective-status semantics (see status-determination.md); re-derive from a fresh rescan to re-anchor`,
      );
    }
    expected = await requirementChecksum(afterEntries(ev), ev['timestamp'] as string);
  }
}
