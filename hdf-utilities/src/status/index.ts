/**
 * Canonical HDF result-status ordering and effective-status computation.
 *
 * This is the single source of truth for worst-wins roll-up and
 * effective-status selection across hdf-libs (mirrored in Go as
 * hdf-utilities/go status.go). The precedence rules are published in
 * site/docs/architecture/status-determination.md; do not re-implement them.
 */

import { parseTimestamp } from '../string/index.js';

/** Canonical worst-wins ordering, worst first. */
export const STATUS_SEVERITY_ORDER = [
  'error',
  'failed',
  'passed',
  'notApplicable',
  'notReviewed',
] as const;

/** A member of the canonical ordering, as a literal union. */
export type StatusSeverity = (typeof STATUS_SEVERITY_ORDER)[number];

/** Widened view for lookups over arbitrary input strings. */
const SEVERITY_LOOKUP: readonly string[] = STATUS_SEVERITY_ORDER;

/** Severity rank of a status: higher = worse. Unknown statuses rank -1. */
export function statusRank(status: string): number {
  const idx = SEVERITY_LOOKUP.indexOf(status);
  return idx === -1 ? -1 : SEVERITY_LOOKUP.length - 1 - idx;
}

/**
 * Rolls a list of result statuses up to the worst one. An empty list (or a
 * list of only unknown statuses) rolls up to "notReviewed".
 */
export function worstStatus(statuses: readonly string[]): string {
  let worst = 'notReviewed';
  let worstRank = -1;
  for (const s of statuses) {
    const r = statusRank(s);
    if (r > worstRank) {
      worstRank = r;
      worst = s;
    }
  }
  return worst;
}

/**
 * Neutral shape of a status override for effective-status computation.
 * Callers map their concrete types (schema objects or raw JSON) onto it.
 */
export interface StatusOverrideInput {
  /** Empty/undefined means the override carries no status and never governs. */
  status?: string;
  /** RFC3339 timestamp; undefined sorts earliest. */
  appliedAt?: string;
  /** RFC3339 timestamp; undefined means the override never expires. */
  expiresAt?: string;
  /** RFC3339 timestamp a later decision ended the override; undefined means it stands. */
  revokedAt?: string;
  /**
   * The override's re-scored impact, undefined when the override carries none.
   * Nullable rather than defaulted because 0 is a legitimate re-score meaning
   * "no longer applicable", which a default could not distinguish from absence.
   */
  impact?: number;
}

function atOrBefore(timestamp: string | undefined, ref: Date): boolean {
  if (!timestamp) return false;
  // parseTimestamp normalizes zone-less values to UTC (a raw `new Date` would
  // read them as host-local and make the judgement host-timezone-dependent).
  const at = parseTimestamp(timestamp);
  return at !== null && at <= ref;
}

function isInForce(override: StatusOverrideInput, ref: Date): boolean {
  return !atOrBefore(override.expiresAt, ref) && !atOrBefore(override.revokedAt, ref);
}

/**
 * Reports whether an override governs at the reference instant: its deadline is after
 * it and it was not revoked at or before it. The rule every governing selection
 * applies; callers judging one override use it rather than comparing expiresAt
 * themselves. An undefined reference means now.
 * Parity: OverrideInForce in go/status.go.
 */
export function overrideInForce(override: StatusOverrideInput, referenceTimestamp?: string): boolean {
  return isInForce(override, refTime(referenceTimestamp));
}

/**
 * Reports whether a later decision ended the override at or before the reference
 * instant. A revoked override is history: it governs nothing and is never expired.
 * An undefined reference means now. Parity: OverrideRevoked in go/status.go.
 */
export function overrideRevoked(override: StatusOverrideInput, referenceTimestamp?: string): boolean {
  return atOrBefore(override.revokedAt, refTime(referenceTimestamp));
}

/**
 * Reports whether an override or POA&M has lapsed as of the reference instant: its own
 * deadline is at or before it and it was not revoked by then; no expiresAt never
 * lapses. Lapsing is a failure to renew, which a revoked override cannot commit, so
 * callers counting lapsed amendments use this. An undefined reference means now.
 * Parity: OverrideExpired in go/status.go.
 */
export function overrideExpired(override: StatusOverrideInput, referenceTimestamp?: string): boolean {
  const ref = refTime(referenceTimestamp);
  return atOrBefore(override.expiresAt, ref) && !atOrBefore(override.revokedAt, ref);
}

/**
 * Selects the override that governs a requirement: the most recently applied
 * (by appliedAt) non-expired override that carries a status — matching the
 * schema's definition of disposition ("the most recent non-expired
 * override"). Returns undefined when no override governs.
 */
export function governingStatusOverride(
  overrides: readonly StatusOverrideInput[],
  referenceTimestamp?: string
): StatusOverrideInput | undefined {
  const i = governingStatusOverrideIndex(overrides, referenceTimestamp);
  return i >= 0 ? overrides[i] : undefined;
}

/**
 * Returns the index of the most recently applied (by appliedAt) override in
 * force ({@link overrideInForce}) among those for which `eligible` returns
 * true, or -1 when none qualifies. Generalizes governing-override selection to per-field
 * eligibility: the schema defines effectiveStatus, effectiveImpact, and
 * disposition each as "the most recent non-expired override" carrying the
 * relevant field, so callers pass the field-presence check as the predicate.
 */
export function governingOverrideIndex(
  overrides: readonly StatusOverrideInput[],
  eligible: (index: number) => boolean,
  referenceTimestamp?: string
): number {
  const ref = refTime(referenceTimestamp);
  let governing = -1;
  for (let i = 0; i < overrides.length; i++) {
    const override = overrides[i];
    if (!override || !eligible(i) || !isInForce(override, ref)) continue;
    if (governing === -1 || appliedTime(override) > appliedTime(overrides[governing]!)) {
      governing = i;
    }
  }
  return governing;
}

/**
 * Index variant of {@link governingStatusOverride}: returns -1 when no
 * override governs. Callers holding richer concrete override types use the
 * index to recover their own object.
 */
export function governingStatusOverrideIndex(
  overrides: readonly StatusOverrideInput[],
  referenceTimestamp?: string
): number {
  return governingOverrideIndex(overrides, (i) => !!overrides[i]?.status, referenceTimestamp);
}

function appliedTime(override: StatusOverrideInput): number {
  if (!override.appliedAt) return Number.NEGATIVE_INFINITY;
  return parseTimestamp(override.appliedAt)?.getTime() ?? Number.NEGATIVE_INFINITY;
}

function refTime(referenceTimestamp?: string): Date {
  const parsed = referenceTimestamp ? parseTimestamp(referenceTimestamp) : null;
  return parsed ?? new Date();
}

/** Neutral shape of a requirement for effective-status computation. */
export interface EffectiveStatusInput {
  impact: number;
  resultStatuses?: readonly string[];
  overrides?: readonly StatusOverrideInput[];
}

/**
 * Determines a requirement's effective status — the single canonical
 * implementation of the ladder in status-determination.md:
 *
 * 1. the governing (most recent non-expired) status override's status
 * 2. else the worst-wins roll-up of the result statuses (empty → "notReviewed")
 *
 * Impact is deliberately not consulted. A status says what the assessment
 * established; an impact says how much risk the requirement carries. A source
 * that conflates them — InSpec scores a not-applicable control 0 and reports no
 * pass or fail — has that convention translated into an explicit notApplicable
 * result by its importer, so the claim travels in results[] where every consumer
 * can see it rather than being re-derived here for every format.
 *
 * The stored effectiveStatus field is an output cache and is never read: the
 * only sanctioned channel for status to diverge from the results is a
 * governing override.
 *
 * Parity: ComputeEffectiveStatus in go/status.go.
 */
export function computeEffectiveStatus(
  input: EffectiveStatusInput,
  referenceTimestamp?: string
): string {
  const governing = governingStatusOverride(input.overrides ?? [], referenceTimestamp);
  if (governing?.status) return governing.status;
  return worstStatus(input.resultStatuses ?? []);
}

/**
 * The index of the override that governs a requirement's impact: the most
 * recently applied non-expired override carrying an impact, matching the
 * schema's definition of effectiveImpact. Eligibility is per-field, so a newer
 * override carrying only a status does not displace an older re-score — a waiver
 * adjudicates status and says nothing about impact.
 *
 * Parity: GoverningImpactOverrideIndex in go/status.go.
 */
export function governingImpactOverrideIndex(
  overrides: readonly StatusOverrideInput[],
  referenceTimestamp?: string
): number {
  return governingOverrideIndex(
    overrides,
    (i) => overrides[i]?.impact !== undefined,
    referenceTimestamp
  );
}

/**
 * Determines a requirement's effective impact: the governing impact override's
 * value, else the requirement's own impact. The impact twin of
 * computeEffectiveStatus, following the rule the schema states for the
 * effectiveImpact field — "the most recent non-expired override with an impact
 * field".
 *
 * The stored effectiveImpact field is an output cache and is never read, exactly
 * as effectiveStatus is not: the only sanctioned channel for impact to diverge
 * from the requirement's own value is a governing override.
 *
 * Parity: ComputeEffectiveImpact in go/status.go.
 */
export function computeEffectiveImpact(
  input: EffectiveStatusInput,
  referenceTimestamp?: string
): number {
  const index = governingImpactOverrideIndex(input.overrides ?? [], referenceTimestamp);
  if (index >= 0) {
    return input.overrides![index]!.impact!;
  }
  return input.impact;
}
