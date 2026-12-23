import {
  computeEffectiveStatus as canonicalEffectiveStatus,
  overrideExpired,
  overrideInForce,
  parseTimestamp,
  type StatusOverrideInput,
} from '@mitre/hdf-utilities';
import type { ChangeReason, RequirementState } from './types.js';

/** Statuses that count as "passing" for fixed/regressed classification */
const PASSING_STATUSES = new Set(['passed']);

/** Statuses that count as "failing" for fixed/regressed classification */
const FAILING_STATUSES = new Set(['failed', 'error', 'notReviewed']);

interface ResultLike {
  status: string;
}

interface OverrideLike {
  status?: string;
  appliedAt?: string;
  expiresAt: string;
  revokedAt?: string;
}

/** The override's in-force window in the shared ladder's shape. */
export function overrideWindow(o: OverrideLike): StatusOverrideInput {
  return { appliedAt: o.appliedAt, expiresAt: o.expiresAt, revokedAt: o.revokedAt };
}

/**
 * Determine the effective status of a requirement from its results and
 * overrides, delegating to the canonical shared implementation in
 * `@mitre/hdf-utilities` (see status-determination.md):
 *
 * 1. the governing (most recent non-expired) status override's status
 * 2. else worst-wins roll-up of the results (empty → notReviewed)
 *
 * The stored effectiveStatus field is an output cache and is never read.
 */
export function computeEffectiveStatus(
  requirement: Record<string, unknown>,
  referenceTimestamp?: string,
): string {
  const results = (requirement['results'] as ResultLike[] | undefined) ?? [];
  const overrides = (requirement['statusOverrides'] as OverrideLike[] | undefined) ?? [];
  return canonicalEffectiveStatus(
    {
      // The ladder ignores impact; it is carried only by the shared input shape.
      impact: (requirement['impact'] as number | undefined) ?? 0,
      resultStatuses: results.map((r) => r.status),
      overrides: overrides.map((o) => ({ ...overrideWindow(o), status: o.status })),
    },
    referenceTimestamp,
  );
}

/**
 * Classify why the status changed between two requirements.
 * Returns an array of change reasons (a status change can have multiple causes).
 */
export function classifyChangeReasons(
  oldReq: Record<string, unknown>,
  newReq: Record<string, unknown>,
  oldTimestamp?: string,
  newTimestamp?: string,
): ChangeReason[] {
  const reasons: ChangeReason[] = [];

  // Check result status changes
  const oldResults = (oldReq['results'] as ResultLike[] | undefined) ?? [];
  const newResults = (newReq['results'] as ResultLike[] | undefined) ?? [];
  const oldResultStatuses = oldResults.map((r) => r.status).sort();
  const newResultStatuses = newResults.map((r) => r.status).sort();
  if (JSON.stringify(oldResultStatuses) !== JSON.stringify(newResultStatuses)) {
    reasons.push('resultChanged');
  }

  // Check override changes
  const oldOverrides = (oldReq['statusOverrides'] as OverrideLike[] | undefined) ?? [];
  const newOverrides = (newReq['statusOverrides'] as OverrideLike[] | undefined) ?? [];

  if (newOverrides.length > oldOverrides.length) {
    reasons.push('overrideAdded');
  } else if (newOverrides.length < oldOverrides.length) {
    reasons.push('overrideRemoved');
  }

  // Check for override expiration between scans. parseTimestamp keeps
  // zone-less scan timestamps host-independent (repo timestamp convention);
  // null means unparseable, so the check is skipped. A revocation ends an
  // override without it expiring, so it is not reported here.
  if (oldTimestamp && newTimestamp && oldOverrides.length > 0) {
    if (parseTimestamp(oldTimestamp) && parseTimestamp(newTimestamp)) {
      const lapsed = oldOverrides.some((o) => {
        const window = overrideWindow(o);
        return overrideInForce(window, oldTimestamp) && overrideExpired(window, newTimestamp);
      });
      if (lapsed) reasons.push('overrideExpired');
    }
  }

  // Check impact changes
  const oldImpact = oldReq['impact'] as number | undefined;
  const newImpact = newReq['impact'] as number | undefined;
  if (oldImpact !== newImpact) {
    reasons.push('impactChanged');
  }

  // Check disposition changes
  const oldDisposition = oldReq['disposition'] as string | undefined;
  const newDisposition = newReq['disposition'] as string | undefined;
  if (oldDisposition !== newDisposition) {
    reasons.push('dispositionChanged');
  }

  // Check effectiveImpact changes
  const oldEffectiveImpact = oldReq['effectiveImpact'] as number | undefined;
  const newEffectiveImpact = newReq['effectiveImpact'] as number | undefined;
  if (oldEffectiveImpact !== newEffectiveImpact) {
    reasons.push('effectiveImpactChanged');
  }

  // Check baseline metadata changes (tags, descriptions, title)
  const oldTags = JSON.stringify(oldReq['tags'] ?? {});
  const newTags = JSON.stringify(newReq['tags'] ?? {});
  const oldDescs = JSON.stringify(oldReq['descriptions'] ?? []);
  const newDescs = JSON.stringify(newReq['descriptions'] ?? []);
  const oldTitle = oldReq['title'] as string | undefined;
  const newTitle = newReq['title'] as string | undefined;

  if (oldTags !== newTags || oldDescs !== newDescs || oldTitle !== newTitle) {
    reasons.push('metadataChanged');
  }

  return reasons;
}

/**
 * Classify the overall diff status based on old and new effective statuses.
 *
 * - If old is failing and new is passing → 'fixed'
 * - If old is passing and new is failing → 'regressed'
 * - If statuses are equal → 'unchanged'
 * - Otherwise → 'updated'
 */
export function classifyDiffStatus(
  oldEffectiveStatus: string,
  newEffectiveStatus: string,
): RequirementState {
  if (oldEffectiveStatus === newEffectiveStatus) {
    return 'unchanged';
  }

  const oldIsFailing = FAILING_STATUSES.has(oldEffectiveStatus);
  const newIsPassing = PASSING_STATUSES.has(newEffectiveStatus);
  const oldIsPassing = PASSING_STATUSES.has(oldEffectiveStatus);
  const newIsFailing = FAILING_STATUSES.has(newEffectiveStatus);

  if (oldIsFailing && newIsPassing) {
    return 'fixed';
  }
  if (oldIsPassing && newIsFailing) {
    return 'regressed';
  }

  return 'updated';
}
