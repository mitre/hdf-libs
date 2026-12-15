// Amendment counts — the TypeScript peer of hdf-engine/go/amendments.go, held to
// the same contract by testdata/amendment-counts-cases.json.

import type { EvaluatedBaseline, EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import { overrideExpired, parseTimestamp } from '@mitre/hdf-utilities';
import { calculateCompliance, countBaselinesByStatusSeverity } from './compliance.js';
import { amendmentEntries, governingAmendment } from './effective.js';

/** One effective status: requirements that reached it, by governing amendment type. */
export interface AmendmentStatusCounts {
  total: number;
  byType: Record<string, number>;
}

/** How many governing amendments lapse within `days` of the reference instant. */
export interface ExpiringCount {
  days: number;
  count: number;
}

/**
 * How much of a result set's posture comes from amendments rather than from the
 * scan. A requirement is attributed to its governing amendment (the rule the
 * disposition filter uses) whether or not that amendment changed its status, so a
 * POA&M on a failed requirement counts under failed.
 */
export interface AmendmentCounts {
  /** Requirements with a governing amendment. */
  applied: number;
  /** Those requirements by governing amendment type. */
  byType: Record<string, number>;
  /** Every requirement, amended or not, keyed by the injected status resolver's value. */
  byEffectiveStatus: Record<string, AmendmentStatusCounts>;
  /** Override and POA&M entries lapsed at the reference instant, so not applied. */
  expired: number;
  expiringWithin: ExpiringCount;
  /** Compliance over raw result statuses, ignoring every amendment. */
  rawCompliance: number;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Counts a result set's amendments as of `now` (undefined means the wall clock).
 * `statusOf` resolves effective status, injected as in countControlsByStatus; with
 * none, every requirement counts under ''. A negative window is treated as zero.
 */
export function countAmendments(
  results: HDFResults,
  statusOf: ((control: EvaluatedRequirement) => string) | undefined,
  now: string | undefined,
  expiringDays: number
): AmendmentCounts {
  return count(results.baselines ?? [], statusOf, now, expiringDays);
}

/** countAmendments for one baseline. */
export function countBaselineAmendments(
  baseline: EvaluatedBaseline,
  statusOf: ((control: EvaluatedRequirement) => string) | undefined,
  now: string | undefined,
  expiringDays: number
): AmendmentCounts {
  return count([baseline], statusOf, now, expiringDays);
}

function count(
  baselines: readonly EvaluatedBaseline[],
  statusOf: ((control: EvaluatedRequirement) => string) | undefined,
  now: string | undefined,
  expiringDays: number
): AmendmentCounts {
  const ref = (now ? parseTimestamp(now) : null) ?? new Date();
  const refIso = ref.toISOString();
  const days = Math.max(expiringDays, 0);
  const windowEnd = ref.getTime() + days * DAY_MS;

  const out: AmendmentCounts = {
    applied: 0,
    byType: {},
    byEffectiveStatus: {},
    expired: 0,
    expiringWithin: { days, count: 0 },
    rawCompliance: 0,
  };
  for (const baseline of baselines) {
    for (const req of baseline.requirements ?? []) tally(out, req, statusOf, refIso, windowEnd);
  }
  out.rawCompliance = calculateCompliance(countBaselinesByStatusSeverity(baselines));
  return out;
}

/** Adds one requirement to `out`. */
function tally(
  out: AmendmentCounts,
  req: EvaluatedRequirement,
  statusOf: ((control: EvaluatedRequirement) => string) | undefined,
  refIso: string,
  windowEnd: number
): void {
  const status = statusOf ? statusOf(req) : '';
  const bucket = (out.byEffectiveStatus[status] ??= { total: 0, byType: {} });
  bucket.total++;

  const entries = amendmentEntries(req);
  out.expired += entries.filter((e) => overrideExpired(e, refIso)).length;
  const governing = governingAmendment(req, entries, refIso);
  if (!governing) return;
  out.applied++;
  out.byType[governing.kind] = (out.byType[governing.kind] ?? 0) + 1;
  bucket.byType[governing.kind] = (bucket.byType[governing.kind] ?? 0) + 1;
  // A governing entry has not lapsed, so only the window's far edge needs
  // checking; the edge itself is inside the window.
  const expires = governing.entry.expiresAt ? parseTimestamp(governing.entry.expiresAt) : null;
  if (expires && expires.getTime() <= windowEnd) out.expiringWithin.count++;
}
