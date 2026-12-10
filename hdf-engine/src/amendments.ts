// Amendment counts — the TypeScript peer of hdf-engine/go/amendments.go, held to
// the same contract by testdata/amendment-counts-cases.json.

import type { EvaluatedBaseline, EvaluatedRequirement, HDFResults } from '@mitre/hdf-schema';
import { governingStatusOverrideIndex, overrideExpired, parseTimestamp, type StatusOverrideInput } from '@mitre/hdf-utilities';
import { calculateCompliance, countBaselinesByStatusSeverity } from './compliance.js';
import { amendmentEntries, governingAmendment } from './effective.js';

/** One effective status: its requirements, by the type statusAmendmentType credits. */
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
 * scan. `applied` and `byType` count requirements by governing amendment, the
 * rule the disposition filter uses; each status in `byEffectiveStatus` is credited
 * as statusAmendmentType says, so a POA&M on a failed requirement counts under
 * failed.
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

/** The expiring-soon window, in days, used when a caller sets none. */
export const DEFAULT_EXPIRING_WITHIN_DAYS = 30;

/** Baselines judged at one instant (undefined means now), with their status resolver. */
export interface AmendmentGroup {
  baselines: readonly EvaluatedBaseline[];
  statusOf?: (control: EvaluatedRequirement) => string;
  now?: string;
}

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
  return countAmendmentGroups([{ baselines: results.baselines ?? [], statusOf, now }], expiringDays);
}

/** countAmendments for one baseline. */
export function countBaselineAmendments(
  baseline: EvaluatedBaseline,
  statusOf: ((control: EvaluatedRequirement) => string) | undefined,
  now: string | undefined,
  expiringDays: number
): AmendmentCounts {
  return countAmendmentGroups([{ baselines: [baseline], statusOf, now }], expiringDays);
}

/**
 * Counts several groups as one set, each as of its own instant, as a report over
 * documents assessed at different times needs. Raw compliance covers every
 * group's requirements together. Parity: CountAmendmentGroups in go/amendments.go.
 */
export function countAmendmentGroups(groups: readonly AmendmentGroup[], expiringDays: number): AmendmentCounts {
  const days = Math.max(expiringDays, 0);
  const out: AmendmentCounts = {
    applied: 0,
    byType: {},
    byEffectiveStatus: {},
    expired: 0,
    expiringWithin: { days, count: 0 },
    rawCompliance: 0,
  };
  for (const group of groups) addGroup(out, group, days);
  out.rawCompliance = calculateCompliance(countBaselinesByStatusSeverity(groups.flatMap((g) => g.baselines)));
  return out;
}

/**
 * The type of the amendment governing `control` as of `now` (undefined means the
 * wall clock), the value the disposition filter selects it under; '' when none
 * governs. Parity: GoverningAmendmentType in go/amendments.go.
 */
export function governingAmendmentType(control: EvaluatedRequirement, now?: string): string {
  return governingAmendment(control, amendmentEntries(control), referenceInstant(now).toISOString())?.kind ?? '';
}

/**
 * The amendment type `control`'s effective status is credited to as of `now`
 * (undefined means the wall clock): the status-setting override the status came
 * from, else the governing amendment, such as a POA&M on a failure; '' when none
 * governs. Parity: StatusAmendmentType in go/amendments.go.
 */
export function statusAmendmentType(control: EvaluatedRequirement, now?: string): string {
  const refIso = referenceInstant(now).toISOString();
  const entries = amendmentEntries(control);
  return statusCredit(control, entries, refIso, governingAmendment(control, entries, refIso)?.kind ?? '');
}

/**
 * statusAmendmentType given `control`'s amendmentEntries and its governing kind.
 * The entries start with the overrides, the only ones effective status reads.
 */
function statusCredit(
  control: EvaluatedRequirement,
  entries: readonly StatusOverrideInput[],
  refIso: string,
  governing: string
): string {
  const overrides = control.statusOverrides ?? [];
  const index = governingStatusOverrideIndex(entries.slice(0, overrides.length), refIso);
  return index >= 0 ? (overrides[index]?.type ?? governing) : governing;
}

function referenceInstant(now: string | undefined): Date {
  return (now ? parseTimestamp(now) : null) ?? new Date();
}

function addGroup(out: AmendmentCounts, group: AmendmentGroup, days: number): void {
  const ref = referenceInstant(group.now);
  const refIso = ref.toISOString();
  const windowEnd = ref.getTime() + days * DAY_MS;
  for (const baseline of group.baselines) {
    for (const req of baseline.requirements ?? []) {
      addRequirement(out, req, group.statusOf ? group.statusOf(req) : '', refIso, windowEnd);
    }
  }
}

function addRequirement(
  out: AmendmentCounts,
  req: EvaluatedRequirement,
  status: string,
  refIso: string,
  windowEnd: number
): void {
  const bucket = (out.byEffectiveStatus[status] ??= { total: 0, byType: {} });
  bucket.total++;

  const entries = amendmentEntries(req);
  out.expired += entries.filter((e) => overrideExpired(e, refIso)).length;
  const governing = governingAmendment(req, entries, refIso);
  if (!governing) return;
  out.applied++;
  out.byType[governing.kind] = (out.byType[governing.kind] ?? 0) + 1;
  const credited = statusCredit(req, entries, refIso, governing.kind);
  bucket.byType[credited] = (bucket.byType[credited] ?? 0) + 1;
  // A governing entry has not lapsed, so only the window's far edge needs
  // checking; the edge itself is inside the window.
  const expires = governing.entry.expiresAt ? parseTimestamp(governing.entry.expiresAt) : null;
  if (expires && expires.getTime() <= windowEnd) out.expiringWithin.count++;
}
