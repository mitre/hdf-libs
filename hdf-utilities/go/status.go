package hdfutil

import "time"

// StatusSeverityOrder is the canonical worst-wins ordering of HDF result
// statuses, worst first, per the published precedence rules
// (site/docs/architecture/status-determination.md). Every status roll-up in
// hdf-libs derives from this single ordering; do not re-implement it.
var StatusSeverityOrder = []string{"error", "failed", "passed", "notApplicable", "notReviewed"}

// StatusRank returns the severity rank of a status: higher = worse. Unknown
// statuses rank -1 (below every known status).
func StatusRank(status string) int {
	for i, s := range StatusSeverityOrder {
		if s == status {
			return len(StatusSeverityOrder) - 1 - i
		}
	}
	return -1
}

// WorstStatus rolls a list of result statuses up to the worst one. An empty
// list (or a list of only unknown statuses) rolls up to "notReviewed".
func WorstStatus(statuses []string) string {
	worst := "notReviewed"
	worstRank := -1
	for _, s := range statuses {
		if r := StatusRank(s); r > worstRank {
			worstRank = r
			worst = s
		}
	}
	return worst
}

// StatusOverrideInput is the neutral shape of a status override for
// effective-status computation. Callers map their concrete types (schema
// structs or raw JSON) onto it.
type StatusOverrideInput struct {
	// Status is the override's target status; empty means the override does
	// not carry a status and can never govern.
	Status    string
	AppliedAt time.Time
	// ExpiresAt zero means the override never expires.
	ExpiresAt time.Time
	// RevokedAt is when a later decision ended the override; zero means it stands.
	RevokedAt time.Time
	// Impact is the override's re-scored impact, nil when the override carries
	// none. A pointer because 0 is a legitimate re-score meaning "no longer
	// applicable", which a value type could not distinguish from absence.
	Impact *float64
}

func (o StatusOverrideInput) expired(ref time.Time) bool {
	return !o.ExpiresAt.IsZero() && !o.ExpiresAt.After(ref)
}

func (o StatusOverrideInput) revoked(ref time.Time) bool {
	return !o.RevokedAt.IsZero() && !o.RevokedAt.After(ref)
}

func (o StatusOverrideInput) inForce(ref time.Time) bool {
	return !o.expired(ref) && !o.revoked(ref)
}

func refOrNow(ref time.Time) time.Time {
	if ref.IsZero() {
		return time.Now()
	}
	return ref
}

// OverrideInForce reports whether an override governs at ref: its deadline is after
// ref and it was not revoked at or before ref. This is the rule every governing
// selection applies; callers judging one override use it rather than comparing
// expiresAt themselves. A zero ref means now.
func OverrideInForce(o StatusOverrideInput, ref time.Time) bool {
	return o.inForce(refOrNow(ref))
}

// OverrideRevoked reports whether a later decision ended the override at or before
// ref. A revoked override is history: it governs nothing and is never expired.
// A zero ref means now.
func OverrideRevoked(o StatusOverrideInput, ref time.Time) bool {
	return o.revoked(refOrNow(ref))
}

// OverrideExpired reports whether an override or POA&M has lapsed as of ref: its own
// deadline is at or before ref and it was not revoked by then. A zero ExpiresAt never
// lapses. Lapsing is a failure to renew, which a revoked override cannot commit, so
// callers counting lapsed amendments use this. A zero ref means now.
func OverrideExpired(o StatusOverrideInput, ref time.Time) bool {
	ref = refOrNow(ref)
	return o.expired(ref) && !o.revoked(ref)
}

// GoverningOverrideIndex returns the index of the most recently applied (by
// AppliedAt) override in force (OverrideInForce) among those for which eligible
// returns true, or -1 when none qualifies. It generalizes governing-override
// selection to per-field eligibility: the schema defines effectiveStatus,
// effectiveImpact, and disposition each as "the most recent non-expired
// override" carrying the relevant field, so callers pass the field-presence
// check as the predicate.
// A zero ref time means "now".
func GoverningOverrideIndex(overrides []StatusOverrideInput, eligible func(int) bool, ref time.Time) int {
	ref = refOrNow(ref)
	governing := -1
	var best *StatusOverrideInput
	for i := range overrides {
		o := &overrides[i]
		if !eligible(i) || !o.inForce(ref) {
			continue
		}
		if best == nil || o.AppliedAt.After(best.AppliedAt) {
			governing = i
			best = o
		}
	}
	return governing
}

// GoverningImpactOverrideIndex returns the index of the override that governs a
// requirement's impact: the most recently applied non-expired override carrying
// an impact, matching the schema's definition of effectiveImpact. Eligibility is
// per-field, so a newer override carrying only a status does not displace an
// older re-score — a waiver adjudicates status and says nothing about impact.
func GoverningImpactOverrideIndex(overrides []StatusOverrideInput, ref time.Time) int {
	return GoverningOverrideIndex(overrides, func(i int) bool { return overrides[i].Impact != nil }, ref)
}

// ComputeEffectiveImpact determines a requirement's effective impact: the
// governing impact override's value, else the requirement's own impact. It is
// the impact twin of ComputeEffectiveStatus and follows the same rule the schema
// states for the effectiveImpact field — "the most recent non-expired override
// with an impact field".
//
// The stored effectiveImpact field is an output cache and is never read, exactly
// as effectiveStatus is not: the only sanctioned channel for impact to diverge
// from the requirement's own value is a governing override. A zero ref time
// means "now".
func ComputeEffectiveImpact(input EffectiveStatusInput, ref time.Time) float64 {
	if i := GoverningImpactOverrideIndex(input.Overrides, ref); i >= 0 {
		return *input.Overrides[i].Impact
	}
	return input.Impact
}

// GoverningStatusOverrideIndex returns the index of the override that governs
// a requirement: the most recently applied (by AppliedAt) non-expired override
// that carries a status — matching the schema's definition of disposition
// ("the most recent non-expired override"). Returns -1 when no override
// governs. Callers holding richer concrete override types use the index to
// recover their own object.
func GoverningStatusOverrideIndex(overrides []StatusOverrideInput, ref time.Time) int {
	return GoverningOverrideIndex(overrides, func(i int) bool { return overrides[i].Status != "" }, ref)
}

// GoverningStatusOverride is GoverningStatusOverrideIndex returning the
// override itself, or nil when none governs.
func GoverningStatusOverride(overrides []StatusOverrideInput, ref time.Time) *StatusOverrideInput {
	if i := GoverningStatusOverrideIndex(overrides, ref); i >= 0 {
		return &overrides[i]
	}
	return nil
}

// EffectiveStatusInput is the neutral shape of a requirement for
// effective-status computation.
type EffectiveStatusInput struct {
	Impact         float64
	ResultStatuses []string
	Overrides      []StatusOverrideInput
}

// ComputeEffectiveStatus determines a requirement's effective status. This is
// the single canonical implementation of the ladder in status-determination.md:
//
//  1. the governing (most recent non-expired) status override's status
//  2. else the worst-wins roll-up of the result statuses (empty -> "notReviewed")
//
// Impact is deliberately not consulted. A status says what the assessment
// established; an impact says how much risk the requirement carries. A source
// that conflates them — InSpec scores a not-applicable control 0 and reports no
// pass or fail — has that convention translated into an explicit notApplicable
// result by its importer, so the claim travels in results[] where every consumer
// can see it rather than being re-derived here for every format.
//
// The stored effectiveStatus field is an output cache and is never read: the
// only sanctioned channel for status to diverge from the results is a
// governing override. A zero ref time means "now".
func ComputeEffectiveStatus(input EffectiveStatusInput, ref time.Time) string {
	if governing := GoverningStatusOverride(input.Overrides, ref); governing != nil {
		return governing.Status
	}
	return WorstStatus(input.ResultStatuses)
}
