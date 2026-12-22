package hdfengine

import (
	"math"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// AmendmentStatusCounts is one effective status: how many requirements reached
// it, and how many of those each amendment type is credited with (see
// StatusAmendmentType).
type AmendmentStatusCounts struct {
	Total  int            `json:"total"`
	ByType map[string]int `json:"byType"`
}

// ExpiringCount is how many governing amendments lapse within Days of the
// reference instant.
type ExpiringCount struct {
	Days  int `json:"days"`
	Count int `json:"count"`
}

// AmendmentCounts says how much of a result set's posture comes from
// amendments rather than from the scan. Applied and ByType count requirements
// by governing amendment, the rule hdf query --disposition uses; each status in
// ByEffectiveStatus is credited as StatusAmendmentType says, so a POA&M on a
// failed requirement counts under failed.
type AmendmentCounts struct {
	// Applied is the number of requirements with a governing amendment.
	Applied int `json:"applied"`
	// ByType counts those requirements by governing amendment type.
	ByType map[string]int `json:"byType"`
	// ByEffectiveStatus covers every requirement, amended or not, keyed by the
	// injected status resolver's value.
	ByEffectiveStatus map[string]AmendmentStatusCounts `json:"byEffectiveStatus"`
	// Expired counts override and POA&M entries that had lapsed at the
	// reference instant, so are present but not applied.
	Expired        int           `json:"expired"`
	ExpiringWithin ExpiringCount `json:"expiringWithin"`
	// RawCompliance is CalculateCompliance over raw result statuses, ignoring
	// every amendment.
	RawCompliance float64 `json:"rawCompliance"`
}

// DefaultExpiringWithinDays is the expiring-soon window, in days, used when a
// caller sets none.
const DefaultExpiringWithinDays = 30

// AmendmentGroup is baselines judged at one instant (zero means now), with the
// resolver that gives their effective status.
type AmendmentGroup struct {
	Baselines []hdf.EvaluatedBaseline
	StatusOf  func(hdf.EvaluatedRequirement) string
	Ref       time.Time
}

// CountAmendments counts a result set's amendments as of ref (zero means now).
// statusOf resolves each requirement's effective status, injected as in
// CountControlsByStatus; a nil resolver counts every requirement under "".
// A negative expiringDays is treated as zero.
func CountAmendments(results hdf.HDFResults, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) AmendmentCounts {
	return CountAmendmentGroups(expiringDays, AmendmentGroup{Baselines: results.Baselines, StatusOf: statusOf, Ref: ref})
}

// CountBaselineAmendments is CountAmendments for one baseline.
func CountBaselineAmendments(baseline hdf.EvaluatedBaseline, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) AmendmentCounts {
	return CountAmendmentGroups(expiringDays, AmendmentGroup{Baselines: []hdf.EvaluatedBaseline{baseline}, StatusOf: statusOf, Ref: ref})
}

// CountAmendmentGroups counts several groups as one set, each as of its own
// instant, as a report over documents assessed at different times needs. Raw
// compliance covers every group's requirements together.
func CountAmendmentGroups(expiringDays int, groups ...AmendmentGroup) AmendmentCounts {
	expiringDays = max(expiringDays, 0)
	out := AmendmentCounts{
		ByType:            map[string]int{},
		ByEffectiveStatus: map[string]AmendmentStatusCounts{},
		ExpiringWithin:    ExpiringCount{Days: expiringDays},
	}
	var all []hdf.EvaluatedBaseline
	for _, g := range groups {
		out.addGroup(g, expiringDays)
		all = append(all, g.Baselines...)
	}
	out.RawCompliance = CalculateCompliance(CountControlsByStatusSeverity(hdf.HDFResults{Baselines: all}))
	return out
}

// GoverningAmendmentType is the type of the amendment governing req as of ref
// (zero means now), the value hdf query --disposition selects it under; empty
// when none governs.
func GoverningAmendmentType(req hdf.EvaluatedRequirement, ref time.Time) string {
	if ref.IsZero() {
		ref = time.Now()
	}
	return governingDisposition(req, ref)
}

// StatusAmendmentType is the amendment type req's effective status is credited
// to as of ref (zero means now): the status-setting override the status came
// from, else the governing amendment, such as a POA&M on a failure; empty when
// none governs. It differs from GoverningAmendmentType only when a newer entry
// that sets no status governs.
func StatusAmendmentType(req hdf.EvaluatedRequirement, ref time.Time) string {
	if ref.IsZero() {
		ref = time.Now()
	}
	entries := amendmentEntries(req)
	kind, _, _ := governingAmendment(req, entries, ref)
	return statusCredit(req, entries, ref, kind)
}

// statusCredit is StatusAmendmentType given req's amendmentEntries and its
// governing kind. The entries start with the overrides, which are the only
// ones effective status reads.
func statusCredit(req hdf.EvaluatedRequirement, entries []hdfutil.StatusOverrideInput, ref time.Time, governing string) string {
	if i := hdfutil.GoverningStatusOverrideIndex(entries[:len(req.StatusOverrides)], ref); i >= 0 {
		return string(req.StatusOverrides[i].Type)
	}
	return governing
}

func (out *AmendmentCounts) addGroup(g AmendmentGroup, expiringDays int) {
	ref := g.Ref
	if ref.IsZero() {
		ref = time.Now()
	}
	for _, baseline := range g.Baselines {
		for i := range baseline.Requirements {
			req := baseline.Requirements[i]
			status := ""
			if g.StatusOf != nil {
				status = g.StatusOf(req)
			}
			out.addRequirement(req, status, ref, expiringDays)
		}
	}
}

func (out *AmendmentCounts) addRequirement(req hdf.EvaluatedRequirement, status string, ref time.Time, expiringDays int) {
	bucket := out.ByEffectiveStatus[status]
	if bucket.ByType == nil {
		bucket.ByType = map[string]int{}
	}
	bucket.Total++
	// ByType is a map, so the credit below still lands in the stored bucket.
	out.ByEffectiveStatus[status] = bucket

	entries := amendmentEntries(req)
	for _, e := range entries {
		if hdfutil.OverrideExpired(e, ref) {
			out.Expired++
		}
	}
	kind, governing, ok := governingAmendment(req, entries, ref)
	if !ok {
		return
	}
	out.Applied++
	out.ByType[kind]++
	bucket.ByType[statusCredit(req, entries, ref, kind)]++
	// A governing entry has not lapsed, so only the window's far edge
	// needs checking; the edge itself is inside the window.
	if !governing.ExpiresAt.IsZero() && withinDays(governing.ExpiresAt, ref, expiringDays) {
		out.ExpiringWithin.Count++
	}
}

const secondsPerDay = 24 * 60 * 60

// withinDays reports whether t is at most days 24-hour days after ref, as the TypeScript
// twin counts them; in seconds, since a Duration overflows past about 106,751 days.
func withinDays(t, ref time.Time, days int) bool {
	if int64(days) > math.MaxInt64/4/secondsPerDay {
		// Longer than any gap between two RFC3339 instants.
		return true
	}
	over := t.Unix() - ref.Unix() - int64(days)*secondsPerDay
	return over < 0 || (over == 0 && t.Nanosecond() <= ref.Nanosecond())
}
