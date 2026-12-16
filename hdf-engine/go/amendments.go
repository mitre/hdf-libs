package hdfengine

import (
	"math"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// AmendmentStatusCounts is one effective status: how many requirements reached
// it, and how many of those are governed by each amendment type.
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
// amendments rather than from the scan. A requirement is attributed to its
// governing amendment (the rule hdf query --disposition uses) whether or not
// that amendment changed its status, so a POA&M on a failed requirement counts
// under failed.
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

// CountAmendments counts a result set's amendments as of ref (zero means now).
// statusOf resolves each requirement's effective status, injected as in
// CountControlsByStatus; a nil resolver counts every requirement under "".
// A negative expiringDays is treated as zero.
func CountAmendments(results hdf.HDFResults, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) AmendmentCounts {
	return countAmendments(results.Baselines, statusOf, ref, expiringDays)
}

// CountBaselineAmendments is CountAmendments for one baseline.
func CountBaselineAmendments(baseline hdf.EvaluatedBaseline, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) AmendmentCounts {
	return countAmendments([]hdf.EvaluatedBaseline{baseline}, statusOf, ref, expiringDays)
}

func countAmendments(baselines []hdf.EvaluatedBaseline, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) AmendmentCounts {
	if ref.IsZero() {
		ref = time.Now()
	}
	expiringDays = max(expiringDays, 0)

	out := AmendmentCounts{
		ByType:            map[string]int{},
		ByEffectiveStatus: map[string]AmendmentStatusCounts{},
		ExpiringWithin:    ExpiringCount{Days: expiringDays},
	}
	for _, baseline := range baselines {
		for i := range baseline.Requirements {
			tallyRequirement(&out, baseline.Requirements[i], statusOf, ref, expiringDays)
		}
	}
	out.RawCompliance = CalculateCompliance(CountControlsByStatusSeverity(hdf.HDFResults{Baselines: baselines}))
	return out
}

// tallyRequirement adds one requirement to out.
func tallyRequirement(out *AmendmentCounts, req hdf.EvaluatedRequirement, statusOf func(hdf.EvaluatedRequirement) string, ref time.Time, expiringDays int) {
	status := ""
	if statusOf != nil {
		status = statusOf(req)
	}
	bucket := out.ByEffectiveStatus[status]
	if bucket.ByType == nil {
		bucket.ByType = map[string]int{}
	}
	bucket.Total++

	entries := amendmentEntries(req)
	for _, e := range entries {
		if hdfutil.OverrideExpired(e, ref) {
			out.Expired++
		}
	}
	if kind, governing, ok := governingAmendment(req, entries, ref); ok {
		out.Applied++
		out.ByType[kind]++
		bucket.ByType[kind]++
		// A governing entry has not lapsed, so only the window's far edge
		// needs checking; the edge itself is inside the window.
		if !governing.ExpiresAt.IsZero() && withinDays(governing.ExpiresAt, ref, expiringDays) {
			out.ExpiringWithin.Count++
		}
	}
	out.ByEffectiveStatus[status] = bucket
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
