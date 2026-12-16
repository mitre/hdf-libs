package hdfengine

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
	_ "time/tzdata" // the DST case must not depend on the host's zone database

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type amendmentCountsCases struct {
	Now          string                `json:"now"`
	ExpiringDays int                   `json:"expiringDays"`
	Fixture      hdf.HDFResults        `json:"fixture"`
	Want         json.RawMessage       `json:"want"`
	EdgeCases    []amendmentCountsCase `json:"edgeCases"`
}

type amendmentCountsCase struct {
	Name         string          `json:"name"`
	Now          string          `json:"now"`
	ExpiringDays int             `json:"expiringDays"`
	Fixture      hdf.HDFResults  `json:"fixture"`
	Want         json.RawMessage `json:"want"`
}

func loadAmendmentCountsCases(t *testing.T) (amendmentCountsCases, time.Time) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "amendment-counts-cases.json"))
	require.NoError(t, err)
	var table amendmentCountsCases
	require.NoError(t, json.Unmarshal(data, &table))
	require.NotEmpty(t, table.Fixture.Baselines, "an empty fixture would pass vacuously")
	now, err := time.Parse(time.RFC3339, table.Now)
	require.NoError(t, err)
	return table, now
}

// statusAt resolves effective status as of ref, so the injected clock governs
// status exactly as it governs attribution and expiry.
func statusAt(ref time.Time) func(hdf.EvaluatedRequirement) string {
	return func(req hdf.EvaluatedRequirement) string {
		return hdfutil.ComputeEffectiveStatus(statusInput(req), ref)
	}
}

// asJSON compares through the wire shape, which is the contract hdf list --json
// and the TypeScript twin are held to.
func asJSON(t *testing.T, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	require.NoError(t, err)
	return string(out)
}

func TestCountAmendments_ByTypeAndRawVsEffective(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	var want struct {
		Document json.RawMessage `json:"document"`
	}
	require.NoError(t, json.Unmarshal(table.Want, &want))

	got := CountAmendments(table.Fixture, statusAt(now), now, table.ExpiringDays)
	assert.JSONEq(t, string(want.Document), asJSON(t, got))
}

func TestCountBaselineAmendments_PerBaseline(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	var want struct {
		Baselines map[string]json.RawMessage `json:"baselines"`
	}
	require.NoError(t, json.Unmarshal(table.Want, &want))
	require.Len(t, want.Baselines, len(table.Fixture.Baselines))

	for _, b := range table.Fixture.Baselines {
		t.Run(b.Name, func(t *testing.T) {
			expected, ok := want.Baselines[b.Name]
			require.True(t, ok, "no expectation for baseline %s", b.Name)
			got := CountBaselineAmendments(b, statusAt(now), now, table.ExpiringDays)
			assert.JSONEq(t, string(expected), asJSON(t, got))
		})
	}
}

func TestCountAmendments_EdgeCases(t *testing.T) {
	table, _ := loadAmendmentCountsCases(t)
	require.NotEmpty(t, table.EdgeCases)
	for _, c := range table.EdgeCases {
		t.Run(c.Name, func(t *testing.T) {
			now, err := time.Parse(time.RFC3339, c.Now)
			require.NoError(t, err)
			got := CountAmendments(c.Fixture, statusAt(now), now, c.ExpiringDays)
			assert.JSONEq(t, string(c.Want), asJSON(t, got))
		})
	}
}

// The per-type counts are the numbers hdf query --disposition reports, so a
// summary and a query over the same document can never disagree.
func TestCountAmendments_ByTypeMatchesDispositionFilter(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	got := CountAmendments(table.Fixture, statusAt(now), now, table.ExpiringDays)
	require.NotEmpty(t, got.ByType)

	for _, kind := range DispositionValues {
		matches := Filter(context.Background(), table.Fixture, Options{Disposition: In(kind), Now: now})
		assert.Equal(t, len(matches), got.ByType[kind], "disposition %s", kind)
	}
}

func TestCountAmendments_EmptyDocumentHasEmptyMaps(t *testing.T) {
	ref := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	got := CountAmendments(hdf.HDFResults{}, statusAt(ref), ref, 30)
	assert.JSONEq(t,
		`{"applied":0,"byType":{},"byEffectiveStatus":{},"expired":0,"expiringWithin":{"days":30,"count":0},"rawCompliance":0}`,
		asJSON(t, got))
}

// A negative window cannot hold anything; it counts nothing rather than
// reaching backwards into lapsed amendments.
func TestCountAmendments_NegativeWindowCountsNothingExpiring(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	got := CountAmendments(table.Fixture, statusAt(now), now, -5)
	assert.Equal(t, 0, got.ExpiringWithin.Count)
	assert.Equal(t, 0, got.ExpiringWithin.Days)
}

// A nil resolver counts every requirement under an empty status, matching
// CountControlsByStatus, rather than panicking.
func TestCountAmendments_NilResolverDoesNotPanic(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	got := CountAmendments(table.Fixture, nil, now, table.ExpiringDays)
	assert.Equal(t, 10, got.Applied)
	assert.Equal(t, 13, got.ByEffectiveStatus[""].Total)
}

// A zero reference means now. The table's window edges and the never-expiring
// entry are dropped so the expectation is a handful of clock-proof facts: one 2020
// lapse and two POA&Ms in force until 2099.
func TestCountAmendments_ZeroReferenceMeansNow(t *testing.T) {
	table, _ := loadAmendmentCountsCases(t)
	clockProof := map[string]bool{"B-WAIVER-LAPSED": true, "B-POAMS-ARRAY": true}
	b := table.Fixture.Baselines[1]
	kept := b.Requirements[:0:0]
	for _, r := range b.Requirements {
		if clockProof[r.ID] {
			kept = append(kept, r)
		}
	}
	b.Requirements = kept
	doc := hdf.HDFResults{Baselines: []hdf.EvaluatedBaseline{table.Fixture.Baselines[0], b}}

	got := CountAmendments(doc, statusAt(time.Time{}), time.Time{}, 0)
	assert.Equal(t, 1, got.Expired)
	assert.Equal(t, 2, got.ByType[string(hdf.Poam)])
	assert.Equal(t, 4, got.Applied)
}

// The window is days of 24 hours, as in the TypeScript twin, not calendar days in
// the reference's zone: across a DST change those differ by an hour. Daylight time
// begins on 2099-03-08 in New York, so 30 days from 2099-03-01T00:00-05:00 end at
// 05:00Z on 2099-03-31, and an entry lapsing at 04:30Z is inside the window.
func TestCountAmendments_WindowIsTwentyFourHourDaysAcrossDST(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	require.NoError(t, err)
	ref := time.Date(2099, 3, 1, 0, 0, 0, 0, ny)
	req := hdf.EvaluatedRequirement{
		ID:      "DST",
		Results: resultsWith(hdf.Failed),
		StatusOverrides: []hdf.StatusOverride{{
			Type:      hdf.OverrideTypeWaiver,
			Status:    ptrStatus(hdf.Passed),
			AppliedAt: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC),
			ExpiresAt: time.Date(2099, 3, 31, 4, 30, 0, 0, time.UTC),
		}},
	}
	got := CountAmendments(hdf.HDFResults{Baselines: []hdf.EvaluatedBaseline{{Requirements: []hdf.EvaluatedRequirement{req}}}}, nil, ref, 30)
	assert.Equal(t, 1, got.ExpiringWithin.Count)
}

func ptrStatus(s hdf.ResultStatus) *hdf.ResultStatus { return &s }

// The window's far edge is inclusive to the nanosecond, including when ref itself
// carries a fraction of a second.
func TestWithinDays_SubSecondEdge(t *testing.T) {
	ref := time.Date(2099, 11, 1, 0, 0, 0, 500_000_000, time.UTC)
	edge := ref.Add(30 * 24 * time.Hour)
	assert.True(t, withinDays(edge, ref, 30))
	assert.True(t, withinDays(edge.Add(-600*time.Millisecond), ref, 30))
	assert.False(t, withinDays(edge.Add(300*time.Millisecond), ref, 30))
	assert.False(t, withinDays(edge.Add(600*time.Millisecond), ref, 30))
}

// One requirement's governing amendment is exactly what the disposition filter
// selects it under, and empty for a requirement no filter value selects.
func TestGoverningAmendmentType_MatchesDispositionFilter(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	want := map[string]string{}
	for _, kind := range DispositionValues {
		for _, m := range Filter(context.Background(), table.Fixture, Options{Disposition: In(kind), Now: now}) {
			want[m.Baseline+"/"+m.ID] = kind
		}
	}
	require.NotEmpty(t, want)

	governed := 0
	for _, b := range table.Fixture.Baselines {
		for _, req := range b.Requirements {
			got := GoverningAmendmentType(req, now)
			assert.Equal(t, want[b.Name+"/"+req.ID], got, req.ID)
			if got != "" {
				governed++
			}
		}
	}
	assert.Equal(t, 10, governed, "the table's applied count")
}

func TestGoverningAmendmentType_ZeroReferenceMeansNow(t *testing.T) {
	table, _ := loadAmendmentCountsCases(t)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, req := range table.Fixture.Baselines[1].Requirements {
		byID[req.ID] = req
	}
	assert.Equal(t, "", GoverningAmendmentType(byID["B-WAIVER-LAPSED"], time.Time{}), "lapsed in 2020")
	assert.Equal(t, string(hdf.Poam), GoverningAmendmentType(byID["B-POAMS-ARRAY"], time.Time{}), "in force until 2099")
}

// The status breakdown credits each requirement to the type StatusAmendmentType
// names, so a report's per-requirement "by" and its counts cannot disagree.
func TestStatusAmendmentType_IsWhatTheStatusBreakdownCounts(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	var want struct {
		Document struct {
			ByEffectiveStatus map[string]struct {
				ByType map[string]int `json:"byType"`
			} `json:"byEffectiveStatus"`
		} `json:"document"`
	}
	require.NoError(t, json.Unmarshal(table.Want, &want))

	got := map[string]map[string]int{}
	for _, b := range table.Fixture.Baselines {
		for _, req := range b.Requirements {
			if kind := StatusAmendmentType(req, now); kind != "" {
				status := statusAt(now)(req)
				if got[status] == nil {
					got[status] = map[string]int{}
				}
				got[status][kind]++
			}
		}
	}
	for status, bucket := range want.Document.ByEffectiveStatus {
		if len(bucket.ByType) > 0 {
			assert.Equal(t, bucket.ByType, got[status], status)
		}
	}
}

// A status comes only from a status-setting override, so a newer entry that
// sets none (an impact-only riskAdjustment, a POA&M) governs disposition without
// taking the credit for the status.
func TestStatusAmendmentType_CreditsTheOverrideThatSetTheStatus(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, b := range table.Fixture.Baselines {
		for _, req := range b.Requirements {
			byID[req.ID] = req
		}
	}

	adjusted := byID["B-WAIVED-THEN-ADJUSTED"]
	assert.Equal(t, "riskAdjustment", GoverningAmendmentType(adjusted, now))
	assert.Equal(t, string(hdf.OverrideTypeWaiver), StatusAmendmentType(adjusted, now))

	planned := byID["A-FALSE-POSITIVE"]
	planned.Poams = []hdf.PoamElement{{
		AppliedAt: planned.StatusOverrides[0].AppliedAt.Add(24 * time.Hour),
		ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
	}}
	assert.Equal(t, string(hdf.Poam), GoverningAmendmentType(planned, now))
	assert.Equal(t, string(hdf.FalsePositive), StatusAmendmentType(planned, now))

	// Nothing set the status, so the governing amendment keeps the credit.
	assert.Equal(t, string(hdf.Poam), StatusAmendmentType(byID["B-POAMS-ARRAY"], now))
	assert.Equal(t, "", StatusAmendmentType(byID["B-WAIVER-LAPSED"], now), "lapsed, so nothing governs")
	assert.Equal(t, "", StatusAmendmentType(byID["A-NOT-APPLICABLE"], now))
}

func TestStatusAmendmentType_ZeroReferenceMeansNow(t *testing.T) {
	table, _ := loadAmendmentCountsCases(t)
	byID := map[string]hdf.EvaluatedRequirement{}
	for _, req := range table.Fixture.Baselines[1].Requirements {
		byID[req.ID] = req
	}
	assert.Equal(t, "", StatusAmendmentType(byID["B-WAIVER-LAPSED"], time.Time{}), "lapsed in 2020")
	assert.Equal(t, string(hdf.OverrideTypeWaiver), StatusAmendmentType(byID["B-WAIVED-THEN-ADJUSTED"], time.Time{}), "in force until 2099")
}

// Groups judged at one instant are the document counted whole.
func TestCountAmendmentGroups_OneInstantIsTheDocument(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	groups := make([]AmendmentGroup, len(table.Fixture.Baselines))
	for i, b := range table.Fixture.Baselines {
		groups[i] = AmendmentGroup{Baselines: []hdf.EvaluatedBaseline{b}, StatusOf: statusAt(now), Ref: now}
	}
	assert.JSONEq(t, asJSON(t, CountAmendments(table.Fixture, statusAt(now), now, table.ExpiringDays)),
		asJSON(t, CountAmendmentGroups(table.ExpiringDays, groups...)))
}

// Groups judged at different instants count each group as of its own instant,
// while raw compliance, which no instant affects, covers every group at once:
// it is not an average of the groups' percentages.
func TestCountAmendmentGroups_EachGroupAtItsOwnInstant(t *testing.T) {
	table, now := loadAmendmentCountsCases(t)
	later := now.AddDate(0, 0, 45)
	a, b := table.Fixture.Baselines[0], table.Fixture.Baselines[1]
	got := CountAmendmentGroups(table.ExpiringDays,
		AmendmentGroup{Baselines: []hdf.EvaluatedBaseline{a}, StatusOf: statusAt(now), Ref: now},
		AmendmentGroup{Baselines: []hdf.EvaluatedBaseline{b}, StatusOf: statusAt(later), Ref: later})

	ga := CountBaselineAmendments(a, statusAt(now), now, table.ExpiringDays)
	gb := CountBaselineAmendments(b, statusAt(later), later, table.ExpiringDays)
	assert.Equal(t, ga.Applied+gb.Applied, got.Applied)
	assert.Equal(t, ga.Expired+gb.Expired, got.Expired)
	assert.Equal(t, ga.ExpiringWithin.Count+gb.ExpiringWithin.Count, got.ExpiringWithin.Count)
	for kind := range got.ByType {
		assert.Equal(t, ga.ByType[kind]+gb.ByType[kind], got.ByType[kind], kind)
	}
	assert.Greater(t, gb.Expired, CountBaselineAmendments(b, statusAt(now), now, table.ExpiringDays).Expired,
		"45 days on, the entries at the window edge have lapsed, so the later instant is really used")
	assert.InDelta(t, CountAmendments(table.Fixture, nil, now, 0).RawCompliance, got.RawCompliance, 1e-9)
}

func TestDefaultExpiringWithinDays(t *testing.T) {
	assert.Equal(t, 30, DefaultExpiringWithinDays)
}
