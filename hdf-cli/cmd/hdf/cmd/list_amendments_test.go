package cmd

import (
	"encoding/json"
	"strings"
	"testing"

	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The smoke amendments applied to the real merge-grype result cover five
// amendment types. Expected values were measured independently: per type and per
// status with `hdf query --disposition <type> [--status <s>] --count`, and raw
// compliance from the raw result statuses (12 failed, 14 notReviewed, so 0%).
const smokeAmendmentsJSON = `{
  "applied": 8,
  "byType": {"waiver": 1, "attestation": 1, "inherited": 2, "falsePositive": 2, "poam": 2},
  "byEffectiveStatus": {
    "passed":        {"total": 4,  "byType": {"waiver": 1, "attestation": 1, "inherited": 2}},
    "failed":        {"total": 6,  "byType": {"poam": 2}},
    "notApplicable": {"total": 2,  "byType": {"falsePositive": 2}},
    "notReviewed":   {"total": 14, "byType": {}}
  },
  "expired": 0,
  "expiringWithin": {"days": 30, "count": 0},
  "rawCompliance": 0
}`

func smokeAmended(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return applySmokeAmendments(t, dir, smokeDoc(t, dir, "scan.json", fixtures.Results.MergeGrype))
}

func listSummaryJSON(t *testing.T, args ...string) map[string]json.RawMessage {
	t.Helper()
	stdout, _, err := executeCommand(append([]string{"list"}, append(args, "--json")...)...)
	require.NoError(t, err)
	var summary map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(stdout), &summary))
	return summary
}

func TestListSummary_AmendmentsJSON(t *testing.T) {
	summary := listSummaryJSON(t, smokeAmended(t))
	require.Contains(t, summary, "amendments")
	assert.JSONEq(t, smokeAmendmentsJSON, string(summary["amendments"]))
	// Effective compliance, the figure the text prints beside the raw one.
	assert.JSONEq(t, "16.67", string(summary["compliance"]))
	// The existing fields are untouched.
	assert.JSONEq(t, "4", string(summary["passed"]))
	assert.JSONEq(t, "26", string(summary["requirements"]))
}

// Each per-type count is what hdf query --disposition reports, so the summary and
// a query over the same document cannot disagree.
func TestListSummary_AmendmentTypesMatchQuery(t *testing.T) {
	amended := smokeAmended(t)
	var block struct {
		ByType map[string]int `json:"byType"`
	}
	require.NoError(t, json.Unmarshal(listSummaryJSON(t, amended)["amendments"], &block))
	require.NotEmpty(t, block.ByType)
	for kind, n := range block.ByType {
		stdout, _, err := executeCommand("query", amended, "--disposition", kind, "--count")
		require.NoError(t, err)
		assert.Equal(t, n, atoiTrim(t, stdout), "disposition %s", kind)
	}
}

// The whole summary, so its layout is pinned: a blank line between categories,
// none between a category and its rows, every status even at zero, and one count
// column shared by every block.
func TestListSummary_AmendmentsText(t *testing.T) {
	stdout, _, err := executeCommand("list", smokeAmended(t))
	require.NoError(t, err)
	assert.Equal(t, `Baselines:    1

Requirements: 26

Components:   1
  containerImage    1

Statuses:
  ✓ passed          4  (1 by attestation, 2 by inherited, 1 by waiver)
  ✗ failed          6  (2 by poam)
  ! error           0
  ○ not_applicable  2  (2 by falsePositive)
  ? not_reviewed    14

Amendments:   8 applied
  attestation       1
  falsePositive     2
  inherited         2
  poam              2
  waiver            1
  expired           0
  expiring ≤30d     0

Compliance:   16.67% (raw 0.00%)
`, stdout)
}

// With no amendment the block still shows, at zero, as every category does.
func TestListSummary_NoAmendments(t *testing.T) {
	fixture := writeRichFixture(t)

	stdout, _, err := executeCommand("list", fixture)
	require.NoError(t, err)
	assert.Contains(t, stdout, "Amendments:   0 applied\n  expired           0\n  expiring ≤30d     0\n")
	assert.NotContains(t, stdout, " by ")

	// The JSON block is always present, so a dashboard reads one shape.
	var block struct {
		Applied int `json:"applied"`
	}
	raw := listSummaryJSON(t, fixture)["amendments"]
	require.NotEmpty(t, raw)
	require.NoError(t, json.Unmarshal(raw, &block))
	assert.Equal(t, 0, block.Applied)
}

func TestListSummary_ExpiringWithinFlag(t *testing.T) {
	amended := smokeAmended(t)

	t.Run("sets the window in days", func(t *testing.T) {
		var block struct {
			ExpiringWithin struct {
				Days int `json:"days"`
			} `json:"expiringWithin"`
		}
		require.NoError(t, json.Unmarshal(listSummaryJSON(t, amended, "--expiring-within", "7")["amendments"], &block))
		assert.Equal(t, 7, block.ExpiringWithin.Days)

		stdout, _, err := executeCommand("list", amended, "--expiring-within", "7")
		require.NoError(t, err)
		assert.Contains(t, stdout, "  expiring ≤7d      0")
	})

	// Every smoke deadline is 2099-12-31T23:59:59Z, so a 40000-day window holds all
	// eight governing amendments on any day before 2099 and the default holds none.
	t.Run("counts governing amendments inside the window", func(t *testing.T) {
		var block struct {
			ExpiringWithin struct {
				Count int `json:"count"`
			} `json:"expiringWithin"`
		}
		require.NoError(t, json.Unmarshal(listSummaryJSON(t, amended, "--expiring-within", "40000")["amendments"], &block))
		assert.Equal(t, 8, block.ExpiringWithin.Count)
	})

	// 200000 days is past the 106751 a Go Duration holds, which once wrapped the
	// window's end into the past and counted nothing.
	t.Run("counts a window longer than a Duration holds", func(t *testing.T) {
		var block struct {
			ExpiringWithin struct {
				Count int `json:"count"`
			} `json:"expiringWithin"`
		}
		require.NoError(t, json.Unmarshal(listSummaryJSON(t, amended, "--expiring-within", "200000")["amendments"], &block))
		assert.Equal(t, 8, block.ExpiringWithin.Count)
	})

	t.Run("refuses a negative window", func(t *testing.T) {
		_, _, err := executeCommand("list", amended, "--expiring-within", "-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--expiring-within")
	})
}

func atoiTrim(t *testing.T, s string) int {
	t.Helper()
	var n int
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(s)), &n))
	return n
}

// A label wider than the default column (operationalRequirement, a 5-digit
// window) widens the count column for every block, so the counts still line up.
func TestSummaryLines_ShareOneCountColumn(t *testing.T) {
	got := summaryLines([]summaryBlock{
		{header: "Statuses:", rows: []summaryRow{{mark: "✓", label: "passed", count: 3, note: "1 by waiver"}}},
		{header: "Amendments:   2 applied", rows: []summaryRow{
			{label: "operationalRequirement", count: 1},
			{label: "expiring ≤40000d", count: 2},
		}},
		{header: "Compliance:   50.00% (raw 50.00%)"},
	})
	assert.Equal(t, `Statuses:
  ✓ passed               3  (1 by waiver)

Amendments:   2 applied
  operationalRequirement 1
  expiring ≤40000d       2

Compliance:   50.00% (raw 50.00%)
`, got)
}

// Every status the display does not recognize folds into not_reviewed, so its
// amendments add to that line's rather than replacing them.
func TestAmendmentsByDisplayStatus_MergesFoldedStatuses(t *testing.T) {
	got := amendmentsByDisplayStatus(map[string]hdfengine.AmendmentStatusCounts{
		"notReviewed": {Total: 2, ByType: map[string]int{"attestation": 1, "waiver": 1}},
		"skipped":     {Total: 1, ByType: map[string]int{"waiver": 1}},
		"passed":      {Total: 1, ByType: map[string]int{"waiver": 1}},
	})
	assert.Equal(t, map[string]map[string]int{
		StatusNotReviewed: {"attestation": 1, "waiver": 2},
		StatusPassed:      {"waiver": 1},
	}, got)
}

// A revoked override is history: whether or not its own deadline has passed, it is
// neither applied nor counted as expired, while an unrevoked lapsed one still is.
func TestListSummary_RevokedOverrideIsNotExpired(t *testing.T) {
	override := func(revoked string) string {
		return `[{"type": "waiver", "status": "passed", "reason": "r",
			"appliedBy": {"type": "username", "identifier": "reviewer"},
			"appliedAt": "2019-01-01T00:00:00Z", "expiresAt": "2020-01-01T00:00:00Z"` + revoked + `}]`
	}
	requirement := func(id, overrides string) string {
		return `{"id": "` + id + `", "impact": 0.5, "tags": {}, "title": "t",
			"descriptions": [{"label": "default", "data": "d"}],
			"results": [{"status": "failed", "codeDesc": "c", "startTime": "2019-01-01T00:00:00Z"}],
			"statusOverrides": ` + overrides + `}`
	}
	doc := []byte(`{"baselines": [{"name": "b", "requirements": [` +
		requirement("REVOKED", override(`, "revokedAt": "2019-06-01T00:00:00Z"`)) + `,` +
		requirement("LAPSED", override("")) + `]}]}`)
	verdict := validators.ValidateResults(doc)
	require.True(t, verdict.Valid, verdict.Error())

	var block hdfengine.AmendmentCounts
	path := smokeDoc(t, t.TempDir(), "revoked.json", doc)
	require.NoError(t, json.Unmarshal(listSummaryJSON(t, path)["amendments"], &block))
	assert.Equal(t, 1, block.Expired, "only the unrevoked waiver lapsed")
	assert.Equal(t, 0, block.Applied, "neither governs")
	assert.Equal(t, 0, block.ExpiringWithin.Count)
}
