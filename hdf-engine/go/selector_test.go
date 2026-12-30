package hdfengine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type componentMatchCase struct {
	Name             string          `json:"name"`
	ResultsComponent hdf.Component   `json:"resultsComponent"`
	SystemComponents []hdf.Component `json:"systemComponents"`
	Expect           struct {
		Index    int      `json:"index"`
		Rule     string   `json:"rule"`
		Reason   string   `json:"reason"`
		Warnings []string `json:"warnings"`
	} `json:"expect"`
}

func loadComponentMatchCases(t *testing.T) []componentMatchCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "component-match-cases.json"))
	require.NoError(t, err)
	var table struct {
		Cases []componentMatchCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &table))
	require.Len(t, table.Cases, 18, "an empty or truncated table would pass vacuously")
	return table.Cases
}

// Parity: test/selector.test.ts reads the same table and runs the same cases.
func TestMatchComponent_MatchesSharedCases(t *testing.T) {
	for _, tc := range loadComponentMatchCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			got := MatchComponent(tc.ResultsComponent, tc.SystemComponents)
			assert.Equal(t, tc.Expect.Index, got.Index, "index")
			assert.Equal(t, MatchRule(tc.Expect.Rule), got.Rule, "rule")
			assert.Equal(t, NoMatchReason(tc.Expect.Reason), got.Reason, "reason")
			assert.Equal(t, tc.Expect.Warnings, got.Warnings, "warnings")
			assert.Equal(t, tc.Expect.Rule != "", got.Matched(), "matched")
		})
	}
}

// Web tier's own labels satisfy its own selector, so a matcher that read the
// system component's labels instead of the results component's would pick it.
func TestMatchComponent_ReadsTheResultsComponentsOwnLabelsOnly(t *testing.T) {
	results := hdf.Component{Name: "app-01", Labels: map[string]string{"component": "AppTier"}}
	system := []hdf.Component{
		{
			Name:           "Web tier",
			Labels:         map[string]string{"component": "WebTier"},
			TargetSelector: map[string]string{"labels.component": "WebTier"},
		},
		{Name: "App tier", TargetSelector: map[string]string{"labels.component": "AppTier"}},
	}
	got := MatchComponent(results, system)
	assert.Equal(t, 1, got.Index)
	assert.Equal(t, MatchRuleTargetSelector, got.Rule)
	assert.Equal(t, NoMatchNone, got.Reason)
	assert.Equal(t, []string{}, got.Warnings)
}
