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

type effectiveLabelsCase struct {
	Name       string            `json:"name"`
	Root       LabelSet          `json:"root"`
	Components []LabelSet        `json:"components"`
	Want       []EffectiveLabels `json:"want"`
}

func loadEffectiveLabelsCases(t *testing.T) []effectiveLabelsCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "testdata", "effective-labels-cases.json"))
	require.NoError(t, err)
	var table struct {
		Cases []effectiveLabelsCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(data, &table))
	require.NotEmpty(t, table.Cases)
	return table.Cases
}

func caseComponents(c effectiveLabelsCase) []hdf.Component {
	comps := make([]hdf.Component, len(c.Components))
	for i, s := range c.Components {
		comps[i] = hdf.Component{Name: "c", Type: "host", Labels: s.Labels, ExternalIDS: s.ExternalIDs}
	}
	return comps
}

func TestEffectiveLabels_MatchesSharedCases(t *testing.T) {
	for _, c := range loadEffectiveLabelsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			got := make([]EffectiveLabels, len(c.Components))
			for i, comp := range c.Components {
				got[i] = ResolveEffectiveLabels(c.Root, comp)
			}
			assert.Equal(t, c.Want, got)
		})
	}
}

func TestResultsEffectiveLabels_MatchesSharedCases(t *testing.T) {
	for _, c := range loadEffectiveLabelsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			doc := &hdf.HDFResults{Labels: c.Root.Labels, ExternalIDS: c.Root.ExternalIDs, Components: caseComponents(c)}
			assert.Equal(t, c.Want, ResultsEffectiveLabels(doc))
		})
	}
}

func TestSystemEffectiveLabels_MatchesSharedCases(t *testing.T) {
	for _, c := range loadEffectiveLabelsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			doc := &hdf.HDFSystem{Labels: c.Root.Labels, ExternalIDS: c.Root.ExternalIDs, Components: caseComponents(c)}
			assert.Equal(t, c.Want, SystemEffectiveLabels(doc))
		})
	}
}

func TestEffectiveLabels_NilDocument(t *testing.T) {
	assert.Equal(t, []EffectiveLabels{}, ResultsEffectiveLabels(nil))
	assert.Equal(t, []EffectiveLabels{}, SystemEffectiveLabels(nil))
}

// Resolution is on read: the root must never be copied into a component's maps.
func TestEffectiveLabels_LeavesInputsUnchanged(t *testing.T) {
	root := LabelSet{Labels: map[string]string{"system": "Portal-Prod"}, ExternalIDs: map[string]string{"emass": "1234"}}
	comp := LabelSet{Labels: map[string]string{"role": "web"}}
	got := ResolveEffectiveLabels(root, comp)

	assert.Equal(t, map[string]string{"role": "web"}, comp.Labels)
	assert.Nil(t, comp.ExternalIDs)
	assert.Equal(t, map[string]string{"system": "Portal-Prod"}, root.Labels)

	got.Labels["role"] = EffectiveValue{Value: "changed"}
	assert.Equal(t, "web", comp.Labels["role"], "the result must not alias the component's map")
}
