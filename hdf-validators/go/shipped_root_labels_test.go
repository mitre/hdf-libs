package hdfvalidators

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The root labels and externalIds maps must be enforced identically in Go and
// TypeScript, so both read testdata/shipped-root-labels-cases.json.
type shippedRootLabelsCase struct {
	Name     string `json:"name"`
	Document string `json:"document"`
	Field    string `json:"field"`
	Value    any    `json:"value"`
	Valid    bool   `json:"valid"`
	// ErrorField is the exact path an invalid case's error must name.
	ErrorField string `json:"errorField"`
	Why        string `json:"why"`
}

func rootLabelsDocument(t *testing.T, tc shippedRootLabelsCase) map[string]any {
	t.Helper()
	switch tc.Document {
	case "results":
		return map[string]any{"baselines": []any{}, "components": []any{}, "statistics": map[string]any{}}
	case "system":
		return map[string]any{
			"name": "Enterprise Portal Production",
			"components": []any{map[string]any{
				"name": "AppTier", "type": "application",
				"componentId": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
			}},
		}
	}
	t.Fatalf("unknown document type %q", tc.Document)
	return nil
}

func TestValidate_RootLabelsAndExternalIDs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "shipped-root-labels-cases.json"))
	require.NoError(t, err, "read the shared root-labels table")
	var table struct {
		Cases []shippedRootLabelsCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.Len(t, table.Cases, 18)

	validators := map[string]func([]byte) ValidationResult{
		"results": ValidateResults,
		"system":  ValidateSystem,
	}
	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			doc := rootLabelsDocument(t, tc)
			doc[tc.Field] = tc.Value
			data, err := json.Marshal(doc)
			require.NoError(t, err)

			result := validators[tc.Document](data)
			require.Equal(t, tc.Valid, result.Valid, "%s\ngot: %s", tc.Why, result.Error())
			if !tc.Valid {
				assert.True(t, errorNamesField(result, tc.ErrorField),
					"no error names %s: %s", tc.ErrorField, result.Error())
			}
		})
	}
}

func errorNamesField(result ValidationResult, field string) bool {
	for _, e := range result.Errors {
		if e.Field == field {
			return true
		}
	}
	return false
}
