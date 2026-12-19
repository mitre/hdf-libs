package xccdf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type identifyFixtureCase struct {
	File    string `json:"file"`
	Shape   string `json:"shape"`
	Version string `json:"version"`
	Family  string `json:"family"`
}

type identifyInlineCase struct {
	Name    string `json:"name"`
	XML     string `json:"xml"`
	Shape   string `json:"shape"`
	Version string `json:"version"`
	Family  string `json:"family"`
	Error   string `json:"error"`
	Why     string `json:"why"`
}

type identifyCases struct {
	Fixtures []identifyFixtureCase `json:"fixtures"`
	Cases    []identifyInlineCase  `json:"cases"`
}

func loadIdentifyCases(t *testing.T) identifyCases {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "shared", "xccdf-identify-cases.json"))
	require.NoError(t, err)
	var table identifyCases
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Fixtures, "an empty table would pass vacuously")
	require.NotEmpty(t, table.Cases, "an empty table would pass vacuously")
	return table
}

// The identifier is implemented twice, so its expectations live in one file
// both languages read: every fixture, and an inline document per rule.
func TestIdentify_SharedCases(t *testing.T) {
	table := loadIdentifyCases(t)

	for _, c := range table.Fixtures {
		t.Run(c.File, func(t *testing.T) {
			got, err := Identify(loadFixture(t, c.File))
			require.NoError(t, err)
			assert.Equal(t, Identity{Shape: c.Shape, Version: c.Version, Family: c.Family}, got)
		})
	}
	for _, c := range table.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := Identify([]byte(c.XML))
			if c.Error != "" {
				require.ErrorContains(t, err, c.Error, c.Why)
				return
			}
			require.NoError(t, err, c.Why)
			assert.Equal(t, Identity{Shape: c.Shape, Version: c.Version, Family: c.Family}, got, c.Why)
		})
	}
}

// A fixture added without a case would never have its family checked.
func TestIdentify_EveryFixtureIsACase(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "fixtures", "input"))
	require.NoError(t, err)
	var onDisk []string
	for _, e := range entries {
		onDisk = append(onDisk, e.Name())
	}
	var listed []string
	for _, c := range loadIdentifyCases(t).Fixtures {
		listed = append(listed, c.File)
	}
	sort.Strings(onDisk)
	sort.Strings(listed)
	assert.Equal(t, onDisk, listed)
}

// Whatever the entry point, the document the converter writes states the
// three facts it was read by.
func TestIdentify_RecordedOnEveryDocument(t *testing.T) {
	for _, c := range loadIdentifyCases(t).Fixtures {
		t.Run(c.File, func(t *testing.T) {
			out, _, err := ConvertXccdfToHDF(loadFixture(t, c.File), converterVersion)
			require.NoError(t, err)

			var doc struct {
				Extensions struct {
					Passthrough map[string]any `json:"passthrough"`
				} `json:"extensions"`
			}
			require.NoError(t, json.Unmarshal(out, &doc))
			assert.Equal(t, c.Shape, doc.Extensions.Passthrough["documentShape"])
			assert.Equal(t, c.Version, doc.Extensions.Passthrough["xccdfVersion"])
			assert.Equal(t, c.Family, doc.Extensions.Passthrough["benchmarkFamily"])
		})
	}
}

// A document that matches two families is refused by every entry point; it is
// never converted under a guessed family.
func TestIdentify_TwoFamiliesStopConversion(t *testing.T) {
	var twoFamilies string
	for _, c := range loadIdentifyCases(t).Cases {
		if c.Name == "two families" {
			twoFamilies = c.XML
		}
	}
	require.NotEmpty(t, twoFamilies, "the shared file must keep its two-families case")

	_, err := ConvertXccdfBenchmarkToHDF([]byte(twoFamilies), converterVersion)
	require.ErrorContains(t, err, "more than one benchmark family")
	_, _, err = ConvertXccdfToHDF([]byte(twoFamilies), converterVersion)
	require.ErrorContains(t, err, "more than one benchmark family")
}
