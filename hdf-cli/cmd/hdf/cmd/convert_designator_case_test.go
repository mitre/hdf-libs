package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"testing"

	fixtures "github.com/mitre/hdf-libs/hdf-fixtures/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RFC 3339 §5.6 admits a lowercase t and z and hdf validate accepts them, but
// Go's typed decode refuses them, so every typed converter failed on input the
// validator had just passed. These convert one document twice, once in each
// designator case, and require the two runs to agree.

// A JSON string whose entire value is a canonical UTC date-time.
var wholeValueUTCDateTime = regexp.MustCompile(`"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2}(?:\.\d+)?)Z"`)

// designatorCaseVariants writes the shared Results fixture twice, canonical and
// with every whole-value date-time's designators lowered.
func designatorCaseVariants(t *testing.T) (upper, lower string) {
	t.Helper()
	dir := t.TempDir()
	upper = filepath.Join(dir, "upper.json")
	lower = filepath.Join(dir, "lower.json")

	lowered := wholeValueUTCDateTime.ReplaceAll(fixtures.Results.Minimal, []byte(`"${1}t${2}z"`))
	require.NotEqual(t, string(fixtures.Results.Minimal), string(lowered),
		"fixture carries no whole-value date-time, so this test would prove nothing")

	require.NoError(t, os.WriteFile(upper, fixtures.Results.Minimal, 0o600))
	require.NoError(t, os.WriteFile(lower, lowered, 0o600))
	return upper, lower
}

// convertToFile runs one conversion and returns the bytes it wrote.
func convertToFile(t *testing.T, source, target, ext string) []byte {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "out."+ext)
	_, stderr, err := executeCommand("convert", "--from", "hdf", "--to", target, source, "-o", dst)
	require.NoError(t, err, "convert --to %s failed (stderr: %s)", target, stderr)
	data, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	return data
}

// dateTimes returns every canonical date-time in a JSON document, sorted.
func dateTimes(t *testing.T, raw []byte) []string {
	t.Helper()
	var doc any
	require.NoError(t, json.Unmarshal(raw, &doc))

	var found []string
	var walk func(any)
	walk = func(node any) {
		switch value := node.(type) {
		case map[string]any:
			for _, child := range value {
				walk(child)
			}
		case []any:
			for _, child := range value {
				walk(child)
			}
		case string:
			if wholeValueUTCDateTime.MatchString(`"` + value + `"`) {
				found = append(found, value)
			}
		}
	}
	walk(doc)
	sort.Strings(found)
	return found
}

func TestConvertCommand_LowercaseDesignatorsValidate(t *testing.T) {
	upper, lower := designatorCaseVariants(t)
	for name, path := range map[string]string{"upper": upper, "lower": lower} {
		t.Run(name, func(t *testing.T) {
			_, stderr, err := executeCommand("validate", path)
			require.NoError(t, err, "validate rejected the %s form (stderr: %s)", name, stderr)
		})
	}
}

func TestConvertCommand_LowercaseDesignatorsToCSV(t *testing.T) {
	upper, lower := designatorCaseVariants(t)
	assert.Equal(t,
		string(convertToFile(t, upper, "csv", "csv")),
		string(convertToFile(t, lower, "csv", "csv")),
		"csv output must not depend on the designator case of the input")
}

func TestConvertCommand_LowercaseDesignatorsToOscalSAR(t *testing.T) {
	upper, lower := designatorCaseVariants(t)
	// Byte comparison is not available here: the exporter mints a fresh UUID per
	// run. The instants are what this card is about, so compare those.
	assert.Equal(t,
		dateTimes(t, convertToFile(t, upper, "oscal-sar", "json")),
		dateTimes(t, convertToFile(t, lower, "oscal-sar", "json")),
		"oscal-sar must emit the same instants for either designator case")
}
