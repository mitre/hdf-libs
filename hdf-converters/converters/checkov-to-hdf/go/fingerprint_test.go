package checkov

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFingerprint_SingleObject(t *testing.T) {
	input := `{"check_type":"terraform","results":{"passed_checks":[],"failed_checks":[],"skipped_checks":[]},"summary":{"checkov_version":"3.2.524"}}`
	result := registry.DetectConverter([]byte(input))
	require.NotNil(t, result, "should detect checkov single object")
	assert.Equal(t, "checkov-to-hdf", result.Fingerprint.ID)
	assert.GreaterOrEqual(t, result.Confidence, 0.8)
}

func TestFingerprint_Array(t *testing.T) {
	input := `[{"check_type":"terraform","results":{"passed_checks":[],"failed_checks":[],"skipped_checks":[]},"summary":{"checkov_version":"3.2.524"}}]`
	result := registry.DetectConverter([]byte(input))
	require.NotNil(t, result, "should detect checkov array format")
	assert.Equal(t, "checkov-to-hdf", result.Fingerprint.ID)
	assert.GreaterOrEqual(t, result.Confidence, 0.8)
}

func TestFingerprint_NotCheckov(t *testing.T) {
	input := `{"Issues":[],"GosecVersion":"2.0"}`
	result := registry.DetectConverter([]byte(input))
	if result != nil {
		assert.NotEqual(t, "checkov-to-hdf", result.Fingerprint.ID)
	}
}

func TestFingerprint_NoResults(t *testing.T) {
	input := `{"check_type":"terraform"}`
	result := registry.DetectConverter([]byte(input))
	if result != nil {
		assert.NotEqual(t, "checkov-to-hdf", result.Fingerprint.ID)
	}
}

func checkovScore(t *testing.T, input []byte) float64 {
	t.Helper()
	var doc any
	require.NoError(t, json.Unmarshal(input, &doc))
	fp := registry.GetFingerprint("checkov-to-hdf")
	require.NotNil(t, fp, "checkov-to-hdf fingerprint should be registered")
	return fp.Fingerprint(doc)
}

func TestFingerprint_QuietOutputWithoutPassedChecks(t *testing.T) {
	quiet, err := os.ReadFile(filepath.Join("..", "fixtures", "input", "quiet.json"))
	require.NoError(t, err)

	assert.InDelta(t, 1.0, checkovScore(t, quiet), 0, "single object")
	list := append(append([]byte("["), quiet...), ']')
	assert.InDelta(t, 1.0, checkovScore(t, list), 0, "list")
}

func TestFingerprint_CheckArrays(t *testing.T) {
	cases := map[string]struct {
		results string
		want    float64
	}{
		"passed only":         {`{"passed_checks":[]}`, 1.0},
		"failed only":         {`{"failed_checks":[]}`, 1.0},
		"neither":             {`{"skipped_checks":[]}`, 0},
		"failed not an array": {`{"passed_checks":[],"failed_checks":{}}`, 0},
		"passed not an array": {`{"passed_checks":null,"failed_checks":[]}`, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			input := `{"check_type":"terraform","results":` + tc.results +
				`,"summary":{"checkov_version":"3.4.15"}}`
			assert.InDelta(t, tc.want, checkovScore(t, []byte(input)), 0)
		})
	}
}
