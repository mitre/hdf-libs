package hdftogitlabcodequality

import (
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
	"github.com/mitre/hdf-libs/hdf-converters/v3/registry/fptest"
)

func TestHdfToGitLabCodeQualityFingerprint(t *testing.T) {
	fptest.RunFingerprintTests(t, fptest.FingerprintSpec{
		ID:          "hdf-to-gitlab-codequality",
		Label:       "HDF to GitLab Code Quality",
		Direction:   registry.DirectionExport,
		InputFamily: registry.FamilyJSON,
		OutputType:  registry.OutputRaw,
		Positive: []fptest.DetectionCase{
			{
				Name:       "detects HDF results with baselines at confidence 0.5",
				Input:      map[string]any{"baselines": []any{map[string]any{"name": "scan"}}},
				Confidence: 0.5,
			},
		},
		Negative: []fptest.DetectionCase{
			{Name: "does not match when baselines is not an array", Input: map[string]any{"baselines": "not-an-array"}},
			{Name: "does not match a Code Quality report, which is this converter's OUTPUT", Input: []any{map[string]any{"check_name": "c", "fingerprint": "f"}}},
			{Name: "does not match a non-object", Input: []any{}},
		},
	})
}
