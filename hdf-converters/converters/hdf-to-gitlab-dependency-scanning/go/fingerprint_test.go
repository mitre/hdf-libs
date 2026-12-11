package hdftogitlabdependencyscanning

import (
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
	"github.com/mitre/hdf-libs/hdf-converters/v3/registry/fptest"
)

func TestHdfToGitLabDependencyScanningFingerprint(t *testing.T) {
	fptest.RunFingerprintTests(t, fptest.FingerprintSpec{
		ID:          "hdf-to-gitlab-dependency-scanning",
		Label:       "HDF to GitLab Dependency Scanning",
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
			{Name: "does not match a GitLab report, which is this converter's OUTPUT", Input: map[string]any{"version": "15.0.7", "vulnerabilities": []any{}}},
			{Name: "does not match a non-object", Input: []any{}},
		},
	})
}
