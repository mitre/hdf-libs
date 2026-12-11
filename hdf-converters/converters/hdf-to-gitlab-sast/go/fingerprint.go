package hdftogitlabsast

import "github.com/mitre/hdf-libs/hdf-converters/v3/registry"

func init() {
	registry.Register(registry.ConverterFingerprint{
		ID:          "hdf-to-gitlab-sast",
		Label:       "HDF to GitLab SAST",
		Direction:   registry.DirectionExport,
		InputFamily: registry.FamilyJSON,
		OutputType:  registry.OutputRaw,
		Fingerprint: registry.HDFResultsInput,
	})
}
