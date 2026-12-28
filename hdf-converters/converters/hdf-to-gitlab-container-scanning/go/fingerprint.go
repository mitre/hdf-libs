package hdftogitlabcontainerscanning

import "github.com/mitre/hdf-libs/hdf-converters/v3/registry"

func init() {
	registry.Register(registry.ConverterFingerprint{
		ID:          "hdf-to-gitlab-container-scanning",
		Label:       "HDF to GitLab Container Scanning",
		Direction:   registry.DirectionExport,
		InputFamily: registry.FamilyJSON,
		OutputType:  registry.OutputRaw,
		Fingerprint: registry.HDFResultsInput,
	})
}
