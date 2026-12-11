package hdftooscalsar

import "github.com/mitre/hdf-libs/hdf-converters/v3/registry"

func init() {
	registry.Register(registry.ConverterFingerprint{
		ID:          "hdf-to-oscal-sar",
		Label:       "HDF to OSCAL SAR",
		Direction:   registry.DirectionExport,
		InputFamily: registry.FamilyJSON,
		OutputType:  registry.OutputRaw,
		Fingerprint: registry.HDFResultsInput,
	})
}
