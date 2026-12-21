package xccdf

import (
	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
)

func init() {
	registry.Register(registry.ConverterFingerprint{
		ID:          "xccdf-results-to-hdf",
		Label:       "XCCDF/ARF",
		Direction:   registry.DirectionIngest,
		InputFamily: registry.FamilyXML,
		OutputType:  registry.OutputResults,
		Source:      "xccdf",
		Fingerprint: func(input any) float64 {
			s, ok := input.(string)
			if !ok {
				return 0
			}
			// The identifier's own root rule: an XCCDF Benchmark or an ARF
			// asset-report-collection, each in its namespace.
			if isXccdfRoot(peekRootElement([]byte(s))) {
				return 1.0
			}
			return 0
		},
	})
}
