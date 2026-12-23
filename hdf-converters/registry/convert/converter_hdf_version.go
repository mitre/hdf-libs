package convert

import (
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/hdfversion"
)

// hdfVersionConverter handles HDF version transforms (e.g. hdf@2 → hdf@3).
// It auto-detects the input version when not specified and transforms to
// the target version.
type hdfVersionConverter struct {
	fromVersion string
	toVersion   string
}

// Name returns the human-readable name for this converter.
func (c *hdfVersionConverter) Name() string {
	from := c.fromVersion
	if from == "" {
		from = "auto"
	}
	to := c.toVersion
	if to == "" {
		to = hdfversion.ModernVersion
	}
	return fmt.Sprintf("HDF v%s to HDF v%s", from, to)
}

// Convert transforms HDF data between schema versions.
func (c *hdfVersionConverter) Convert(input []byte) ([]byte, error) {
	fromVer := c.fromVersion

	// If fromVersion is empty, auto-detect from input
	if fromVer == "" {
		detected, err := hdfversion.DetectHDFVersion(input)
		if err != nil {
			return nil, fmt.Errorf("HDF version detection failed: %w", err)
		}
		fromVer = detected
	}

	toVer := c.toVersion
	if toVer == "" {
		toVer = hdfversion.ModernVersion // default target is latest
	}

	if fromVer == toVer {
		return input, nil
	}

	output, warnings, err := hdfversion.TransformHDF(input, fromVer, toVer)
	if err != nil {
		return nil, fmt.Errorf("HDF version transform failed: %w", err)
	}

	// Lossy transform warning for downgrades
	fromNum, _ := strconv.Atoi(fromVer)
	toNum, _ := strconv.Atoi(toVer)
	if fromNum > toNum {
		fmt.Fprintln(os.Stderr, "Warning: HDF version downgrade is a lossy conversion. Some fields have no equivalent in the target version.")
	}
	emitTransformWarnings(warnings)

	return output, nil
}

// emitTransformWarnings prints per-item downgrade warnings to stderr so a lossy
// conversion is never silent.
func emitTransformWarnings(warnings []string) {
	writeTransformWarnings(os.Stderr, warnings)
}

// writeTransformWarnings writes the downgrade warning block to w. The slice is
// heterogeneous — some items are amendments with no v2 equivalent, others are
// v3-native fields such as components[] carried via passthrough — so the header
// stays category-neutral ("item(s)") rather than calling every item an
// amendment, and says "not fully represented" because a carried field is present
// in passthrough even when it has no native v2 home.
func writeTransformWarnings(w io.Writer, warnings []string) {
	if len(warnings) == 0 {
		return
	}
	fmt.Fprintf(w, "Warning: %d item(s) could not be fully represented in the target HDF version:\n", len(warnings))
	for _, warn := range warnings {
		fmt.Fprintf(w, "  - %s\n", warn)
	}
}

// SetInputVersion sets the source HDF version.
func (c *hdfVersionConverter) SetInputVersion(v string) {
	c.fromVersion = v
}

// SupportedVersions returns the HDF versions this converter handles.
func (c *hdfVersionConverter) SupportedVersions() []string {
	return []string{hdfversion.ModernVersion, hdfversion.LegacyVersion}
}

// SetOutputVersion sets the target HDF version for the transform; empty means
// the latest.
func (c *hdfVersionConverter) SetOutputVersion(v string) {
	if v == "" {
		v = hdfversion.ModernVersion
	}
	c.toVersion = v
}

func init() {
	// Register hdf→hdf converter for explicit version transforms
	// (e.g. --from hdf@2 --to hdf@3, or --from hdf@2 --to hdf).
	RegisterConverter("hdf", "hdf", &hdfVersionConverter{
		toVersion: hdfversion.ModernVersion, // default target is latest
	})
}

// PostProcessToVersion applies HDF version downgrade to converter output.
// Used when --to hdf@2 is combined with a non-HDF source format (the converter
// output is always modern v3). Returns the input unchanged when toVersion is
// empty or the modern version.
func PostProcessToVersion(output []byte, toVersion string) ([]byte, error) {
	if toVersion == "" || toVersion == hdfversion.ModernVersion {
		return output, nil
	}

	result, warnings, err := hdfversion.TransformHDF(output, hdfversion.ModernVersion, toVersion)
	if err != nil {
		return nil, fmt.Errorf("HDF version post-processing failed: %w", err)
	}

	fmt.Fprintln(os.Stderr, "Warning: HDF version downgrade is a lossy conversion. Some fields have no equivalent in the target version.")
	emitTransformWarnings(warnings)
	return result, nil
}
