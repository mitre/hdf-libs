package convert

import (
	"fmt"

	hdftogitlabcontainerscanning "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-container-scanning/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

// hdfToGitLabContainerScanningConverter writes a GitLab Container Scanning
// report; @<version> on the target picks the schema version and --baseline one
// baseline (ADR-0027).
type hdfToGitLabContainerScanningConverter struct {
	opts gitlabreport.Options
}

func (c *hdfToGitLabContainerScanningConverter) Name() string {
	return "HDF Results to GitLab Container Scanning"
}

func (c *hdfToGitLabContainerScanningConverter) SetOutputVersion(v string) { c.opts.Version = v }

func (c *hdfToGitLabContainerScanningConverter) SetBaseline(name string) { c.opts.Baseline = name }

func (c *hdfToGitLabContainerScanningConverter) SetHDFDetails(on bool) { c.opts.HDFDetails = on }

func (c *hdfToGitLabContainerScanningConverter) Convert(input []byte) ([]byte, error) {
	out, err := hdftogitlabcontainerscanning.ConvertHDFToGitLabContainerScanning(input, version, c.opts)
	if err != nil {
		return nil, fmt.Errorf("hdf-to-gitlab-container-scanning conversion failed: %w", err)
	}
	return out, nil
}

func init() {
	RegisterConverter("hdf", "gitlab-container-scanning", &hdfToGitLabContainerScanningConverter{})
}
