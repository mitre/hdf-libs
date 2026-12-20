package convert

import (
	"fmt"

	hdftogitlabdependencyscanning "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-dependency-scanning/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

// hdfToGitLabDependencyScanningConverter writes a GitLab Dependency Scanning
// report; @<version> on the target picks the schema version, --baseline one
// baseline and --project-root the checkout a manifest path is relative to (ADR-0027).
type hdfToGitLabDependencyScanningConverter struct {
	opts gitlabreport.Options
}

func (c *hdfToGitLabDependencyScanningConverter) Name() string {
	return "HDF Results to GitLab Dependency Scanning"
}

func (c *hdfToGitLabDependencyScanningConverter) SetOutputVersion(v string) { c.opts.Version = v }

func (c *hdfToGitLabDependencyScanningConverter) SetBaseline(name string) { c.opts.Baseline = name }

func (c *hdfToGitLabDependencyScanningConverter) SetHDFDetails(on bool) { c.opts.HDFDetails = on }

func (c *hdfToGitLabDependencyScanningConverter) SetProjectRoot(root string) {
	c.opts.ProjectRoot = root
}

func (c *hdfToGitLabDependencyScanningConverter) Convert(input []byte) ([]byte, error) {
	out, err := hdftogitlabdependencyscanning.ConvertHDFToGitLabDependencyScanning(input, version, c.opts)
	if err != nil {
		return nil, fmt.Errorf("hdf-to-gitlab-dependency-scanning conversion failed: %w", err)
	}
	return out, nil
}

func init() {
	RegisterConverter("hdf", "gitlab-dependency-scanning", &hdfToGitLabDependencyScanningConverter{})
}
