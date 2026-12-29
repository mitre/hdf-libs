package convert

import (
	hdftogitlabcodequality "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-codequality/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

// hdfToGitLabCodeQualityConverter writes a GitLab Code Quality report; --baseline
// picks one baseline, and any @<version> is refused, the format having none (ADR-0027).
type hdfToGitLabCodeQualityConverter struct {
	opts gitlabreport.Options
}

func (c *hdfToGitLabCodeQualityConverter) Name() string { return "HDF Results to GitLab Code Quality" }

func (c *hdfToGitLabCodeQualityConverter) SetOutputVersion(v string) { c.opts.Version = v }

func (c *hdfToGitLabCodeQualityConverter) SetBaseline(name string) { c.opts.Baseline = name }

func (c *hdfToGitLabCodeQualityConverter) SetProjectRoot(root string) { c.opts.ProjectRoot = root }

func (c *hdfToGitLabCodeQualityConverter) Convert(input []byte) ([]byte, error) {
	out, err := hdftogitlabcodequality.ConvertHDFToGitLabCodeQuality(input, c.opts)
	return conversionResult("hdf-to-gitlab-codequality", out, err)
}

func init() {
	RegisterConverter("hdf", "gitlab-codequality", &hdfToGitLabCodeQualityConverter{})
}
