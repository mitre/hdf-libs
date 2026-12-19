package convert

import (
	"fmt"

	hdftogitlabsast "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-sast/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

// hdfToGitLabSASTConverter writes a GitLab SAST report; @<version> on the target
// picks the schema version and --baseline one baseline (ADR-0027).
type hdfToGitLabSASTConverter struct {
	opts gitlabreport.Options
}

func (c *hdfToGitLabSASTConverter) Name() string { return "HDF Results to GitLab SAST" }

func (c *hdfToGitLabSASTConverter) SetOutputVersion(v string) { c.opts.Version = v }

func (c *hdfToGitLabSASTConverter) SetBaseline(name string) { c.opts.Baseline = name }

func (c *hdfToGitLabSASTConverter) SetHDFDetails(on bool) { c.opts.HDFDetails = on }

func (c *hdfToGitLabSASTConverter) SetProjectRoot(root string) { c.opts.ProjectRoot = root }

func (c *hdfToGitLabSASTConverter) Convert(input []byte) ([]byte, error) {
	out, err := hdftogitlabsast.ConvertHDFToGitLabSAST(input, version, c.opts)
	if err != nil {
		return nil, fmt.Errorf("hdf-to-gitlab-sast conversion failed: %w", err)
	}
	return out, nil
}

func init() {
	RegisterConverter("hdf", "gitlab-sast", &hdfToGitLabSASTConverter{})
}
