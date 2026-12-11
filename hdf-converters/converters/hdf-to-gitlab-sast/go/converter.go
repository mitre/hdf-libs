// Package hdftogitlabsast converts HDF Results to a GitLab SAST report
// (gl-sast-report.json), as ADR-0027 decides. The mapping is shared with the
// Dependency Scanning exporter in shared/go/gitlabreport.
package hdftogitlabsast

import (
	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-sast/schemas"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

const converterName = "hdf-to-gitlab-sast"

// ConvertHDFToGitLabSAST converts HDF Results JSON to a GitLab SAST report.
func ConvertHDFToGitLabSAST(input []byte, converterVersion string, opts gitlabreport.Options) ([]byte, error) {
	return gitlabreport.Export(input, gitlabreport.SAST, converterName, converterVersion, opts, schemas.ForVersion)
}
