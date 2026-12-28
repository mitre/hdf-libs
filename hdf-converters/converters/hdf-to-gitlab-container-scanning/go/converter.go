// Package hdftogitlabcontainerscanning converts HDF Results to a GitLab
// Container Scanning report (gl-container-scanning-report.json), as ADR-0027
// decides. The mapping is shared with the other security-report exporters in
// shared/go/gitlabreport.
package hdftogitlabcontainerscanning

import (
	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-container-scanning/schemas"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

const converterName = "hdf-to-gitlab-container-scanning"

// ConvertHDFToGitLabContainerScanning converts HDF Results JSON to a GitLab
// Container Scanning report.
func ConvertHDFToGitLabContainerScanning(input []byte, converterVersion string, opts gitlabreport.Options) ([]byte, error) {
	return gitlabreport.Export(input, gitlabreport.ContainerScanning, converterName, converterVersion, opts, schemas.ForVersion)
}
