// Package hdftogitlabdependencyscanning converts HDF Results to a GitLab
// Dependency Scanning report (gl-dependency-scanning-report.json), as ADR-0027
// decides. The mapping is shared with the SAST exporter in shared/go/gitlabreport.
package hdftogitlabdependencyscanning

import (
	"github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-to-gitlab-dependency-scanning/schemas"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
)

const converterName = "hdf-to-gitlab-dependency-scanning"

// ConvertHDFToGitLabDependencyScanning converts HDF Results JSON to a GitLab
// Dependency Scanning report.
func ConvertHDFToGitLabDependencyScanning(input []byte, converterVersion string, opts gitlabreport.Options) ([]byte, error) {
	return gitlabreport.Export(input, gitlabreport.DependencyScanning, converterName, converterVersion, opts, schemas.ForVersion)
}
