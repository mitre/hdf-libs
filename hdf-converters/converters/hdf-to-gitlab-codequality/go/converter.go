// Package hdftogitlabcodequality converts HDF Results to a GitLab Code Quality
// report (gl-code-quality-report.json), as ADR-0027 §8 decides. The mapping is
// shared with the security-report exporters in shared/go/gitlabreport.
package hdftogitlabcodequality

import "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"

const converterName = "hdf-to-gitlab-codequality"

// ConvertHDFToGitLabCodeQuality converts HDF Results JSON to a GitLab Code
// Quality report. opts.Version must be empty: the format has no versions.
func ConvertHDFToGitLabCodeQuality(input []byte, opts gitlabreport.Options) ([]byte, error) {
	return gitlabreport.ExportCodeQuality(input, converterName, opts)
}
