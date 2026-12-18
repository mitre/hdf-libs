package hdftogitlabcodequality

import (
	"encoding/json"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func failedAt(id, ref string, line float64, message string) hdf.EvaluatedRequirement {
	return testhdf.Req(id, func(r *hdf.EvaluatedRequirement) {
		r.SourceLocation = &hdf.SourceLocation{Ref: &ref, Line: &line}
		r.Results = []hdf.RequirementResult{{Status: hdf.Failed, CodeDesc: message, Message: &message, StartTime: testhdf.DefaultStartTime}}
	})
}

func convert(t *testing.T, doc hdf.HDFResults) []map[string]any {
	t.Helper()
	input, err := json.Marshal(doc)
	require.NoError(t, err)
	out, err := ConvertHDFToGitLabCodeQuality(input, gitlabreport.Options{})
	require.NoError(t, err)
	var issues []map[string]any
	require.NoError(t, json.Unmarshal(out, &issues))
	return issues
}

func TestConvert_StableFingerprint(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("scan",
		failedAt("RULE-1", "src/app.py", 12, "tainted input reaches exec"),
		testhdf.Req("RULE-2", testhdf.Status(hdf.Passed)),
	))
	first := convert(t, doc)
	require.Len(t, first, 1, "only the failed requirement is an issue")
	// Python hashlib: sha256 of baseline, id, path, line and message, NUL-joined.
	assert.Equal(t, "82a1d63a6f6f39183b1d1a018a5a47ddb9f9fc939926028e441f1c2274f95e98", first[0]["fingerprint"])
	assert.Equal(t, first, convert(t, doc), "a second run gives the same report")

	changed := convert(t, testhdf.Doc(testhdf.Baseline("scan", failedAt("RULE-1", "src/app.py", 12, "tainted input reaches system"))))
	assert.NotEqual(t, first[0]["fingerprint"], changed[0]["fingerprint"], "changing only the message changes the fingerprint")
}

func TestConvert_RefusesASchemaVersion(t *testing.T) {
	input, err := json.Marshal(testhdf.Results())
	require.NoError(t, err)
	_, err = ConvertHDFToGitLabCodeQuality(input, gitlabreport.Options{Version: "15.0.7"})
	assert.EqualError(t, err, `hdf-to-gitlab-codequality: GitLab Code Quality has no schema versions; drop "@15.0.7"`)
}
