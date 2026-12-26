package hdftogitlabsast

import (
	"encoding/json"
	"testing"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/gitlabreport"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testVersion = "1.2.3"

func at(ref string, line float64) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) { r.SourceLocation = &hdf.SourceLocation{Ref: &ref, Line: &line} }
}

func convert(t *testing.T, doc hdf.HDFResults, opts gitlabreport.Options) map[string]any {
	t.Helper()
	input, err := json.Marshal(doc)
	require.NoError(t, err)
	out, err := ConvertHDFToGitLabSAST(input, testVersion, opts)
	require.NoError(t, err)
	var report map[string]any
	require.NoError(t, json.Unmarshal(out, &report))
	return report
}

func vulnerabilities(t *testing.T, report map[string]any) []any {
	t.Helper()
	v, ok := report["vulnerabilities"].([]any)
	require.True(t, ok, "vulnerabilities is not an array")
	return v
}

func TestConvert_FailedOnlyWithStableID(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("scan",
		testhdf.Req("RULE-1", testhdf.Status(hdf.Failed), at("src/app.py", 12)),
		testhdf.Req("RULE-2", testhdf.Status(hdf.Passed), at("src/ok.py", 3)),
	))
	first := convert(t, doc, gitlabreport.Options{})
	vulns := vulnerabilities(t, first)
	require.Len(t, vulns, 1, "only the failed requirement is a vulnerability")

	vuln, ok := vulns[0].(map[string]any)
	require.True(t, ok)
	// RFC 9562 Appendix B.2 UUIDv8: SHA-256 over the URL namespace and the id prefix
	// + "scan\x00RULE-1\x00src/app.py\x0012", computed with Python's hashlib.
	assert.Equal(t, "2fff0d44-7b29-82a7-acbd-64bd9b0143e9", vuln["id"])
	assert.Equal(t, map[string]any{"file": "src/app.py", "start_line": 12.0}, vuln["location"])

	assert.Equal(t, first, convert(t, doc, gitlabreport.Options{}), "a second run gives the same report")
}
