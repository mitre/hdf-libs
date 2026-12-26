package emass_test

import (
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The crosswalk reads hdf-system.identifier as an eMASS system id only under
// the https://emass.mil scheme; any other scheme names an id some other
// authority issued, which pushed here would address an unrelated system.
func TestSystemID_ReadsTheIdentifierOnlyUnderTheEMASSScheme(t *testing.T) {
	id, err := emass.SystemID("36", "https://emass.mil")
	require.NoError(t, err)
	assert.Equal(t, "36", id)

	_, err = emass.SystemID("FR-2024-001", "https://fedramp.gov")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"https://fedramp.gov"`)
	assert.Contains(t, err.Error(), "https://emass.mil")

	_, err = emass.SystemID("36", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "identifierScheme")

	_, err = emass.SystemID("", "https://emass.mil")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "identifier")
}

func lookupOf(pairs map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := pairs[k]
		return v, ok
	}
}

func TestReadOperatorInput_TakesTheFileAndTheEnvironment(t *testing.T) {
	file := []byte(`{
		"pocOrganization": "Example Org",
		"assessmentProcedures": {"V-230221": "AC-1.1"}
	}`)
	input, err := emass.ReadOperatorInput(file, lookupOf(map[string]string{
		emass.EnvResources: "Assessment staff",
		emass.EnvTestedBy:  "Smith, Joe",
	}))
	require.NoError(t, err)
	assert.Equal(t, emass.OperatorInput{
		PocOrganization:     "Example Org",
		Resources:           "Assessment staff",
		TestedBy:            "Smith, Joe",
		AssessmentProcedure: map[string]string{"V-230221": "AC-1.1"},
	}, input)

	envOnly, err := emass.ReadOperatorInput(nil, lookupOf(map[string]string{emass.EnvPocOrganization: "Env Org"}))
	require.NoError(t, err)
	assert.Equal(t, "Env Org", envOnly.PocOrganization)
}

// Two sources for one value that disagree are refused: a push to a system of
// record must not settle which one an operator meant by precedence.
func TestReadOperatorInput_RefusesTwoSourcesThatDisagree(t *testing.T) {
	_, err := emass.ReadOperatorInput([]byte(`{"testedBy": "Smith, Joe"}`),
		lookupOf(map[string]string{emass.EnvTestedBy: "Doe, Jane"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "testedBy")
	assert.Contains(t, err.Error(), emass.EnvTestedBy)

	agreeing, err := emass.ReadOperatorInput([]byte(`{"testedBy": "Smith, Joe"}`),
		lookupOf(map[string]string{emass.EnvTestedBy: "Smith, Joe"}))
	require.NoError(t, err)
	assert.Equal(t, "Smith, Joe", agreeing.TestedBy)
}

// A misspelled key would otherwise be dropped and the value it carried silently
// missing from every write.
func TestReadOperatorInput_RefusesAKeyItDoesNotKnow(t *testing.T) {
	_, err := emass.ReadOperatorInput([]byte(`{"pocOrganisation": "Example Org"}`), lookupOf(nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pocOrganisation")

	_, err = emass.ReadOperatorInput([]byte(`not json`), lookupOf(nil))
	require.Error(t, err)
}

// Prepare assembles one desired state from every document in the package, and
// accounts for each requirement it does not write instead of dropping it.
func TestPrepare_AccountsForEveryRequirementAndNamesItsDocument(t *testing.T) {
	input := operatorInput()
	input.TestedBy = "Smith, Joe"
	input.AssessmentProcedure = map[string]string{"V-1": "AC-1.1"}

	prepared, err := emass.Prepare(emass.Documents{
		Results: []emass.Document{{URI: "results/scan.json", Items: []map[string]any{
			requirementT(t, map[string]any{"id": "V-1"}),
			requirementT(t, map[string]any{"id": "V-2"}),
			requirementT(t, map[string]any{"id": "V-3", "results": []any{map[string]any{
				"status": "notReviewed", "codeDesc": "not run", "startTime": "2026-01-15T12:00:00Z",
			}}}),
		}}},
		Amendments: []emass.Document{{URI: "amendments.json", Items: []map[string]any{override(t, nil)}}},
		Evidence:   []map[string]any{{"uri": "evidence/logs.ndjson", "format": "raw-log"}},
	}, input)
	require.NoError(t, err)

	sources := map[string]string{}
	for _, e := range prepared.Entities {
		sources[e.Key] = e.Source
	}
	assert.Equal(t, "results/scan.json#requirements[V-1]", sources["AC-1/AC-1.1"])
	assert.Equal(t, "amendments.json#overrides[0]", sources["RHEL-08-010010"])
	assert.Equal(t, "externalEvidence[0]", sources["logs.ndjson"])

	withheld := map[string]push.Withheld{}
	for _, w := range prepared.Withheld {
		withheld[w.Key] = w
	}
	require.Len(t, withheld, 2)
	assert.Equal(t, push.OutcomeFailed, withheld["V-2"].Outcome, "no procedure configured: it should have been written")
	assert.Equal(t, "results/scan.json#requirements[V-2]", withheld["V-2"].Source)
	assert.Equal(t, push.KindTestResult, withheld["V-2"].Kind)
	assert.Equal(t, push.OutcomeSkippedUnverifiable, withheld["V-3"].Outcome, "nothing to assert, so nothing to write")
}

// A package with no amendments needs no POA&M operator input; asking for it
// would block a results-only push on values it never uses.
func TestPrepare_ResultsOnlyNeedsNoPoamInput(t *testing.T) {
	prepared, err := emass.Prepare(emass.Documents{
		Results: []emass.Document{{URI: "r.json", Items: []map[string]any{requirementT(t, map[string]any{"id": "V-1"})}}},
	}, emass.OperatorInput{TestedBy: "Smith, Joe", AssessmentProcedure: map[string]string{"V-1": "AC-1.1"}})
	require.NoError(t, err)
	assert.Len(t, prepared.Entities, 1)
}

func TestPrepare_ReportsTruncatedProse(t *testing.T) {
	long := make([]byte, 5000)
	for i := range long {
		long[i] = 'x'
	}
	prepared, err := emass.Prepare(emass.Documents{
		Results: []emass.Document{{URI: "r.json", Items: []map[string]any{requirementT(t, map[string]any{
			"id": "V-1",
			"results": []any{map[string]any{
				"status": "passed", "codeDesc": string(long), "startTime": "2026-01-15T12:00:00Z",
			}},
		})}}},
	}, emass.OperatorInput{TestedBy: "Smith, Joe", AssessmentProcedure: map[string]string{"V-1": "AC-1.1"}})
	require.NoError(t, err)
	require.Len(t, prepared.Notices, 1)
	assert.Contains(t, prepared.Notices[0], "V-1")
	assert.Contains(t, prepared.Notices[0], "truncated")
}
