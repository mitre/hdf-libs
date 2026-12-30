package hdfdoc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	webComponentID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	dbComponentID  = "11111111-2222-3333-4444-555555555555"
	workstation01  = "workstation01.corp.contoso.com"
	server02       = "server02.corp.contoso.com"
	labelsKey      = "labels"
	externalIDsKey = "externalIds"
	labelsFlag     = "--labels"
)

// goldenResults reads a converter's committed golden, so the results under test
// are a document a converter really produced.
func goldenResults(t *testing.T, converter, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "hdf-converters", "converters",
		converter, "fixtures", "expected", name))
	require.NoError(t, err)
	require.True(t, validators.ValidateResults(data).Valid, "the golden must be a valid hdf-results document")
	return data
}

func semgrepResults(t *testing.T) []byte {
	return goldenResults(t, "semgrep-to-hdf", "real.json.hdf.json")
}

// mdeResults has four host components, each with its own rbacGroupName label
// and mde external ID.
func mdeResults(t *testing.T) []byte {
	return goldenResults(t, "msft-defender-endpoint-to-hdf", "sample.json.hdf.json")
}

func ptr(s string) *string { return &s }

// systemDoc encodes a system document and requires it to be schema-valid, so
// every system a test applies is one the hdf-system schema admits.
func systemDoc(t *testing.T, sys hdf.HDFSystem) *System {
	t.Helper()
	data, err := json.Marshal(sys)
	require.NoError(t, err)
	result := validators.ValidateSystem(data)
	require.True(t, result.Valid, "test system must be schema-valid: %v", result.Errors)
	parsed, err := ParseSystem(data)
	require.NoError(t, err)
	return parsed
}

func rootedSystem(components ...hdf.Component) hdf.HDFSystem {
	return hdf.HDFSystem{
		Name:        "Enterprise Portal Production",
		Labels:      map[string]string{"system": "Portal", "environment": "production"},
		ExternalIDS: map[string]string{"emass": "1234", "aws": "012345670123"},
		Components:  components,
	}
}

func engineeringHost(labels, ids map[string]string) hdf.Component {
	return hdf.Component{
		Name:           "Engineering workstations",
		Type:           hdf.Host,
		ComponentID:    ptr(webComponentID),
		TargetSelector: map[string]string{"labels.rbacGroupName": "Engineering"},
		Labels:         labels,
		ExternalIDS:    ids,
	}
}

func databaseTier() hdf.Component {
	return hdf.Component{Name: "DatabaseTier", Type: hdf.Database, ComponentID: ptr(dbComponentID)}
}

func decode(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc
}

func component(t *testing.T, doc map[string]any, name string) map[string]any {
	t.Helper()
	list, ok := doc["components"].([]any)
	require.True(t, ok, "document has no components array")
	for _, raw := range list {
		comp, ok := raw.(map[string]any)
		require.True(t, ok)
		if comp["name"] == name {
			return comp
		}
	}
	t.Fatalf("no component named %q", name)
	return nil
}

func stringMap(t *testing.T, holder map[string]any, field string) map[string]string {
	t.Helper()
	raw, ok := holder[field]
	if !ok {
		return nil
	}
	values, ok := raw.(map[string]any)
	require.True(t, ok, "%s is not an object", field)
	out := make(map[string]string, len(values))
	for k, v := range values {
		s, ok := v.(string)
		require.True(t, ok, "%s.%s is not a string", field, k)
		out[k] = s
	}
	return out
}

func TestApplySystem_NoSystemReturnsInputByteForByte(t *testing.T) {
	input := mdeResults(t)
	out, warnings, err := ApplySystem(input, nil, Caller{Labels: map[string]string{"env": "prod"}, LabelsSource: labelsFlag})
	require.NoError(t, err)
	assert.Equal(t, input, out)
	assert.Empty(t, warnings)
}

func TestApplySystem_RootValuesOnResultsWithNoComponents(t *testing.T) {
	input := semgrepResults(t)
	require.NotContains(t, decode(t, input), "components", "semgrep results carry no component")
	sys := systemDoc(t, rootedSystem(databaseTier()))

	out, warnings, err := ApplySystem(input, sys, Caller{})
	require.NoError(t, err)
	assert.Empty(t, warnings)

	doc := decode(t, out)
	assert.Equal(t, map[string]string{"system": "Portal", "environment": "production"}, stringMap(t, doc, labelsKey))
	assert.Equal(t, map[string]string{"emass": "1234", "aws": "012345670123"}, stringMap(t, doc, externalIDsKey))
	assert.NotContains(t, doc, "components", "no component is invented to hold the values")
	assert.True(t, validators.ValidateResults(out).Valid)
}

func TestApplySystem_RootValuesAreNotCopiedIntoComponents(t *testing.T) {
	sys := systemDoc(t, rootedSystem(engineeringHost(nil, nil), databaseTier()))
	out, _, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)

	doc := decode(t, out)
	assert.Equal(t, "Portal", stringMap(t, doc, labelsKey)["system"])
	comp := component(t, doc, workstation01)
	assert.NotContains(t, stringMap(t, comp, labelsKey), "system")
	assert.Equal(t, map[string]string{"mde": "222e6dd8c833c8a052ea231ec1b19adaf497b625"}, stringMap(t, comp, externalIDsKey))
}

func TestApplySystem_MatchedComponentGetsItsValuesUnmatchedGetNoneAndAreWarned(t *testing.T) {
	sys := systemDoc(t, rootedSystem(
		engineeringHost(map[string]string{"tier": "web"}, map[string]string{"cmdb": "CI-0042"}),
		databaseTier()))

	out, warnings, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results component "server02.corp.contoso.com": matches no system component, so only the system's root values apply`,
		`results component "laptop03.corp.contoso.com": matches no system component, so only the system's root values apply`,
		`results component "workstation04.corp.contoso.com": matches no system component, so only the system's root values apply`,
	}, warnings)

	doc := decode(t, out)
	matched := component(t, doc, workstation01)
	assert.Equal(t, map[string]string{
		"healthStatus": "active", "onboardingStatus": "onboarded", "provider": "azure",
		"rbacGroupName": "Engineering", "tier": "web",
	}, stringMap(t, matched, labelsKey))
	assert.Equal(t, map[string]string{
		"mde": "222e6dd8c833c8a052ea231ec1b19adaf497b625", "cmdb": "CI-0042",
	}, stringMap(t, matched, externalIDsKey))

	unmatched := component(t, doc, server02)
	assert.NotContains(t, stringMap(t, unmatched, labelsKey), "tier")
	assert.Equal(t, map[string]string{"mde": "333e6dd8c833c8a052ea231ec1b19adaf497b625"}, stringMap(t, unmatched, externalIDsKey))
	assert.True(t, validators.ValidateResults(out).Valid)
}

func TestApplySystem_AmbiguousMatchGetsNoneAndIsWarned(t *testing.T) {
	twin := engineeringHost(map[string]string{"tier": "twin"}, nil)
	twin.Name = "Engineering twin"
	twin.ComponentID = ptr(dbComponentID)
	sys := systemDoc(t, rootedSystem(engineeringHost(map[string]string{"tier": "web"}, nil), twin))

	out, warnings, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": matches 2 system components by targetSelector `+
			`("Engineering workstations", "Engineering twin"), so only the system's root values apply`)
	assert.NotContains(t, stringMap(t, component(t, decode(t, out), workstation01), labelsKey), "tier")
}

func TestApplySystem_SoleSystemComponentMatchesEveryResultsComponent(t *testing.T) {
	sys := systemDoc(t, rootedSystem(hdf.Component{
		Name: "Fleet", Type: hdf.Host, ComponentID: ptr(webComponentID),
		Labels: map[string]string{"fleet": "corp"},
	}))
	out, warnings, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)
	assert.Empty(t, warnings)
	doc := decode(t, out)
	for _, name := range []string{workstation01, server02} {
		assert.Equal(t, "corp", stringMap(t, component(t, doc, name), labelsKey)["fleet"], name)
	}
}

func TestApplySystem_MatchesByComponentIDTheFlagSet(t *testing.T) {
	stamped, err := ApplyComponentID(semgrepAsHost(t), dbComponentID, false)
	require.NoError(t, err)
	sys := systemDoc(t, rootedSystem(engineeringHost(nil, nil), hdf.Component{
		Name: "DatabaseTier", Type: hdf.Database, ComponentID: ptr(dbComponentID),
		Labels: map[string]string{"tier": "db"},
	}))
	out, warnings, err := ApplySystem(stamped, sys, Caller{})
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, map[string]string{"tier": "db"}, stringMap(t, component(t, decode(t, out), "scanned-host"), labelsKey))
}

// semgrepAsHost gives the semgrep golden one bare host component to match.
func semgrepAsHost(t *testing.T) []byte {
	t.Helper()
	doc := decode(t, semgrepResults(t))
	doc["components"] = []any{map[string]any{"name": "scanned-host", "type": "host"}}
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	return data
}

func TestApplySystem_SelectorKeyWarningIsPrintedOnce(t *testing.T) {
	bare := hdf.Component{
		Name: "Bare selector", Type: hdf.Host, ComponentID: ptr(webComponentID),
		TargetSelector: map[string]string{"rbacGroupName": "Engineering"},
	}
	sys := systemDoc(t, rootedSystem(bare, databaseTier()))
	_, warnings, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)

	const selectorWarning = `system component "Bare selector" (componentId ` + webComponentID +
		`): targetSelector key "rbacGroupName" is not of the form labels.<key>, so the selector matches nothing`
	count := 0
	for _, w := range warnings {
		if w == selectorWarning {
			count++
		}
	}
	assert.Equal(t, 1, count, "the selector warning repeats per results component unless de-duplicated: %v", warnings)
	assert.Len(t, warnings, 5, "one selector warning and one no-match warning per results component")
}

func TestApplySystem_PrecedenceScannerOverSystemFile(t *testing.T) {
	sys := systemDoc(t, rootedSystem(
		engineeringHost(map[string]string{"provider": "aws"}, map[string]string{"mde": "system-mde"}),
		databaseTier()))
	out, warnings, err := ApplySystem(mdeResults(t), sys, Caller{})
	require.NoError(t, err)

	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": label "provider" keeps the document's value "azure" over the system file's "aws"`)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": external ID "mde" keeps the document's value `+
			`"222e6dd8c833c8a052ea231ec1b19adaf497b625" over the system file's "system-mde"`)
	matched := component(t, decode(t, out), workstation01)
	assert.Equal(t, "azure", stringMap(t, matched, labelsKey)["provider"])
	assert.Equal(t, "222e6dd8c833c8a052ea231ec1b19adaf497b625", stringMap(t, matched, externalIDsKey)["mde"])
}

func TestApplySystem_PrecedenceLabelsFlagOverSystemFile(t *testing.T) {
	flagLabels := map[string]string{"environment": "staging"}
	labelled, err := ApplyLabels(mdeResults(t), flagLabels)
	require.NoError(t, err)
	sys := systemDoc(t, rootedSystem(
		engineeringHost(map[string]string{"environment": "production"}, nil), databaseTier()))

	out, warnings, err := ApplySystem(labelled, sys, Caller{Labels: flagLabels, LabelsSource: labelsFlag})
	require.NoError(t, err)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": label "environment" keeps the --labels value "staging" over the system file's "production"`)
	assert.Equal(t, "staging", stringMap(t, component(t, decode(t, out), workstation01), labelsKey)["environment"])
}

func TestLabelConflicts_PrecedenceLabelsFlagOverScanner(t *testing.T) {
	input := mdeResults(t)
	warnings, err := LabelConflicts(input, map[string]string{"provider": "aws", "healthStatus": "active"}, labelsFlag)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results component "workstation01.corp.contoso.com": label "provider" takes the --labels value "aws" over the scanner's "azure"`,
		`results component "server02.corp.contoso.com": label "provider" takes the --labels value "aws" over the scanner's "azure"`,
		`results component "laptop03.corp.contoso.com": label "provider" takes the --labels value "aws" over the scanner's "azure"`,
		`results component "workstation04.corp.contoso.com": label "provider" takes the --labels value "aws" over the scanner's "azure"`,
	}, warnings, "an equal value is no conflict")
}

func TestLabelConflicts_NothingToCompare(t *testing.T) {
	for name, input := range map[string][]byte{"no labels": mdeResults(t), "no components": semgrepResults(t)} {
		labels := map[string]string{"provider": "aws"}
		if name == "no labels" {
			labels = nil
		}
		warnings, err := LabelConflicts(input, labels, labelsFlag)
		require.NoError(t, err, name)
		assert.Empty(t, warnings, name)
	}
	_, err := LabelConflicts([]byte(`{"components": 1}`), map[string]string{"a": "b"}, labelsFlag)
	require.EqualError(t, err, "components field is not an array")
}

func TestApplySystem_ResultsRootValueWinsOverSystemFile(t *testing.T) {
	doc := decode(t, semgrepResults(t))
	doc[labelsKey] = map[string]any{"environment": "test", "owner": "appsec"}
	doc[externalIDsKey] = map[string]any{"emass": "1234"}
	input, err := json.Marshal(doc)
	require.NoError(t, err)

	out, warnings, err := ApplySystem(input, systemDoc(t, rootedSystem(databaseTier())), Caller{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results root: label "environment" keeps the document's value "test" over the system file's "production"`,
	}, warnings, "an equal value is no conflict")
	got := decode(t, out)
	assert.Equal(t, map[string]string{"environment": "test", "owner": "appsec", "system": "Portal"}, stringMap(t, got, labelsKey))
	assert.Equal(t, map[string]string{"emass": "1234", "aws": "012345670123"}, stringMap(t, got, externalIDsKey))
}

func TestApplySystem_KeepsNumbersAsWritten(t *testing.T) {
	doc := decode(t, semgrepResults(t))
	doc["extensions"] = map[string]any{"passthrough": map[string]any{"big": json.Number("12345678901234567890")}}
	input, err := json.Marshal(doc)
	require.NoError(t, err)

	out, _, err := ApplySystem(input, systemDoc(t, rootedSystem(databaseTier())), Caller{})
	require.NoError(t, err)
	assert.Contains(t, string(out), `"big": 12345678901234567890`)
}

func TestApplySystem_RefusesWhatItCannotWriteOn(t *testing.T) {
	sys := systemDoc(t, rootedSystem(databaseTier()))

	_, _, err := ApplySystem([]byte(`{"name": "b", "requirements": []}`), sys, Caller{})
	require.ErrorIs(t, err, ErrNotResults)

	_, _, err = ApplySystem([]byte(`{"baselines": [], "labels": "x"}`), sys, Caller{})
	require.EqualError(t, err, "results root: labels is not an object")

	_, _, err = ApplySystem([]byte(`{"baselines": [], "components": {}}`), sys, Caller{})
	require.EqualError(t, err, "components field is not an array")

	_, _, err = ApplySystem([]byte(`{"baselines": [], "components": [1]}`), sys, Caller{})
	require.EqualError(t, err, "component at index 0 is not an object")

	_, _, err = ApplySystem([]byte(`{"baselines": [], "components": [{"name": 1}]}`), sys, Caller{})
	require.ErrorContains(t, err, "component at index 0:")

	_, _, err = ApplySystem([]byte(`{"baselines": [], "components": [{"name": "h", "type": "host", "labels": []}]}`),
		systemDoc(t, rootedSystem(hdf.Component{
			Name: "h", Type: hdf.Host, ComponentID: ptr(webComponentID), Labels: map[string]string{"a": "b"},
		})), Caller{})
	require.ErrorContains(t, err, "component at index 0: json: cannot unmarshal array")
}

func TestParseSystem(t *testing.T) {
	sys := systemDoc(t, rootedSystem(engineeringHost(map[string]string{"tier": "web"}, nil), databaseTier()))
	assert.Equal(t, map[string]string{"system": "Portal", "environment": "production"}, sys.Labels)
	assert.Equal(t, map[string]string{"emass": "1234", "aws": "012345670123"}, sys.ExternalIDs)
	require.Len(t, sys.Components, 2)
	assert.Equal(t, "web", sys.Components[0].Labels["tier"])

	_, err := ParseSystem([]byte(`{"components": "x"}`))
	require.ErrorContains(t, err, "failed to parse the system document")
}

const externalIDFlag = "--external-id"

func TestApplySystem_PrecedenceExternalIDFlagOverSystemFile(t *testing.T) {
	flagIDs := map[string]string{"cmdb": "CI-0099"}
	stamped, err := ApplyExternalIDs(mdeResults(t), flagIDs, workstation01)
	require.NoError(t, err)
	sys := systemDoc(t, rootedSystem(
		engineeringHost(nil, map[string]string{"cmdb": "CI-0042", "asset": "A-7"}), databaseTier()))

	out, warnings, err := ApplySystem(stamped, sys, Caller{ExternalIDs: flagIDs, ExternalIDsSource: externalIDFlag})
	require.NoError(t, err)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": external ID "cmdb" keeps the --external-id value "CI-0099" over the system file's "CI-0042"`)
	assert.Equal(t, map[string]string{
		"mde": "222e6dd8c833c8a052ea231ec1b19adaf497b625", "cmdb": "CI-0099", "asset": "A-7",
	}, stringMap(t, component(t, decode(t, out), workstation01), externalIDsKey))
}

func TestApplySystem_ExternalIDFlagDoesNotClaimTheDocumentsValue(t *testing.T) {
	sys := systemDoc(t, rootedSystem(
		engineeringHost(nil, map[string]string{"mde": "system-mde"}), databaseTier()))
	_, warnings, err := ApplySystem(mdeResults(t), sys,
		Caller{ExternalIDs: map[string]string{"mde": "flag-mde"}, ExternalIDsSource: externalIDFlag})
	require.NoError(t, err)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": external ID "mde" keeps the document's value `+
			`"222e6dd8c833c8a052ea231ec1b19adaf497b625" over the system file's "system-mde"`)
}

func TestReplacedValues_NamesEachDifferentValueReplaced(t *testing.T) {
	warnings, err := ReplacedValues(mdeResults(t), labelsKey,
		map[string]string{"provider": "aws", "healthStatus": "active"}, "")
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results component "workstation01.corp.contoso.com": label "provider" replaces "azure" with "aws"`,
		`results component "server02.corp.contoso.com": label "provider" replaces "azure" with "aws"`,
		`results component "laptop03.corp.contoso.com": label "provider" replaces "azure" with "aws"`,
		`results component "workstation04.corp.contoso.com": label "provider" replaces "azure" with "aws"`,
	}, warnings, "an equal value is no replacement")
}

func TestReplacedValues_ExternalIDsOnTheNamedComponentOnly(t *testing.T) {
	warnings, err := ReplacedValues(mdeResults(t), externalIDsKey,
		map[string]string{"mde": "new-mde", "cmdb": "CI-0042"}, server02)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results component "server02.corp.contoso.com": external ID "mde" replaces "333e6dd8c833c8a052ea231ec1b19adaf497b625" with "new-mde"`,
	}, warnings)
}

func TestReplacedValues_NothingToCompare(t *testing.T) {
	warnings, err := ReplacedValues(mdeResults(t), labelsKey, nil, "")
	require.NoError(t, err)
	assert.Empty(t, warnings)

	warnings, err = ReplacedValues(semgrepResults(t), externalIDsKey, map[string]string{"cmdb": "x"}, "")
	require.NoError(t, err)
	assert.Empty(t, warnings, "a document with no components has nothing to replace")

	_, err = ReplacedValues([]byte(`{"components": 1}`), labelsKey, map[string]string{"a": "b"}, "")
	require.EqualError(t, err, "components field is not an array")

	_, err = ReplacedValues(mdeResults(t), externalIDsKey, map[string]string{"a": "b"}, "no-such-host")
	var noSuch *NoSuchComponentError
	require.ErrorAs(t, err, &noSuch)
}

func TestApplySystem_AnEarlierEditIsTheDocumentsValue(t *testing.T) {
	edited, err := ApplyLabels(mdeResults(t), map[string]string{"environment": "staging"})
	require.NoError(t, err)
	sys := systemDoc(t, rootedSystem(
		engineeringHost(map[string]string{"environment": "production-eng"}, nil), databaseTier()))

	_, warnings, err := ApplySystem(edited, sys, Caller{})
	require.NoError(t, err)
	assert.Contains(t, warnings,
		`results component "workstation01.corp.contoso.com": label "environment" keeps the document's value "staging" over the system file's "production-eng"`)
}

func TestReplacedValues_SubjectFollowsTheDocumentType(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "systemfile", "testdata", "system.json"))
	require.NoError(t, err)
	require.True(t, validators.ValidateSystem(data).Valid, "the testdata must be a valid hdf-system document")
	edited, err := ApplyLabels(data, map[string]string{"env": "staging"})
	require.NoError(t, err)

	warnings, err := ReplacedValues(edited, labelsKey, map[string]string{"env": "prod"}, "")
	require.NoError(t, err)
	assert.Equal(t, []string{
		`system component "WebTier": label "env" replaces "staging" with "prod"`,
		`system component "DatabaseTier": label "env" replaces "staging" with "prod"`,
	}, warnings)

	warnings, err = ReplacedValues(mdeResults(t), labelsKey, map[string]string{"provider": "aws"}, server02)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`results component "server02.corp.contoso.com": label "provider" replaces "azure" with "aws"`,
	}, warnings, "a results document keeps the results subject")
}
