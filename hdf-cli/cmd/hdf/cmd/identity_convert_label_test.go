package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected ids were computed with CPython's uuid.uuid5 from host:fqdn=<fqdn,
// lowercased> for the three hosts of nessus-to-hdf's sample.nessus, in the
// converter's output order.
const (
	cidSystem   = "919108f7-52d1-4320-9bac-f847db4148a8"
	cidSupplied = "9b2f6c3e-1a4d-4e8b-9c7f-2d5e8a1b3c4d"
)

var (
	nessusUnderSystem = []any{"65814c17-6402-5aff-899e-c6afe7fbc1d8", "3713d891-2a16-5812-aad1-ac6601d916e0", "6c1fda65-a60e-5df1-80d1-b6996c0bfa9a"}
	nessusUnderIssuer = []any{"ec482146-cfff-5229-b844-91460c801796", "fb8121a8-4748-57a9-88c6-d9b3f1301529", "9be99cd9-1178-5f44-a174-21abb2bf86b5"}
	nessusSalted      = []any{"772a84ce-2c3c-5537-9b99-90e14bd78637", "04c91ff2-4c4c-5fde-92d9-7cd07e1db6eb", "9afa9e4e-010c-5ffc-a087-5bc47584a21a"}
)

func convertNessus(t *testing.T, flags ...string) (doc map[string]any, stderr string, err error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.json")
	args := append([]string{"convert", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"), "-o", out}, flags...)
	_, stderr, err = executeCommand(args...)
	if err != nil {
		assert.NoFileExists(t, out, "a refused conversion writes nothing")
		return nil, stderr, err
	}
	return readSystemDoc(t, out), stderr, nil
}

func TestConvert_SystemIDSeedsComponentIDs(t *testing.T) {
	doc, _, err := convertNessus(t, "--system-id", "URN:UUID:919108F7-52D1-4320-9BAC-F847DB4148A8")
	require.NoError(t, err)
	assert.Equal(t, nessusUnderSystem, componentIDs(doc))
	for _, c := range componentsOf(doc) {
		assert.Equal(t, cidSystem, c["externalIds"].(map[string]any)["systemUUID"])
	}
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, validateHDFDocument(data))
}

func TestConvert_UUIDIssuerSeedsComponentIDs(t *testing.T) {
	doc, _, err := convertNessus(t, "--uuid-issuer", "https://Emass.USAF.gov/")
	require.NoError(t, err)
	assert.Equal(t, nessusUnderIssuer, componentIDs(doc))
	assert.Equal(t, "emass.usaf.gov", componentsOf(doc)[0]["externalIds"].(map[string]any)["uuidIssuer"])
}

// --component-id on several components salts each one's id; stamping one id on
// three hosts would make them one component.
func TestConvert_ComponentIDSaltsEachOfSeveralComponents(t *testing.T) {
	doc, _, err := convertNessus(t, "--component-id", cidSupplied)
	require.NoError(t, err)
	assert.Equal(t, nessusSalted, componentIDs(doc))
}

func TestConvert_ComponentIDWithASeedOnSeveralComponentsIsRefused(t *testing.T) {
	_, _, err := convertNessus(t, "--component-id", cidSupplied, "--system-id", cidSystem)
	require.ErrorContains(t, err, "--component-id names one component, but the output has 3 components")
}

func TestConvert_ComponentIDOnOneComponentIsStoredVerbatim(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	_, _, err := executeCommand("convert", converterFixturePath(t, "ckl-to-hdf", "input/firefox-stig.ckl"), "-o", out,
		"--component-id", cidSupplied, "--system-id", cidSystem)
	require.NoError(t, err)
	doc := readSystemDoc(t, out)
	assert.Equal(t, []any{cidSupplied}, componentIDs(doc))
	assert.Equal(t, cidSystem, componentsOf(doc)[0]["externalIds"].(map[string]any)["systemUUID"])
}

func TestConvert_UUIDV4WithSystemID(t *testing.T) {
	doc, _, err := convertNessus(t, "--system-id", cidSystem, "--uuid-v4")
	require.NoError(t, err)
	ids := componentIDs(doc)
	require.Len(t, ids, 3)
	for _, id := range ids {
		assertUUIDVersion(t, id, 4)
	}
	assert.Equal(t, cidSystem, componentsOf(doc)[0]["externalIds"].(map[string]any)["systemUUID"])
}

func TestConvert_RefusesBadIdentityFlagsBeforeConverting(t *testing.T) {
	cases := map[string]struct {
		flags []string
		want  string
	}{
		"non-RFC system id":  {[]string{"--system-id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, "invalid --system-id"},
		"issuer as an id":    {[]string{"--system-id", "emass.usaf.gov"}, "use --uuid-issuer"},
		"bad component id":   {[]string{"--component-id", "CI0012345"}, "invalid --component-id"},
		"bad issuer":         {[]string{"--uuid-issuer", "https://"}, "invalid --uuid-issuer"},
		"uuid-v4 on its own": {[]string{"--uuid-v4"}, "--uuid-v4 says how to create componentIds; also give one of --system-id, --uuid-issuer, --component-id"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := convertNessus(t, tc.flags...)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestConvert_IdentityFlagsApplyToHDFOnly(t *testing.T) {
	input := converterFixturePath(t, "hdf-to-html", "input/rich.json")
	for flag, args := range map[string][]string{
		"system-id":   {"--system-id", cidSystem},
		"uuid-issuer": {"--uuid-issuer", "emass.usaf.gov"},
		"uuid-v4":     {"--uuid-v4"},
	} {
		t.Run(flag, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "report.html")
			_, _, err := executeCommand(append([]string{"convert", input, "--to", "html", "-o", out}, args...)...)
			require.ErrorContains(t, err, "--"+flag+" applies to --to hdf only, not --to html")
			assert.NoFileExists(t, out)
		})
	}
}

var nessusUnseeded = []any{"7430b7b2-7b2b-51af-919d-235c69fc4898", "6e9f7a3f-9a90-57c2-8e48-5a56fa5e61f1", "a8a5569f-1f82-5925-9363-ff07432eb8ad"}

// labelNessusResults runs label set on the real HDF the nessus converter makes.
func labelNessusResults(t *testing.T, flags ...string) (doc map[string]any, stderr string, err error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.json")
	_, _, err = executeCommand("convert", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"), "-o", path)
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	_, stderr, err = executeCommand(append([]string{"label", "set", path}, flags...)...)
	after, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	if err != nil {
		assert.Equal(t, string(before), string(after), "a refused label set writes nothing")
		return nil, stderr, err
	}
	return readSystemDoc(t, path), stderr, nil
}

func TestLabelSet_SystemIDSeedsComponentIDs(t *testing.T) {
	doc, _, err := labelNessusResults(t, "--system-id", cidSystem)
	require.NoError(t, err)
	assert.Equal(t, nessusUnderSystem, componentIDs(doc))
	assert.Equal(t, cidSystem, componentsOf(doc)[2]["externalIds"].(map[string]any)["systemUUID"])
}

func TestLabelSet_UUIDIssuerSeedsComponentIDs(t *testing.T) {
	doc, _, err := labelNessusResults(t, "--uuid-issuer", "emass.usaf.gov")
	require.NoError(t, err)
	assert.Equal(t, nessusUnderIssuer, componentIDs(doc))
}

func TestLabelSet_ComponentIDSaltsEachOfSeveralComponents(t *testing.T) {
	doc, _, err := labelNessusResults(t, "--component-id", cidSupplied)
	require.NoError(t, err)
	assert.Equal(t, nessusSalted, componentIDs(doc))
}

func TestLabelSet_ComponentIDWithASeedOnSeveralComponentsIsRefused(t *testing.T) {
	_, _, err := labelNessusResults(t, "--component-id", cidSupplied, "--system-id", cidSystem)
	require.ErrorContains(t, err, "--component-id names one component, but the output has 3 components")
}

func TestLabelSet_GenerateComponentIDIsUnseededV5(t *testing.T) {
	doc, stderr, err := labelNessusResults(t, "--generate-component-id")
	require.NoError(t, err)
	assert.Equal(t, nessusUnseeded, componentIDs(doc))
	assert.Contains(t, stderr, "without --system-id or --uuid-issuer")
}

func TestLabelSet_GenerateComponentIDUnderUUIDV4(t *testing.T) {
	doc, _, err := labelNessusResults(t, "--generate-component-id", "--uuid-v4")
	require.NoError(t, err)
	ids := componentIDs(doc)
	require.Len(t, ids, 3)
	for _, id := range ids {
		assertUUIDVersion(t, id, uuid.Version(4))
	}
	assert.NotEqual(t, ids[0], ids[1])
}

func TestLabelSet_NeverReplacesAnExistingComponentID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.json")
	single := `{"baselines": [], "statistics": {"duration": 0.1},
  "components": [{"name": "web01", "type": "host", "fqdn": "web01.example.gov", "componentId": "` + idSystem + `"}]}`
	require.NoError(t, os.WriteFile(path, []byte(single), 0o600))

	_, _, err := executeCommand("label", "set", path, "--component-id", cidSupplied)
	require.ErrorContains(t, err, "would replace the component's existing componentId "+idSystem)

	_, _, err = executeCommand("label", "set", path, "--system-id", cidSystem)
	require.NoError(t, err)
	assert.Equal(t, []any{idSystem}, componentIDs(readSystemDoc(t, path)), "an existing id is kept")
}

func TestLabelSet_RefusesBadIdentityFlags(t *testing.T) {
	cases := map[string]struct {
		flags []string
		want  string
	}{
		"non-RFC system id": {[]string{"--system-id", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, "invalid --system-id"},
		"bad issuer":        {[]string{"--uuid-issuer", "https://"}, "invalid --uuid-issuer"},
		"uuid-v4 alone":     {[]string{"--uuid-v4"}, "also give one of --system-id, --uuid-issuer, --component-id, --generate-component-id"},
		"with component-name": {
			[]string{"--external-id", "cmdb=A", "--component-name", "web01", "--system-id", idSystem},
			"--component-name applies to --external-id only",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := labelNessusResults(t, tc.flags...)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

// Ids from CPython's uuid.uuid5(cidSupplied, key) for the one component each of
// nikto-to-hdf's zero.webappsecurity.json and neuvector-to-hdf's
// neuvector-mitre-heimdall.json, both byte-identical heimdall2 samples.
const (
	niktoZeroSalted     = "a4a8f438-dd9c-51ad-9d38-9ab597b4ba57"
	neuvectorHeimSalted = "69c2086d-1d6d-50bc-a1be-5c157f040384"
)

func bulkInputs(t *testing.T) []string {
	t.Helper()
	return []string{
		converterFixturePath(t, "nikto-to-hdf", "input/zero.webappsecurity.json"),
		converterFixturePath(t, "neuvector-to-hdf", "input/neuvector-mitre-heimdall.json"),
	}
}

func bulkComponentID(t *testing.T, outDir, name string) any {
	t.Helper()
	ids := componentIDs(readSystemDoc(t, filepath.Join(outDir, name)))
	require.Len(t, ids, 1, name)
	return ids[0]
}

// A bulk convert writes one document per input, so --component-id salts each
// document's ids: two different targets never share the one id given.
func TestConvert_BulkComponentIDSaltsEveryDocument(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "out") + string(filepath.Separator)
	_, _, err := executeCommand(append(append([]string{"convert"}, bulkInputs(t)...), "-o", outDir, "--component-id", cidSupplied)...)
	require.NoError(t, err)
	assert.Equal(t, niktoZeroSalted, bulkComponentID(t, outDir, "zero.webappsecurity.hdf.json"))
	assert.Equal(t, neuvectorHeimSalted, bulkComponentID(t, outDir, "neuvector-mitre-heimdall.hdf.json"))
}

// One input to a directory takes the bulk path too, so its id does not depend on
// how many scans happened to be in the run.
func TestConvert_BulkOfOneInputSaltsLikeAnyBulk(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "out") + string(filepath.Separator)
	_, _, err := executeCommand("convert", bulkInputs(t)[0], "-o", outDir, "--component-id", cidSupplied)
	require.NoError(t, err)
	assert.Equal(t, niktoZeroSalted, bulkComponentID(t, outDir, "zero.webappsecurity.hdf.json"))
}

func TestConvert_BulkComponentIDRefusalsComeBeforeConverting(t *testing.T) {
	for _, tc := range []struct {
		with []string
		want string
	}{
		{[]string{"--system-id", cidSystem}, "--component-id names one component, but a bulk convert writes one document per input"},
		{[]string{"--uuid-issuer", "emass.usaf.gov"}, "--component-id names one component, but a bulk convert writes one document per input"},
		{[]string{"--uuid-v4"}, "--component-id would salt each input's componentIds, but --uuid-v4 asks for random ones"},
	} {
		outDir := filepath.Join(t.TempDir(), "out")
		args := append(append([]string{"convert"}, bulkInputs(t)...), "-o", outDir+string(filepath.Separator), "--component-id", cidSupplied)
		_, _, err := executeCommand(append(args, tc.with...)...)
		require.ErrorContains(t, err, tc.want, tc.with[0])
		assert.NoDirExists(t, outDir)
	}
}

// recordedNessusResults is the real nessus HDF with a cmdb id and then
// --system-id recorded on it by label set, as a user would.
func recordedNessusResults(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.json")
	_, _, err := executeCommand("convert", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"), "-o", path)
	require.NoError(t, err)
	_, _, err = executeCommand("label", "set", path, "--external-id", "cmdb=CI0012345")
	require.NoError(t, err)
	_, _, err = executeCommand("label", "set", path, "--system-id", cidSystem, "--uuid-issuer", "emass.usaf.gov")
	require.NoError(t, err)
	return path
}

func TestLabelSet_RecordedIdentityMergesWithExistingExternalIDs(t *testing.T) {
	doc := readSystemDoc(t, recordedNessusResults(t))
	assert.Equal(t, nessusUnderSystem, componentIDs(doc))
	for _, c := range componentsOf(doc) {
		assert.Equal(t, map[string]any{"cmdb": "CI0012345", "systemUUID": cidSystem, "uuidIssuer": "emass.usaf.gov"}, c["externalIds"], c["name"])
	}
}

func TestLabelSet_RerunningTheSameIdentityChangesNothing(t *testing.T) {
	path := recordedNessusResults(t)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	_, _, err = executeCommand("label", "set", path, "--system-id", cidSystem, "--uuid-issuer", "emass.usaf.gov")
	require.NoError(t, err)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

func TestLabel_NeverOverwritesARecordedIdentity(t *testing.T) {
	cases := map[string]struct {
		args []string
		want string
	}{
		"a different --system-id": {[]string{"set", "--system-id", idSystem},
			"already records externalIds.systemUUID " + cidSystem + ", not " + idSystem},
		"a different --uuid-issuer": {[]string{"set", "--system-id", cidSystem, "--uuid-issuer", "cmdb.example.gov"},
			"already records externalIds.uuidIssuer emass.usaf.gov, not cmdb.example.gov"},
		"--external-id systemUUID":    {[]string{"set", "--external-id", "systemUUID=" + idSystem}, "use --system-id"},
		"--external-id uuidIssuer":    {[]string{"set", "--external-id", "uuidIssuer=cmdb.example.gov"}, "use --uuid-issuer"},
		"removing systemUUID":         {[]string{"remove", "--external-id", "systemUUID"}, "externalIds.systemUUID"},
		"removing uuidIssuer":         {[]string{"remove", "--external-id", "uuidIssuer"}, "externalIds.uuidIssuer"},
		"systemUUID on one component": {[]string{"set", "--external-id", "systemUUID=" + idSystem, "--component-name", "10.0.0.1"}, "use --system-id"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			path := recordedNessusResults(t)
			before, err := os.ReadFile(path)
			require.NoError(t, err)
			_, _, err = executeCommand(append([]string{"label", tc.args[0], path}, tc.args[1:]...)...)
			require.ErrorContains(t, err, tc.want)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, string(before), string(after), "a refused label command writes nothing")
		})
	}
}

func TestConvert_ReportsTheSuppliedComponentIDVersionInDebug(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	_, stderr, err := executeCommand("--debug", "convert", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"),
		"-o", out, "--component-id", "000003E8-B0B1-21EF-8A00-0242AC120002")
	require.NoError(t, err)
	assert.Contains(t, stderr, "--component-id 000003e8-b0b1-21ef-8a00-0242ac120002 is a version 2 UUID")
}
