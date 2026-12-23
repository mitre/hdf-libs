package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	bom "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/bom"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected ids were computed with CPython's uuid.uuid5, independently of the
// code under test, from host:fqdn=web01.example.gov and
// cloudAccount:provider=aws&accountId=123456789012.
const (
	idSystem       = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	idHostUnderSys = "683e26af-bcd1-56da-b583-cb1e94dd4509"
	idAcctUnderSys = "1b1890cc-5086-5a58-ab55-633d730278d4"
	idHostUnderIss = "0ad8ffad-f009-532a-92d7-ae277f3746a8"
	idAcctUnderIss = "dfcf5cc0-d127-54d5-9f6e-73e0b3454225"
	idHostUnseeded = "115350e1-a875-5b0c-a871-9290787673d5"
	idAcctUnseeded = "bb640e99-6e5e-515a-9003-b6e823c72b02"
)

// writeIdentityResults writes a schema-valid results document with a host, a
// cloud account and an application that carries none of its identity fields.
func writeIdentityResults(t *testing.T) string {
	t.Helper()
	aws := hdf.Aws
	doc := testhdf.Doc(testhdf.Baseline("RHEL9-STIG", testhdf.Req("SV-257777r925318_rule")))
	doc.Components = []hdf.Component{
		testhdf.Component("web01", hdf.Host, func(c *hdf.Component) {
			c.FQDN, c.IPAddress, c.OSName = hdfutil.Ptr("web01.example.gov"), hdfutil.Ptr("10.0.0.5"), hdfutil.Ptr("rhel")
		}),
		testhdf.Component("AWS Account 123456789012", hdf.CloudAccount, func(c *hdf.Component) {
			c.Provider, c.AccountID, c.Region = &aws, hdfutil.Ptr("123456789012"), hdfutil.Ptr("us-east-1")
		}),
		testhdf.Component("JFrog Xray Scan", hdf.Application),
	}
	return writeDoc(t, t.TempDir(), "results.json", doc)
}

func readSystemDoc(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc
}

func componentsOf(doc map[string]any) []map[string]any {
	raw, _ := doc["components"].([]any)
	out := make([]map[string]any, len(raw))
	for i, c := range raw {
		out[i], _ = c.(map[string]any)
	}
	return out
}

func componentIDs(doc map[string]any) []any {
	comps := componentsOf(doc)
	out := make([]any, len(comps))
	for i, c := range comps {
		out[i] = c["componentId"]
	}
	return out
}

func assertUUIDVersion(t *testing.T, id any, version uuid.Version) {
	t.Helper()
	s, ok := id.(string)
	require.True(t, ok, "id %v is not a string", id)
	u, err := uuid.Parse(s)
	require.NoError(t, err)
	assert.Equal(t, version, u.Version(), s)
	assert.Equal(t, uuid.RFC4122, u.Variant(), s)
}

func TestSystemCreate_SystemIDSeedsComponentIDs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, stderr, err := executeCommand("system", "create", writeIdentityResults(t),
		"--system-id", "URN:UUID:3F2504E0-4F89-41D3-9A0C-0305E82C3301", "-o", out)
	require.NoError(t, err)

	doc := readSystemDoc(t, out)
	assert.Equal(t, idSystem, doc["systemId"], "stored lowercased, urn:uuid: stripped")
	assert.Equal(t, []any{idHostUnderSys, idAcctUnderSys, nil}, componentIDs(doc))
	for _, c := range componentsOf(doc) {
		assert.Equal(t, map[string]any{"systemUUID": idSystem}, c["externalIds"], c["name"])
	}
	assert.Contains(t, stderr, `component "JFrog Xray Scan" (application) has none of its type's identity fields`)
}

func TestSystemCreate_CarriesTheTypedIdentityFields(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "-o", out)
	require.NoError(t, err)

	comps := componentsOf(readSystemDoc(t, out))
	assert.Equal(t, "web01.example.gov", comps[0]["fqdn"])
	assert.Equal(t, "10.0.0.5", comps[0]["ipAddress"])
	assert.Equal(t, "rhel", comps[0]["osName"])
	assert.Equal(t, "aws", comps[1]["provider"])
	assert.Equal(t, "123456789012", comps[1]["accountId"])
	assert.Equal(t, "us-east-1", comps[1]["region"])
	assert.Equal(t, []any{nil, nil, nil}, componentIDs(readSystemDoc(t, out)), "no id flag, no ids")
}

func TestSystemCreate_UUIDIssuerSeedsComponentIDs(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t),
		"--uuid-issuer", "https://Emass.USAF.gov/", "-o", out)
	require.NoError(t, err)

	doc := readSystemDoc(t, out)
	assertUUIDVersion(t, doc["systemId"], 5)
	assert.Equal(t, []any{idHostUnderIss, idAcctUnderIss, nil}, componentIDs(doc))
	assert.Equal(t, map[string]any{"uuidIssuer": "emass.usaf.gov"}, componentsOf(doc)[0]["externalIds"])
}

func TestSystemCreate_SystemIDTakesPrecedenceOverUUIDIssuer(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t),
		"--system-id", idSystem, "--uuid-issuer", "emass.usaf.gov", "-o", out)
	require.NoError(t, err)

	doc := readSystemDoc(t, out)
	assert.Equal(t, []any{idHostUnderSys, idAcctUnderSys, nil}, componentIDs(doc))
	assert.Equal(t, map[string]any{"systemUUID": idSystem, "uuidIssuer": "emass.usaf.gov"}, componentsOf(doc)[1]["externalIds"])
}

func TestSystemCreate_GenerateComponentIDIsUnseededV5(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, stderr, err := executeCommand("system", "create", writeIdentityResults(t), "--generate-component-id", "-o", out)
	require.NoError(t, err)

	assert.Equal(t, []any{idHostUnseeded, idAcctUnseeded, nil}, componentIDs(readSystemDoc(t, out)))
	assert.Contains(t, stderr, "without --system-id or --uuid-issuer")
}

func TestSystemCreate_UUIDV4WithSystemID(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t),
		"--system-id", idSystem, "--uuid-v4", "-o", out)
	require.NoError(t, err)

	doc := readSystemDoc(t, out)
	assert.Equal(t, idSystem, doc["systemId"])
	ids := componentIDs(doc)
	for _, id := range ids {
		assertUUIDVersion(t, id, 4)
	}
	assert.NotEqual(t, ids[0], ids[1])
	assert.Equal(t, idSystem, componentsOf(doc)[2]["externalIds"].(map[string]any)["systemUUID"])
}

func TestSystemCreate_UnsuppliedSystemIDIsV5(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "-o", out)
	require.NoError(t, err)
	assertUUIDVersion(t, readSystemDoc(t, out)["systemId"], 5)

	_, _, err = executeCommand("system", "create", writeIdentityResults(t), "--uuid-v4", "-o", out)
	require.NoError(t, err)
	assertUUIDVersion(t, readSystemDoc(t, out)["systemId"], 4)
}

func TestSystemCreate_RefusesABadIdentityBeforeWriting(t *testing.T) {
	cases := map[string][]string{
		"is the Nil UUID":                {"--system-id", "00000000-0000-0000-0000-000000000000"},
		"--uuid-issuer":                  {"--system-id", "https://emass.usaf.gov"},
		"carries the NCS variant (0xxx)": {"--system-id", "3f2504e0-4f89-41d3-0a0c-0305e82c3301"},
		"bare host":                      {"--uuid-issuer", "emass.usaf.gov/path"},
	}
	for want, flags := range cases {
		t.Run(want, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "system.json")
			args := append([]string{"system", "create", writeIdentityResults(t), "-o", out}, flags...)
			_, _, err := executeCommand(args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), want)
			assert.NoFileExists(t, out)
		})
	}
}

func TestSystemCreate_ReportsTheSuppliedVersionInDebug(t *testing.T) {
	out := filepath.Join(t.TempDir(), "system.json")
	_, stderr, err := executeCommand("--debug", "system", "create", writeIdentityResults(t),
		"--system-id", "017f22e2-79b0-7cc3-98c4-dc0c0c07398f", "-o", out)
	require.NoError(t, err)
	assert.Contains(t, stderr, "--system-id 017f22e2-79b0-7cc3-98c4-dc0c0c07398f is a version 7 UUID")
}

func TestSystemSet_SystemIDSeedsComponentsWithoutAnID(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "-o", sys)
	require.NoError(t, err)
	doc := readSystemDoc(t, sys)
	comps := componentsOf(doc)
	comps[1]["componentId"] = "c232ab00-9414-11ec-b3c8-9f6bdeced846"
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sys, data, 0o600))

	_, _, err = executeCommand("system", "set", sys, "--system-id", "3F2504E0-4F89-41D3-9A0C-0305E82C3301")
	require.NoError(t, err)

	doc = readSystemDoc(t, sys)
	assert.Equal(t, idSystem, doc["systemId"])
	assert.Equal(t, []any{idHostUnderSys, "c232ab00-9414-11ec-b3c8-9f6bdeced846", nil}, componentIDs(doc),
		"an existing componentId is kept")
	assert.Equal(t, idSystem, componentsOf(doc)[1]["externalIds"].(map[string]any)["systemUUID"])
}

func TestSystemSet_RefusesABadSystemIDBeforeWriting(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "-o", sys)
	require.NoError(t, err)
	before, err := os.ReadFile(sys)
	require.NoError(t, err)

	_, _, err = executeCommand("system", "set", sys, "--system-id", "emass.usaf.gov")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--uuid-issuer")
	after, err := os.ReadFile(sys)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestSystemSet_RefusesASystemIDTheComponentsDoNotRecord(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "--system-id", idSystem, "-o", sys)
	require.NoError(t, err)

	_, _, err = executeCommand("system", "set", sys, "--system-id", "c232ab00-9414-11ec-b3c8-9f6bdeced846")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "externalIds.systemUUID")
}

func TestComponentTypeFields_MatchTheSchema(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "hdf-schema", "src", "schemas", "primitives", "component.schema.json"))
	require.NoError(t, err)
	var schema struct {
		Defs map[string]struct {
			AllOf []struct {
				Properties map[string]struct {
					Const string `json:"const"`
				} `json:"properties"`
			} `json:"allOf"`
		} `json:"$defs"`
	}
	require.NoError(t, json.Unmarshal(data, &schema))

	fromSchema := map[string][]string{}
	for _, def := range schema.Defs {
		for _, part := range def.AllOf {
			kind := part.Properties["type"].Const
			if kind == "" {
				continue
			}
			for field := range part.Properties {
				if field != "type" {
					fromSchema[kind] = append(fromSchema[kind], field)
				}
			}
		}
	}
	require.Len(t, fromSchema, len(componentTypeFields))
	for kind, fields := range fromSchema {
		assert.ElementsMatch(t, fields, componentTypeFields[kind], kind)
	}
}

// v5 of aiModel:modelId=component-a&version=1.4 (the model in the shared
// cyclonedx-mlbom.json fixture) under the system id and unseeded, from CPython.
const (
	idModelUnderSys = "d5252925-38a3-5cda-8481-0ddd3aaf5ad0"
	idModelUnseeded = "a89d25ed-5989-5795-b0c0-34bbf522e485"
)

func systemWithSuppliedID(t *testing.T) string {
	t.Helper()
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", writeIdentityResults(t), "--system-id", idSystem, "-o", sys)
	require.NoError(t, err)
	return sys
}

func TestSystemAddComponent_SystemIDSeedsOnlyTheAddedComponents(t *testing.T) {
	sys := systemWithSuppliedID(t)
	_, _, err := executeCommand("system", "add-component", bomFixturePath(t, "cyclonedx-mlbom.json"),
		"--system", sys, "--system-id", idSystem)
	require.NoError(t, err)

	doc := readSystemDoc(t, sys)
	assert.Equal(t, []any{idHostUnderSys, idAcctUnderSys, nil, idModelUnderSys}, componentIDs(doc))
	assert.Equal(t, map[string]any{"systemUUID": idSystem}, componentsOf(doc)[3]["externalIds"])
}

func TestSystemAddComponent_RefusesTheSameAssetTwice(t *testing.T) {
	sys := systemWithSuppliedID(t)
	bom := bomFixturePath(t, "cyclonedx-mlbom.json")
	_, _, err := executeCommand("system", "add-component", bom, "--system", sys, "--system-id", idSystem)
	require.NoError(t, err)
	before, err := os.ReadFile(sys)
	require.NoError(t, err)

	_, _, err = executeCommand("system", "add-component", bom, "--system", sys, "--system-id", idSystem)
	require.Error(t, err)
	assert.Contains(t, err.Error(), idModelUnderSys)
	after, err := os.ReadFile(sys)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestSystemAddComponent_GenerateComponentIDIsUnseededV5(t *testing.T) {
	sys := systemWithSuppliedID(t)
	_, stderr, err := executeCommand("system", "add-component", bomFixturePath(t, "cyclonedx-mlbom.json"),
		"--system", sys, "--generate-component-id")
	require.NoError(t, err)
	assert.Equal(t, idModelUnseeded, componentIDs(readSystemDoc(t, sys))[3])
	assert.Contains(t, stderr, "without --system-id or --uuid-issuer")
}

func TestSystemAddComponent_RefusesABadSystemID(t *testing.T) {
	sys := systemWithSuppliedID(t)
	_, _, err := executeCommand("system", "add-component", bomFixturePath(t, "cyclonedx-mlbom.json"),
		"--system", sys, "--system-id", "emass.usaf.gov")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--uuid-issuer")
}

func TestSystemUpdateComponent_AddNewAssignsIDsToTheAppendedComponents(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", bomFixturePath(t, "cyclonedx-mlbom.json"), "--system-id", idSystem, "-o", sys)
	require.NoError(t, err)

	_, stderr, err := executeCommand("system", "update-component", bomFixturePath(t, "spdx-ai-model-1.json"),
		"--system", sys, "--add-new", "--system-id", idSystem, "--uuid-v4")
	require.NoError(t, err)

	doc := readSystemDoc(t, sys)
	ids := componentIDs(doc)
	require.Len(t, ids, 4)
	assert.Equal(t, idModelUnderSys, ids[0], "the existing component keeps its id")
	for _, id := range ids[1:] {
		assertUUIDVersion(t, id, 4)
	}
	for _, name := range []string{"word-model", "line-model", "IAMdataset"} {
		assert.NotContains(t, stderr, `component "`+name+`" was not present`, "a subject just appended was present")
	}
}

func TestSystemUpdateComponent_AddNewWithoutAnIdentityFieldWarns(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", bomFixturePath(t, "cyclonedx-mlbom.json"), "-o", sys)
	require.NoError(t, err)

	_, stderr, err := executeCommand("system", "update-component", bomFixturePath(t, "spdx-ai-model-1.json"),
		"--system", sys, "--add-new", "--system-id", idSystem)
	require.NoError(t, err)
	assert.Contains(t, stderr, `component "word-model" (aiModel) has none of its type's identity fields`)
	assert.Equal(t, []any{nil, nil, nil, nil}, componentIDs(readSystemDoc(t, sys)))
}

func TestSystemUpdateComponent_RefusesIDFlagsWhereNothingIsAppended(t *testing.T) {
	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", bomFixturePath(t, "cyclonedx-mlbom.json"), "-o", sys)
	require.NoError(t, err)

	for _, args := range [][]string{
		{"--system-id", idSystem},
		{"--generate-component-id", "--component-name", "stable-diffusion", "--add-new"},
	} {
		full := append([]string{"system", "update-component", bomFixturePath(t, "cyclonedx-mlbom.json"), "--system", sys}, args...)
		_, _, err := executeCommand(full...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "--add-new", args)
	}
}

func TestSystemCreate_RefusesTwoComponentsWithOneIdentityBeforeWriting(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("RHEL9-STIG", testhdf.Req("SV-257777r925318_rule")))
	doc.Components = []hdf.Component{
		testhdf.Component("web01", hdf.Host, func(c *hdf.Component) { c.FQDN = hdfutil.Ptr("web01.example.gov") }),
		testhdf.Component("WEB01", hdf.Host, func(c *hdf.Component) { c.FQDN = hdfutil.Ptr("WEB01.example.gov.") }),
	}
	results := writeDoc(t, t.TempDir(), "results.json", doc)

	out := filepath.Join(t.TempDir(), "system.json")
	_, _, err := executeCommand("system", "create", results, "--system-id", idSystem, "-o", out)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the same identity")
	assert.NoFileExists(t, out)
}

// The existing components reach the id check unvalidated when the function is
// called directly, so a malformed one is an error, not a panic.
func TestUpdateComponentsReconcile_MalformedExistingComponentIsAnError(t *testing.T) {
	data, err := os.ReadFile(bomFixturePath(t, "spdx-ai-model-2.json"))
	require.NoError(t, err)
	var bomDoc map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &bomDoc))
	_, _, err = updateComponentsReconcile([]interface{}{"not-a-component"}, data, bomDoc, bom.FormatSPDX3AI, "ai.spdx.json",
		false, true, hdfdoc.IDOptions{SystemID: idSystem})
	require.EqualError(t, err, "component at index 0 is not an object")
}

// Every field a results component carries that the system component keeps is
// copied, and its labels become the targetSelector.
func TestBuildComponentFromTarget_CarriesTheComponentForward(t *testing.T) {
	boms := []any{map[string]any{"bomType": "sbom", "uniqueId": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"}}
	target := map[string]any{
		"name":        "web01",
		"type":        "host",
		"componentId": idHostUnderSys,
		"fqdn":        "web01.example.gov",
		"osName":      "rhel",
		"version":     "9.4",
		"description": "RHEL 9 web tier",
		"boms":        boms,
		"externalIds": map[string]any{"systemUUID": idSystem},
		"labels":      map[string]any{"env": "prod"},
	}
	assert.Equal(t, map[string]any{
		"name":           "web01",
		"type":           "host",
		"baselineRefs":   []string{"RHEL9-STIG"},
		"componentId":    idHostUnderSys,
		"fqdn":           "web01.example.gov",
		"osName":         "rhel",
		"version":        "9.4",
		"description":    "RHEL 9 web tier",
		"boms":           boms,
		"externalIds":    map[string]any{"systemUUID": idSystem},
		"targetSelector": map[string]any{"env": "prod"},
	}, buildComponentFromTarget(target, []string{"RHEL9-STIG"}))
}

func TestWriteSystemDoc_FailuresWriteNothing(t *testing.T) {
	host := func() []map[string]any {
		return []map[string]any{{"name": "web01", "type": "host", "fqdn": "web01.example.gov"}}
	}
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))
	for _, tc := range []struct {
		name       string
		components []map[string]any
		ids        hdfdoc.IDOptions
		out        string
		want       string
	}{
		{"bad issuer", host(), hdfdoc.IDOptions{Issuer: "some_grc.com"}, "", "is not a bare host"},
		{"schema", []map[string]any{{"name": "web01", "type": "server"}}, hdfdoc.IDOptions{}, "", "system document failed validation before write"},
		{"write", host(), hdfdoc.IDOptions{}, filepath.Join(notADir, "system.json"), "failed to write system document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := tc.out
			if out == "" {
				out = filepath.Join(t.TempDir(), "system.json")
			}
			err := writeSystemDoc("Web Tier", tc.components, out, systemCreateOpts{ids: tc.ids})
			require.ErrorContains(t, err, tc.want)
			assert.NoFileExists(t, out)
		})
	}
}

func TestSystemSet_FailuresLeaveTheInputUnchanged(t *testing.T) {
	results := writeIdentityResults(t)
	_, _, err := executeCommand("system", "set", results, "--name", "Web Tier")
	require.ErrorContains(t, err, "system document "+results)

	sys := filepath.Join(t.TempDir(), "system.json")
	_, _, err = executeCommand("system", "create", results, "-o", sys)
	require.NoError(t, err)
	before, err := os.ReadFile(sys)
	require.NoError(t, err)
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))
	_, _, err = executeCommand("system", "set", sys, "--name", "Web Tier", "-o", filepath.Join(notADir, "system.json"))
	require.ErrorContains(t, err, "failed to write system document")
	after, err := os.ReadFile(sys)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}
