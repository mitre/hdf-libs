package systemfile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

const testLimit = 1 << 20

var (
	jsonTwin = filepath.Join("testdata", "system.json")
	yamlTwin = filepath.Join("testdata", "system.yaml")
)

// writeTemp writes content to name in a fresh directory and returns its path.
func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestLoad_YAMLKeepsUnquotedLeadingZeroExact(t *testing.T) {
	doc, err := Load(yamlTwin, testLimit)
	require.NoError(t, err)
	ids := doc.Tree["externalIds"].(map[string]any)
	require.Equal(t, "012345670123", ids["aws"])
}

func TestLoad_TwinsEncodeByteIdentical(t *testing.T) {
	fromJSON, err := Load(jsonTwin, testLimit)
	require.NoError(t, err)
	fromYAML, err := Load(yamlTwin, testLimit)
	require.NoError(t, err)
	require.Equal(t, FormatYAML, fromYAML.Format)
	require.Equal(t, string(fromJSON.JSON), string(fromYAML.JSON))
	require.Equal(t, fromJSON.Tree, fromYAML.Tree)
	require.Contains(t, string(fromYAML.JSON),
		`"externalIds":{"aws":"012345670123","cmdb":"1e3","emass":"1234","ticket":"0x1F"}`)
	require.Contains(t, string(fromYAML.JSON), `"labels":{"audited":"true","owner":"null","tier":"~"}`)
	require.Contains(t, string(fromYAML.JSON), `"port":5432,`)
}

func TestLoad_YMLExtension(t *testing.T) {
	raw, err := os.ReadFile(yamlTwin)
	require.NoError(t, err)
	path := writeTemp(t, "system.YML", string(raw))
	doc, err := Load(path, testLimit)
	require.NoError(t, err)
	require.Equal(t, FormatYAML, doc.Format)
	require.Equal(t, "1e3", doc.Tree["externalIds"].(map[string]any)["cmdb"])
}

func TestDecode_YAMLInvalidDocumentNamesFirstSchemaError(t *testing.T) {
	_, err := Decode("s.yaml", []byte("name: x\ncomponents: []\n"), FormatYAML, testLimit)
	require.EqualError(t, err, "s.yaml: not a valid hdf-system document: "+
		"components: minItems: got 0, want 1")
}

func TestDecode_YAMLSyntaxErrorNamesLine(t *testing.T) {
	_, err := Decode("s.yaml", []byte("name: x\nlabels:\n\ta: b\n"), FormatYAML, testLimit)
	require.EqualError(t, err, "s.yaml: invalid YAML: yaml: line 3: found character that cannot start any token")
}

func TestDecode_YAMLRefusesEmptyInput(t *testing.T) {
	_, err := Decode("s.yaml", []byte("# nothing\n"), FormatYAML, testLimit)
	require.EqualError(t, err, "s.yaml: invalid YAML: no document")
}

func TestFormatOf(t *testing.T) {
	cases := map[string]Format{
		"system.json":     FormatJSON,
		"dir/SYSTEM.JSON": FormatJSON,
		"a.b/system.json": FormatJSON,
		"ci/system.Json":  FormatJSON,
		"system.yml":      FormatYAML,
		"system.yaml":     FormatYAML,
		"ci/System.YAML":  FormatYAML,
	}
	for path, want := range cases {
		got, err := FormatOf(path)
		require.NoError(t, err, path)
		require.Equal(t, want, got, path)
	}
}

func TestFormatOf_RefusesOtherExtensions(t *testing.T) {
	for _, path := range []string{"system.toml", "system", "system.json.bak", "dir.json/system"} {
		_, err := FormatOf(path)
		require.EqualError(t, err, path+
			": unsupported hdf-system file extension (want .json, .yml or .yaml)")
	}
}

func TestLoad_JSONTwin(t *testing.T) {
	doc, err := Load(jsonTwin, testLimit)
	require.NoError(t, err)
	require.Equal(t, jsonTwin, doc.Name)
	require.Equal(t, FormatJSON, doc.Format)
	require.Equal(t, map[string]any{
		"aws": "012345670123", "emass": "1234", "cmdb": "1e3", "ticket": "0x1F",
	}, doc.Tree["externalIds"])
	require.Equal(t, map[string]any{
		"audited": "true", "owner": "null", "tier": "~",
	}, doc.Tree["labels"])
	flow := doc.Tree["dataFlows"].([]any)[0].(map[string]any)
	require.Equal(t, json.Number("5432"), flow["port"])
}

func TestDecode_JSONCanonicalEncoding(t *testing.T) {
	doc, err := Decode("s.json", []byte(`{ "name": "A<b>&c", "components": [
		{"type": "network", "name": "N", "cidr": "10.0.0.0/8"}],
		"extensions": {"passthrough": {"n": 1.50, "e": 1E3}} }`), FormatJSON, testLimit)
	require.NoError(t, err)
	require.Equal(t, `{"components":[{"cidr":"10.0.0.0/8","name":"N","type":"network"}],`+
		`"extensions":{"passthrough":{"e":1E3,"n":1.50}},"name":"A<b>&c"}`, string(doc.JSON))
}

func TestLoad_RefusesUnsupportedExtensionBeforeReading(t *testing.T) {
	_, err := Load(filepath.Join("testdata", "missing.txt"), testLimit)
	require.EqualError(t, err, filepath.Join("testdata", "missing.txt")+
		": unsupported hdf-system file extension (want .json, .yml or .yaml)")
}

func TestLoad_MissingFileNamesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.json")
	_, err := Load(path, testLimit)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.ErrorContains(t, err, path)
}

func TestLoad_RefusesDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "system.json")
	require.NoError(t, os.Mkdir(dir, 0o700))
	_, err := Load(dir, testLimit)
	require.EqualError(t, err, dir+": not a regular file")
}

func TestLoad_SizeLimit(t *testing.T) {
	raw, err := os.ReadFile(jsonTwin)
	require.NoError(t, err)
	_, err = Load(jsonTwin, int64(len(raw)-1))
	require.ErrorIs(t, err, hdfutil.ErrInputTooLarge)
	require.ErrorContains(t, err, jsonTwin)

	doc, err := Load(jsonTwin, int64(len(raw)))
	require.NoError(t, err)
	require.Equal(t, jsonTwin, doc.Name)
}

func TestDecode_SizeLimit(t *testing.T) {
	_, err := Decode("s.json", []byte(`{"name":"x"}`), FormatJSON, 5)
	require.EqualError(t, err, "s.json: input exceeds maximum allowed size of 5 bytes (12 bytes provided)")
}

func TestDecode_RefusesUnknownFormat(t *testing.T) {
	_, err := Decode("s.json", []byte(`{}`), Format("toml"), testLimit)
	require.EqualError(t, err, `s.json: unknown hdf-system format "toml"`)
}

func TestDecode_JSONSyntaxErrorNamesLine(t *testing.T) {
	_, err := Decode("s.json", []byte("{\n  \"name\": \"x\",\n  oops\n}"), FormatJSON, testLimit)
	require.EqualError(t, err, "s.json:3: invalid JSON: invalid character 'o' looking for beginning of value")
}

func TestDecode_JSONRefusesTrailingData(t *testing.T) {
	_, err := Decode("s.json", []byte("{\"name\":\"x\"}\n{}"), FormatJSON, testLimit)
	require.EqualError(t, err, "s.json:2: invalid JSON: unexpected data after the document")
}

func TestDecode_JSONRefusesEmptyInput(t *testing.T) {
	_, err := Decode("s.json", []byte(" \n"), FormatJSON, testLimit)
	require.EqualError(t, err, "s.json:2: invalid JSON: unexpected end of input")
}

func TestDecode_InvalidDocumentNamesFirstSchemaError(t *testing.T) {
	_, err := Decode("s.json", []byte(`{"name":"x","components":[]}`), FormatJSON, testLimit)
	require.EqualError(t, err, "s.json: not a valid hdf-system document: "+
		"components: minItems: got 0, want 1")
}

func TestDecode_RefusesNonObjectRoot(t *testing.T) {
	_, err := Decode("s.json", []byte(`[1]`), FormatJSON, testLimit)
	var target *json.SyntaxError
	require.False(t, errors.As(err, &target))
	require.EqualError(t, err, "s.json: not a valid hdf-system document: got array, want object")
}
