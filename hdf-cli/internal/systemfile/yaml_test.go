package systemfile

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// at follows a path of object keys (string) and array indexes (int).
func at(t *testing.T, tree any, path ...any) any {
	t.Helper()
	for _, step := range path {
		switch key := step.(type) {
		case string:
			object, ok := tree.(map[string]any)
			require.True(t, ok, "not an object at %v", step)
			tree = object[key]
		case int:
			array, ok := tree.([]any)
			require.True(t, ok, "not an array at %v", step)
			tree = array[key]
		}
	}
	return tree
}

type scalarCase struct {
	token string
	want  any
}

// Each location is a YAML document with %s where the token goes, and the path
// to the value it becomes.
type scalarLocation struct {
	name  string
	doc   string
	path  []any
	cases []scalarCase
}

// The scalar rules, pinned. A string field keeps the token's source text. A
// string-or-null field (Cloud_Provider, a BOM's license) reads a plain null,
// ~ or empty value as null and keeps any other token. A field the schema does
// not type reads the token as unquoted JSON would, keeping number digits.
// A quoted token is always a string.
var scalarLocations = []scalarLocation{
	{
		name: "string: root externalIds value",
		doc:  "externalIds:\n  aws: %s\n",
		path: []any{"externalIds", "aws"},
		cases: []scalarCase{
			{"012345670123", "012345670123"}, {"1e3", "1e3"}, {"0x1F", "0x1F"},
			{"1234", "1234"}, {"-0.5", "-0.5"}, {"true", "true"}, {"false", "false"},
			{"yes", "yes"}, {"null", "null"}, {"Null", "Null"}, {"~", "~"}, {"", ""},
			{"0o17", "0o17"}, {".inf", ".inf"}, {"2025-06-15", "2025-06-15"},
			{"'012'", "012"}, {`"null"`, "null"},
		},
	},
	{
		name:  "string: a host component's declared hostname",
		doc:   "components:\n  - type: host\n    name: h\n    hostname: %s\n",
		path:  []any{"components", 0, "hostname"},
		cases: []scalarCase{{"1234", "1234"}, {"true", "true"}, {"~", "~"}},
	},
	{
		name: "string or null: a cloud account's provider",
		doc:  "components:\n  - type: cloudAccount\n    name: c\n    provider: %s\n",
		path: []any{"components", 0, "provider"},
		cases: []scalarCase{
			{"null", nil}, {"~", nil}, {"", nil}, {"Null", "Null"}, {"NULL", "NULL"},
			{"aws", "aws"}, {"1e3", "1e3"}, {"true", "true"}, {"'null'", "null"}, {`"~"`, "~"},
		},
	},
	{
		name:  "string or null: a system BOM's license",
		doc:   "boms:\n  - bomType: sbom\n    format: spdx\n    license: %s\n",
		path:  []any{"boms", 0, "license"},
		cases: []scalarCase{{"null", nil}, {"~", nil}, {"MIT", "MIT"}, {"0123", "0123"}},
	},
	{
		name: "untyped: an input override's value",
		doc:  "components:\n  - type: host\n    name: h\n    inputOverrides:\n      - inputName: i\n        value: %s\n",
		path: []any{"components", 0, "inputOverrides", 0, "value"},
		cases: []scalarCase{
			{"true", true}, {"false", false}, {"null", nil}, {"1234", json.Number("1234")},
			{"1e3", json.Number("1e3")}, {"-0.5", json.Number("-0.5")}, {"0", json.Number("0")},
			{"012345670123", "012345670123"}, {"0x1F", "0x1F"}, {"+1", "+1"}, {".5", ".5"},
			{"1.", "1."}, {"yes", "yes"}, {"True", "True"}, {"Null", "Null"}, {"~", "~"},
			{"", ""}, {"'1234'", "1234"}, {`"true"`, "true"}, {".nan", ".nan"},
		},
	},
	{
		name:  "untyped: extensions.passthrough",
		doc:   "extensions:\n  passthrough:\n    note: %s\n",
		path:  []any{"extensions", "passthrough", "note"},
		cases: []scalarCase{{"1e3", json.Number("1e3")}, {"012", "012"}, {"null", nil}},
	},
	{
		name:  "untyped: a key a host does not declare, though a database does",
		doc:   "components:\n  - type: host\n    name: h\n    port: %s\n",
		path:  []any{"components", 0, "port"},
		cases: []scalarCase{{"0123", "0123"}, {"5432", json.Number("5432")}},
	},
	{
		name:  "untyped: a key a database does not declare, though a host does",
		doc:   "components:\n  - type: database\n    name: d\n    hostname: %s\n",
		path:  []any{"components", 0, "hostname"},
		cases: []scalarCase{{"1234", json.Number("1234")}, {"db01", "db01"}},
	},
	{
		name:  "integer: a database's port",
		doc:   "components:\n  - type: database\n    name: d\n    port: %s\n",
		path:  []any{"components", 0, "port"},
		cases: []scalarCase{{"5432", json.Number("5432")}, {"1e3", json.Number("1e3")}, {"0x1F", "0x1F"}},
	},
	{
		name:  "string or array: a dataset BOM's modality",
		doc:   "boms:\n  - bomType: dataset\n    format: croissant\n    dataset:\n      modality: %s\n",
		path:  []any{"boms", 0, "dataset", "modality"},
		cases: []scalarCase{{"1e3", "1e3"}, {"true", "true"}},
	},
}

func TestYAMLScalarRules(t *testing.T) {
	for _, location := range scalarLocations {
		for _, c := range location.cases {
			t.Run(fmt.Sprintf("%s/%q", location.name, c.token), func(t *testing.T) {
				tree, err := decodeYAML("s.yaml", []byte(fmt.Sprintf(location.doc, c.token)))
				require.NoError(t, err)
				require.Equal(t, c.want, at(t, tree, location.path...))
			})
		}
	}
}

func TestYAMLSequenceItemsTakeTheItemType(t *testing.T) {
	tree, err := decodeYAML("s.yaml", []byte("components:\n  - type: host\n    name: h\n"+
		"    baselineRefs: [0123, 1e3, true]\n"))
	require.NoError(t, err)
	require.Equal(t, []any{"0123", "1e3", "true"}, at(t, tree, "components", 0, "baselineRefs"))
}

func TestYAMLBlockScalarIsAString(t *testing.T) {
	tree, err := decodeYAML("s.yaml", []byte("extensions:\n  passthrough:\n    a: |-\n      1234\n"))
	require.NoError(t, err)
	require.Equal(t, "1234", at(t, tree, "extensions", "passthrough", "a"))
}

func index(t *testing.T, raw string) *schemaIndex {
	t.Helper()
	ix, err := newSchemaIndex([]byte(raw))
	require.NoError(t, err)
	return ix
}

func TestYAMLRefusesAmbiguousScalarType(t *testing.T) {
	ix := index(t, `{"properties": {"v": {"type": ["string", "number"]}}}`)
	_, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte("a: 1\nv: 12\n"))
	require.EqualError(t, err, `s.yaml:2: the hdf-system schema does not say whether "12" is a string`)
}

func TestSchemaIndex_RefusesUnresolvableRef(t *testing.T) {
	for _, ref := range []string{"#/$defs/missing", "https://example.com/other#/x", "#/properties/v/type/x"} {
		_, err := newSchemaIndex([]byte(`{"properties": {"v": {"type": "string"}}, "$defs": {"a": {"$ref": "` + ref + `"}}}`))
		require.EqualError(t, err, fmt.Sprintf("hdf-system schema: unresolvable $ref %q", ref))
	}
}

func TestSchemaIndex_RefusesMalformedSchema(t *testing.T) {
	_, err := newSchemaIndex([]byte(`{`))
	require.EqualError(t, err, "hdf-system schema: unexpected end of JSON input")
}

func TestSchemaIndex_ResolvesEscapedPointerAndEmbeddedID(t *testing.T) {
	ix := index(t, `{"$id": "urn:root", "properties": {"v": {"$ref": "urn:inner#/$defs/a~1b"}},
		"$defs": {"inner": {"$id": "urn:inner", "$defs": {"a/b": {"$ref": "#/$defs/t~0"}, "t~": {"type": "string"}}}}}`)
	tree, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte("v: 1e3\n"))
	require.NoError(t, err)
	require.Equal(t, map[string]any{"v": "1e3"}, tree)
}

func TestSchemaIndex_SelfReferenceTerminates(t *testing.T) {
	ix := index(t, `{"$defs": {"loop": {"$ref": "#/$defs/loop"}}, "properties": {"v": {"$ref": "#/$defs/loop"}}}`)
	tree, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte("v: 1e3\nw: [x]\n"))
	require.NoError(t, err)
	require.Equal(t, map[string]any{"v": json.Number("1e3"), "w": []any{"x"}}, tree)
}

func TestSchemaIndex_ConditionalAndEnumTypes(t *testing.T) {
	ix := index(t, `{"properties": {
		"c": {"if": {"required": ["x"]}, "then": {"type": "string"}, "else": {"type": "string"}},
		"t": {"if": {"required": ["x"]}, "then": {"type": "number"}},
		"e": {"enum": ["a", null]},
		"k": {"const": 1},
		"o": {"anyOf": [{"type": "string"}, {"type": "object"}]},
		"f": false}}`)
	tree, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte("c: 1\nt: 2\ne: ~\nk: 1\no: 3\nf: 4\n"))
	require.NoError(t, err)
	require.Equal(t, map[string]any{
		"c": "1", "t": json.Number("2"), "e": nil, "k": json.Number("1"), "o": "3", "f": json.Number("4"),
	}, tree)
}

func TestSchemaIndex_BranchPickedByEnumDiscriminator(t *testing.T) {
	ix := index(t, `{"oneOf": [
		{"properties": {"kind": {"enum": ["a"]}, "v": {"type": "string"}}},
		{"allOf": [{"properties": {"kind": {"enum": ["a", "b"]}}}, {"properties": {"kind": {"const": "b"}}}],
		 "properties": {"v": {"type": "number"}}}]}`)
	for doc, want := range map[string]any{"kind: a\nv: 1\n": "1", "kind: b\nv: 1\n": json.Number("1")} {
		tree, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte(doc))
		require.NoError(t, err)
		require.Equal(t, want, at(t, tree, "v"), doc)
	}
}

func TestSchemaIndex_MixedEnumDoesNotDiscriminate(t *testing.T) {
	ix := index(t, `{"oneOf": [{"properties": {"kind": {"type": "string", "enum": ["x", 1]}, "v": {"type": "string"}}}]}`)
	tree, err := (&yamlDecoder{name: "s.yaml", ix: ix}).document([]byte("kind: y\nv: 1\n"))
	require.NoError(t, err)
	require.Equal(t, "1", at(t, tree, "v"))
}

func TestTypeMasks(t *testing.T) {
	require.Equal(t, tBoolean, typeNamed("boolean"))
	require.Equal(t, tNull, typeNamed("null"))
	require.Equal(t, tArray, typeNamed("array"))
	require.Equal(t, tObject, typeNamed("object"))
	require.Equal(t, tAny, typeNamed("unknown"))
	require.Equal(t, tNumber|tInteger, typeNamed("number"))
	require.Equal(t, tBoolean, typeOfValue(true))
	require.Equal(t, tNull, typeOfValue(nil))
	require.Equal(t, tObject, typeOfValue(map[string]any{}))
	require.Equal(t, tArray, typeOfValue([]any{}))
	require.Equal(t, tNumber|tInteger, typeOfValue(1.5))
}
