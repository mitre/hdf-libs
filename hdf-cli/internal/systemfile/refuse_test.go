package systemfile

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Each refusal names the file and the line of the offending node.
func TestDecode_YAMLRefusals(t *testing.T) {
	cases := map[string]struct{ doc, want string }{
		"duplicate key": {"name: a\nlabels:\n  env: prod\n  env: dev\n",
			`s.yaml:4: duplicate key "env"`},
		"duplicate key, one quoted": {"name: a\n'name': b\n", `s.yaml:2: duplicate key "name"`},
		"anchor":                    {"name: &n a\n", "s.yaml:1: YAML anchors are not allowed (&n)"},
		"anchor on a mapping":       {"labels: &l\n  env: prod\n", "s.yaml:1: YAML anchors are not allowed (&l)"},
		"anchor on a key":           {"&k name: a\n", "s.yaml:1: YAML anchors are not allowed (&k)"},
		"merge key": {"labels:\n  <<: {env: prod}\n",
			"s.yaml:2: YAML merge keys (<<) are not allowed"},
		"integer key": {"labels:\n  123: x\n",
			`s.yaml:2: key "123" is not a string (YAML reads it as !!int); quote it`},
		"boolean key": {"labels:\n  true: x\n",
			`s.yaml:2: key "true" is not a string (YAML reads it as !!bool); quote it`},
		"null key": {"labels:\n  ~: x\n",
			`s.yaml:2: key "~" is not a string (YAML reads it as !!null); quote it`},
		"empty key": {"labels:\n  ?\n  : x\n",
			`s.yaml:2: key "" is not a string (YAML reads it as !!null); quote it`},
		"float key": {"labels:\n  1e3: x\n",
			`s.yaml:2: key "1e3" is not a string (YAML reads it as !!float); quote it`},
		"sequence key":   {"labels:\n  ? [a]\n  : x\n", "s.yaml:2: a mapping key must be a string"},
		"tag on a value": {"name: !!str 0123\n", "s.yaml:1: YAML tags are not allowed (!!str)"},
		"tag on a key":   {"!!str name: a\n", "s.yaml:1: YAML tags are not allowed (!!str)"},
		"local tag":      {"labels: !env {a: b}\n", "s.yaml:1: YAML tags are not allowed (!env)"},
		"two documents":  {"name: a\n---\nname: b\n", "s.yaml: invalid YAML: a system file holds one document"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode("s.yaml", []byte(c.doc), FormatYAML, testLimit)
			require.EqualError(t, err, c.want)
		})
	}
}

func TestDecode_YAMLAcceptsQuotedKeysAndTrailingSeparator(t *testing.T) {
	doc, err := Decode("s.yaml", []byte("name: a\ncomponents:\n  - {type: host, name: h}\n"+
		"labels:\n  '123': x\n  \"<<\": y\n  'true': z\n...\n"), FormatYAML, testLimit)
	require.NoError(t, err)
	require.Equal(t, map[string]any{"123": "x", "<<": "y", "true": "z"}, doc.Tree["labels"])
}

func TestYAMLRefusesAliasNode(t *testing.T) {
	d := &yamlDecoder{name: "s.yaml", ix: index(t, `{}`)}
	_, err := d.value(&yaml.Node{Kind: yaml.AliasNode, Value: "n", Line: 7}, d.ix.root)
	require.EqualError(t, err, "s.yaml:7: YAML aliases are not allowed (*n)")
}

func TestDecode_JSONRefusesDuplicateKey(t *testing.T) {
	_, err := Decode("s.json", []byte("{\n  \"name\": \"a\",\n  \"labels\": {\"env\": \"prod\",\n"+
		"    \"env\": \"dev\"}\n}"), FormatJSON, testLimit)
	require.EqualError(t, err, `s.json:4: duplicate key "env"`)
}
