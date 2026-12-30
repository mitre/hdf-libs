package systemfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"gopkg.in/yaml.v3"
)

// jsonNumber is the number grammar of RFC 8259 section 6.
var jsonNumber = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

const quotedStyles = yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

// yamlDecoder turns a YAML node tree into the JSON value it stands for. The
// hdf-system schema, not the YAML resolver, decides each scalar's type.
type yamlDecoder struct {
	name string
	ix   *schemaIndex
}

func decodeYAML(name string, data []byte) (any, error) {
	raw, err := hdfvalidators.SchemaBytes(hdfvalidators.TypeSystem)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	ix, err := newSchemaIndex(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return (&yamlDecoder{name: name, ix: ix}).document(data)
}

func (d *yamlDecoder) document(data []byte) (any, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: invalid YAML: no document", d.name)
		}
		return nil, fmt.Errorf("%s: invalid YAML: %w", d.name, err)
	}
	return d.value(root.Content[0], d.ix.root)
}

func (d *yamlDecoder) errorf(node *yaml.Node, format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", d.name, node.Line, fmt.Sprintf(format, args...))
}

func (d *yamlDecoder) value(node *yaml.Node, s schema) (any, error) {
	if node.Kind == yaml.MappingNode {
		return d.mapping(node, s)
	}
	if node.Kind == yaml.SequenceNode {
		return d.sequence(node, s)
	}
	return d.scalar(node, d.ix.types(s))
}

func (d *yamlDecoder) mapping(node *yaml.Node, s schema) (map[string]any, error) {
	scalars := map[string]string{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if member := node.Content[i+1]; member.Kind == yaml.ScalarNode {
			scalars[node.Content[i].Value] = member.Value
		}
	}
	object := make(map[string]any, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		member, err := d.value(node.Content[i+1], d.ix.next(s, step{key: key, scalars: scalars}))
		if err != nil {
			return nil, err
		}
		object[key] = member
	}
	return object, nil
}

func (d *yamlDecoder) sequence(node *yaml.Node, s schema) ([]any, error) {
	itemSchema := d.ix.next(s, step{item: true})
	array := make([]any, 0, len(node.Content))
	for _, item := range node.Content {
		value, err := d.value(item, itemSchema)
		if err != nil {
			return nil, err
		}
		array = append(array, value)
	}
	return array, nil
}

// scalar converts one scalar. A quoted or block scalar is always a string.
// A plain one keeps its source text where the schema says string, may be null
// where it says string or null, and elsewhere means what the same token
// means unquoted in JSON.
func (d *yamlDecoder) scalar(node *yaml.Node, admitted typeSet) (any, error) {
	if node.Style&quotedStyles != 0 {
		return node.Value, nil
	}
	switch scalars := admitted & tScalar; {
	case scalars == tString:
		return node.Value, nil
	case scalars == tString|tNull:
		return stringOrNull(node.Value), nil
	case scalars&tString == 0, scalars == tScalar:
		return jsonToken(node.Value), nil
	default:
		return nil, d.errorf(node, "the hdf-system schema does not say whether %q is a string", node.Value)
	}
}

func stringOrNull(text string) any {
	switch text {
	case "", "~", "null":
		return nil
	}
	return text
}

func jsonToken(text string) any {
	switch text {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if jsonNumber.MatchString(text) {
		return json.Number(text)
	}
	return text
}
