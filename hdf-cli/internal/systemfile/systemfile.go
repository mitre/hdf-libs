// Package systemfile loads an hdf-system document from a file and validates it,
// so every flag that takes a system file reads it the same way.
package systemfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// Format is the encoding a system file is written in.
type Format string

// The formats a system file may be written in.
const (
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
)

// Document is a loaded and validated hdf-system document.
type Document struct {
	// Name is the file the document came from, as the caller named it.
	Name   string
	Format Format
	// JSON is the canonical encoding: sorted keys, no insignificant whitespace,
	// numbers as written in the source.
	JSON []byte
	// Tree is JSON decoded, with numbers kept as json.Number.
	Tree map[string]any
}

// FormatOf chooses the format from the file extension, case-insensitively.
func FormatOf(path string) (Format, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return FormatJSON, nil
	case ".yml", ".yaml":
		return FormatYAML, nil
	default:
		return "", fmt.Errorf("%s: unsupported hdf-system file extension (want .json, .yml or .yaml)", path)
	}
}

// Load reads the system file at path, refusing one larger than maxBytes, and
// decodes it by its extension.
func Load(path string, maxBytes int64) (*Document, error) {
	format, err := FormatOf(path)
	if err != nil {
		return nil, err
	}
	data, err := readFile(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return Decode(path, data, format, maxBytes)
}

func readFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	return hdfutil.ReadAtMost(f, maxBytes, path)
}

// Decode decodes data as a system document in format and validates it against
// the hdf-system schema. name labels every error.
func Decode(name string, data []byte, format Format, maxBytes int64) (*Document, error) {
	if err := hdfutil.ValidateInputSize(data, int(maxBytes)); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var tree any
	var err error
	switch format {
	case FormatJSON:
		tree, err = decodeJSON(name, data)
	case FormatYAML:
		tree, err = decodeYAML(name, data)
	default:
		return nil, fmt.Errorf("%s: unknown hdf-system format %q", name, format)
	}
	if err != nil {
		return nil, err
	}
	canonical, err := encode(tree)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if result := hdfvalidators.ValidateSystem(canonical); !result.Valid {
		return nil, fmt.Errorf("%s: not a valid hdf-system document: %s", name, firstError(result))
	}
	// Validation has established the root is an object.
	root, _ := tree.(map[string]any)
	return &Document{Name: name, Format: format, JSON: canonical, Tree: root}, nil
}

func firstError(result hdfvalidators.ValidationResult) string {
	first := result.Errors[0]
	if first.Field == "" || first.Field == "(root)" {
		return first.Description
	}
	return first.Field + ": " + first.Description
}

func encode(tree any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(tree); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// jsonDecoder walks a JSON document token by token, so an error can name the
// line it was found on.
type jsonDecoder struct {
	name string
	data []byte
	dec  *json.Decoder
}

func decodeJSON(name string, data []byte) (any, error) {
	d := &jsonDecoder{name: name, data: data, dec: json.NewDecoder(bytes.NewReader(data))}
	d.dec.UseNumber()
	value, err := d.value()
	if err != nil {
		return nil, err
	}
	if _, err := d.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, d.errorf("unexpected data after the document")
	}
	return value, nil
}

func (d *jsonDecoder) line() int {
	return lineAt(d.data, d.dec.InputOffset())
}

func lineAt(data []byte, offset int64) int {
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}

func (d *jsonDecoder) errorf(format string, args ...any) error {
	return fmt.Errorf("%s:%d: invalid JSON: %s", d.name, d.line(), fmt.Sprintf(format, args...))
}

func (d *jsonDecoder) syntax(err error) error {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Errorf("%s:%d: invalid JSON: %s", d.name, lineAt(d.data, syntaxErr.Offset), syntaxErr.Error())
	}
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%s:%d: invalid JSON: unexpected end of input", d.name, lineAt(d.data, int64(len(d.data))))
	}
	return d.errorf("%s", err.Error())
}

func (d *jsonDecoder) value() (any, error) {
	token, err := d.dec.Token()
	if err != nil {
		return nil, d.syntax(err)
	}
	switch token {
	case json.Delim('{'):
		return d.object()
	case json.Delim('['):
		return d.array()
	default:
		return token, nil
	}
}

func (d *jsonDecoder) object() (map[string]any, error) {
	object := map[string]any{}
	for d.dec.More() {
		token, err := d.dec.Token()
		if err != nil {
			return nil, d.syntax(err)
		}
		// Inside an object the decoder yields only string keys here.
		key, _ := token.(string)
		if _, seen := object[key]; seen {
			return nil, fmt.Errorf("%s:%d: duplicate key %q", d.name, d.line(), key)
		}
		value, err := d.value()
		if err != nil {
			return nil, err
		}
		object[key] = value
	}
	return object, d.closing()
}

func (d *jsonDecoder) array() ([]any, error) {
	array := []any{}
	for d.dec.More() {
		value, err := d.value()
		if err != nil {
			return nil, err
		}
		array = append(array, value)
	}
	return array, d.closing()
}

func (d *jsonDecoder) closing() error {
	if _, err := d.dec.Token(); err != nil {
		return d.syntax(err)
	}
	return nil
}
