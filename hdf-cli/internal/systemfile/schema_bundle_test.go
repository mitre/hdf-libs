package systemfile

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// bundleWalkDepth bounds the walk; the deepest hdf-system path is far shallower.
const bundleWalkDepth = 12

// undeclaredKey stands for a key no schema declares, reaching additionalProperties.
const undeclaredKey = "\x00undeclared"

// schemaKeywordMaps hold subschemas under names, not keywords.
var schemaKeywordMaps = map[string]bool{"properties": true, "$defs": true}

// declaredKeys returns every property name the in-place subschemas of s
// declare, and the string consts each declares for it.
func declaredKeys(ix *schemaIndex, s schema, depth int, keys map[string][]string) {
	if depth > maxDepth {
		return
	}
	if s.kind != kindNode {
		for _, part := range s.parts {
			declaredKeys(ix, part, depth+1, keys)
		}
		return
	}
	object, ok := s.node.(map[string]any)
	if !ok {
		return
	}
	base := s.base
	if id, ok := idOf(object); ok {
		base = id
	}
	properties, _ := object["properties"].(map[string]any)
	for key, property := range properties {
		values := keys[key]
		if raw, ok := property.(map[string]any); ok {
			if value, ok := raw["const"].(string); ok {
				values = append(values, value)
			}
		}
		keys[key] = values
	}
	for _, sub := range ix.inPlace(object, base, step{}) {
		declaredKeys(ix, sub, depth+1, keys)
	}
}

// ambiguousPositions walks every position the schema declares, once with no
// discriminator and once per string const a declared key takes, and returns
// each scalar position typed string together with number or boolean, and
// every position it visited.
func ambiguousPositions(ix *schemaIndex) (ambiguous, visited []string) {
	found, seen := map[string]bool{}, map[string]bool{}
	var walk func(s schema, path string, depth int)
	walk = func(s schema, path string, depth int) {
		seen[path] = true
		scalars := ix.types(s) & tScalar
		if scalars&tString != 0 && scalars&(tNumber|tInteger|tBoolean) != 0 && scalars != tScalar {
			found[path] = true
		}
		if depth > bundleWalkDepth {
			return
		}
		keys := map[string][]string{}
		declaredKeys(ix, s, 0, keys)
		variants := []map[string]string{nil}
		for key, values := range keys {
			for _, value := range values {
				variants = append(variants, map[string]string{key: value})
			}
		}
		for _, scalarsOf := range variants {
			for key := range keys {
				walk(ix.next(s, step{key: key, scalars: scalarsOf}), path+"."+key, depth+1)
			}
			walk(ix.next(s, step{key: undeclaredKey, scalars: scalarsOf}), path+".*", depth+1)
		}
		walk(ix.next(s, step{item: true}), path+"[]", depth+1)
	}
	walk(ix.root, "$", 0)
	return sortedKeys(found), sortedKeys(seen)
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// ignoredKeywords are the subschema keywords the type walk does not read.
var ignoredKeywords = []string{
	"not", "if", "unevaluatedProperties", "unevaluatedItems", "patternProperties",
	"prefixItems", "contains", "propertyNames", "dependentSchemas", "additionalItems",
}

// typedIgnoredKeywords returns the JSON pointer of every ignored keyword, and
// of every then or else without its partner, whose subschema declares a type.
func typedIgnoredKeywords(raw []byte) ([]string, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	found := map[string]bool{}
	var visit func(node any, pointer string)
	visit = func(node any, pointer string) {
		object, ok := node.(map[string]any)
		if !ok {
			return
		}
		for _, keyword := range ignored(object) {
			if declaresType(object[keyword]) {
				found[pointer+"/"+keyword] = true
			}
		}
		for keyword, child := range object {
			visitChild(keyword, child, pointer, visit)
		}
	}
	visit(root, "")
	return sortedKeys(found), nil
}

func ignored(object map[string]any) []string {
	var out []string
	for _, keyword := range ignoredKeywords {
		if _, ok := object[keyword]; ok {
			out = append(out, keyword)
		}
	}
	_, hasThen := object["then"]
	_, hasElse := object["else"]
	if hasThen != hasElse {
		out = append(out, map[bool]string{true: "then", false: "else"}[hasThen])
	}
	return out
}

func visitChild(keyword string, child any, pointer string, visit func(any, string)) {
	switch {
	case isAnnotation(keyword):
	case schemaKeywordMaps[keyword]:
		named, _ := child.(map[string]any)
		for name, sub := range named {
			visit(sub, pointer+"/"+keyword+"/"+name)
		}
	default:
		if list, ok := child.([]any); ok {
			for i, sub := range list {
				visit(sub, fmt.Sprintf("%s/%s/%d", pointer, keyword, i))
			}
			return
		}
		visit(child, pointer+"/"+keyword)
	}
}

// declaresType reports whether a subschema, or any subschema inside it,
// carries a type keyword.
func declaresType(node any) bool {
	switch typed := node.(type) {
	case map[string]any:
		if _, ok := typed["type"]; ok {
			return true
		}
		for keyword, child := range typed {
			if isAnnotation(keyword) {
				continue
			}
			if schemaKeywordMaps[keyword] {
				child = valuesOf(child)
			}
			if declaresType(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if declaresType(child) {
				return true
			}
		}
	}
	return false
}

func valuesOf(child any) []any {
	named, _ := child.(map[string]any)
	out := make([]any, 0, len(named))
	for _, sub := range named {
		out = append(out, sub)
	}
	return out
}

func embeddedSystemSchema(t *testing.T) []byte {
	t.Helper()
	raw, err := hdfvalidators.SchemaBytes(hdfvalidators.TypeSystem)
	require.NoError(t, err)
	return raw
}

// The real bundle must give every scalar position one reading, and keep types
// out of the keywords the walk skips: either would mis-type or refuse a value.
func TestEmbeddedSystemSchema_EveryScalarPositionHasOneReading(t *testing.T) {
	raw := embeddedSystemSchema(t)
	ambiguous, visited := ambiguousPositions(index(t, string(raw)))
	require.Empty(t, ambiguous)
	for _, deep := range []string{
		"$.components[].inputOverrides[].value", "$.components[].provider",
		"$.components[].boms[].model.parameterCount", "$.boms[].dataset.modality",
		"$.extensions.passthrough.*", "$.dataFlows[].port", "$.externalIds.*",
	} {
		require.Contains(t, visited, deep)
	}
	typed, err := typedIgnoredKeywords(raw)
	require.NoError(t, err)
	require.Empty(t, typed)
}

func doctor(t *testing.T, raw []byte, old, replacement string) string {
	t.Helper()
	// JSON whitespace is insignificant, so LF-normalising keeps the bundle's meaning.
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	require.Equal(t, 1, strings.Count(text, old), "doctoring anchor must be unique")
	return strings.Replace(text, old, replacement, 1)
}

// The guard itself, run against doctored copies of the real bundle.
func TestEmbeddedSystemSchema_GuardCatchesDoctoredBundle(t *testing.T) {
	guardCatchesDoctoredBundle(t, embeddedSystemSchema(t))
}

// Windows checkouts can embed the bundle with CRLF line endings.
func TestEmbeddedSystemSchema_GuardCatchesDoctoredCRLFBundle(t *testing.T) {
	lf := strings.ReplaceAll(string(embeddedSystemSchema(t)), "\r\n", "\n")
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	guardCatchesDoctoredBundle(t, []byte(crlf))
}

func guardCatchesDoctoredBundle(t *testing.T, raw []byte) {
	t.Helper()
	externalIDs := "\"externalIds\": {\n      \"type\": \"object\",\n      \"additionalProperties\": {\n        \"type\": \"string\"\n      },"

	ambiguous := doctor(t, raw, externalIDs,
		"\"externalIds\": {\n      \"type\": \"object\",\n      \"additionalProperties\": {\n        \"type\": [\"string\", \"number\"]\n      },")
	got, _ := ambiguousPositions(index(t, ambiguous))
	require.Equal(t, []string{"$.externalIds.*"}, got)

	throughOneOf := doctor(t, raw, externalIDs,
		"\"externalIds\": {\n      \"type\": \"object\",\n      \"additionalProperties\": {\n        \"oneOf\": [{\"type\": \"string\"}, {\"type\": \"boolean\"}]\n      },")
	got, _ = ambiguousPositions(index(t, throughOneOf))
	require.Equal(t, []string{"$.externalIds.*"}, got)

	notTyped := doctor(t, raw, externalIDs,
		"\"externalIds\": {\n      \"type\": \"object\",\n      \"not\": {\"properties\": {\"x\": {\"type\": \"string\"}}},\n      \"additionalProperties\": {\n        \"type\": \"string\"\n      },")
	typed, err := typedIgnoredKeywords([]byte(notTyped))
	require.NoError(t, err)
	require.Equal(t, []string{"/properties/externalIds/not"}, typed)
}
