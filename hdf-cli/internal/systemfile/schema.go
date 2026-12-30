package systemfile

import (
	"encoding/json"
	"fmt"
	"strings"
)

// typeSet is a set of JSON types, the answer to "what may this value be".
type typeSet uint8

const (
	tString typeSet = 1 << iota
	tNumber
	tInteger
	tBoolean
	tNull
	tObject
	tArray

	tScalar = tString | tNumber | tInteger | tBoolean | tNull
	tAny    = tScalar | tObject | tArray
)

func typeNamed(name string) typeSet {
	switch name {
	case "string":
		return tString
	case "number":
		return tNumber | tInteger
	case "integer":
		return tInteger
	case "boolean":
		return tBoolean
	case "null":
		return tNull
	case "object":
		return tObject
	case "array":
		return tArray
	default:
		return tAny
	}
}

func typeOfValue(value any) typeSet {
	switch value.(type) {
	case string:
		return tString
	case float64:
		return tNumber | tInteger
	case bool:
		return tBoolean
	case nil:
		return tNull
	case map[string]any:
		return tObject
	default:
		return tArray
	}
}

type schemaKind uint8

const (
	kindNode schemaKind = iota
	kindAll
	kindAny
)

// schema is a raw schema node with the base URI its $refs resolve against, or
// a conjunction or disjunction of schemas built while descending a document.
type schema struct {
	kind  schemaKind
	node  any
	base  string
	parts []schema
}

var anything = schema{node: true}

// maxDepth bounds a walk through $ref, allOf, anyOf and oneOf that does not
// descend the document, so a schema that refers to itself in place terminates.
const maxDepth = 64

// schemaIndex holds the resources of a bundled schema by their $id.
type schemaIndex struct {
	root      schema
	resources map[string]any
}

func newSchemaIndex(raw []byte) (*schemaIndex, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("hdf-system schema: %w", err)
	}
	ix := &schemaIndex{resources: map[string]any{}}
	base, _ := idOf(root)
	ix.root = schema{node: root, base: base}
	ix.resources[base] = root
	ix.collect(root)
	if err := ix.checkRefs(root, base); err != nil {
		return nil, err
	}
	return ix, nil
}

func idOf(node any) (string, bool) {
	object, _ := node.(map[string]any)
	id, ok := object["$id"].(string)
	return id, ok
}

// annotations hold instance data, never subschemas, so they are not walked.
func isAnnotation(keyword string) bool {
	switch keyword {
	case "examples", "const", "enum", "default":
		return true
	}
	return false
}

func (ix *schemaIndex) collect(node any) {
	switch typed := node.(type) {
	case map[string]any:
		if id, ok := idOf(typed); ok {
			ix.resources[id] = typed
		}
		for keyword, child := range typed {
			if !isAnnotation(keyword) {
				ix.collect(child)
			}
		}
	case []any:
		for _, child := range typed {
			ix.collect(child)
		}
	}
}

// checkRefs proves every $ref resolves, so a walk never meets one that does not.
func (ix *schemaIndex) checkRefs(node any, base string) error {
	switch typed := node.(type) {
	case map[string]any:
		if id, ok := idOf(typed); ok {
			base = id
		}
		if ref, ok := typed["$ref"].(string); ok {
			if _, found := ix.resolve(ref, base); !found {
				return fmt.Errorf("hdf-system schema: unresolvable $ref %q", ref)
			}
		}
		for keyword, child := range typed {
			if err := ix.checkChild(keyword, child, base); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range typed {
			if err := ix.checkRefs(child, base); err != nil {
				return err
			}
		}
	}
	return nil
}

func (ix *schemaIndex) checkChild(keyword string, child any, base string) error {
	if isAnnotation(keyword) {
		return nil
	}
	return ix.checkRefs(child, base)
}

func (ix *schemaIndex) resolve(ref, base string) (schema, bool) {
	uri, fragment, _ := strings.Cut(ref, "#")
	if uri == "" {
		uri = base
	}
	node, ok := ix.resources[uri]
	if !ok {
		return schema{}, false
	}
	for _, token := range strings.Split(fragment, "/")[1:] {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		object, isObject := node.(map[string]any)
		if node, ok = object[token]; !isObject || !ok {
			return schema{}, false
		}
	}
	return schema{node: node, base: uri}, true
}

// step names where the walk goes next: an object's property, or an array item.
// scalars are the object's scalar members, used to pick oneOf/anyOf branches.
type step struct {
	key     string
	item    bool
	scalars map[string]string
}

// next returns the schema a value at st must satisfy, given s for its parent.
func (ix *schemaIndex) next(s schema, st step) schema {
	return ix.nextAt(s, st, 0)
}

func (ix *schemaIndex) nextAt(s schema, st step, depth int) schema {
	if depth > maxDepth {
		return anything
	}
	if s.kind != kindNode {
		parts := make([]schema, 0, len(s.parts))
		for _, part := range s.parts {
			parts = append(parts, ix.nextAt(part, st, depth+1))
		}
		return schema{kind: s.kind, parts: parts}
	}
	object, ok := s.node.(map[string]any)
	if !ok {
		return anything
	}
	base := s.base
	if id, ok := idOf(object); ok {
		base = id
	}
	var parts []schema
	if own, ok := ownChild(object, st); ok {
		parts = append(parts, schema{node: own, base: base})
	}
	for _, sub := range ix.inPlace(object, base, st) {
		parts = append(parts, ix.nextAt(sub, st, depth+1))
	}
	return schema{kind: kindAll, parts: parts}
}

// ownChild is the subschema object itself gives the property or item: an
// undeclared property falls to additionalProperties when that is a schema.
// A false additionalProperties is left for validation to report.
func ownChild(object map[string]any, st step) (any, bool) {
	if st.item {
		items, ok := object["items"].(map[string]any)
		return items, ok
	}
	properties, _ := object["properties"].(map[string]any)
	if declared, ok := properties[st.key]; ok {
		return declared, true
	}
	additional, ok := object["additionalProperties"].(map[string]any)
	return additional, ok
}

// inPlace returns the subschemas that apply to the same instance as object:
// its $ref, allOf, the branches of anyOf and oneOf that fit the instance's
// scalar members, and then/else when both exist.
func (ix *schemaIndex) inPlace(object map[string]any, base string, st step) []schema {
	var subs []schema
	if ref, ok := object["$ref"].(string); ok {
		if target, found := ix.resolve(ref, base); found {
			subs = append(subs, target)
		}
	}
	subs = append(subs, nodes(object["allOf"], base)...)
	for _, keyword := range []string{"anyOf", "oneOf"} {
		if branches := nodes(object[keyword], base); len(branches) > 0 {
			subs = append(subs, schema{kind: kindAny, parts: ix.fitting(branches, st)})
		}
	}
	thenNode, hasThen := object["then"]
	elseNode, hasElse := object["else"]
	if hasThen && hasElse {
		subs = append(subs, schema{kind: kindAny, parts: []schema{
			{node: thenNode, base: base}, {node: elseNode, base: base},
		}})
	}
	return subs
}

func nodes(list any, base string) []schema {
	items, _ := list.([]any)
	out := make([]schema, 0, len(items))
	for _, item := range items {
		out = append(out, schema{node: item, base: base})
	}
	return out
}

// fitting keeps the branches whose string constants agree with the instance's
// scalar members, so a component's "type" picks its own variant's fields.
func (ix *schemaIndex) fitting(branches []schema, st step) []schema {
	kept := make([]schema, 0, len(branches))
	for _, branch := range branches {
		if ix.fits(branch, st.scalars) {
			kept = append(kept, branch)
		}
	}
	return kept
}

func (ix *schemaIndex) fits(branch schema, scalars map[string]string) bool {
	for key, text := range scalars {
		allowed, constrained := ix.constants(ix.next(branch, step{key: key}), 0)
		if constrained && !contains(allowed, text) {
			return false
		}
	}
	return true
}

func contains(list []string, text string) bool {
	for _, item := range list {
		if item == text {
			return true
		}
	}
	return false
}

// constants returns the string values a schema restricts its instance to by
// const or enum, if any part of a conjunction does.
func (ix *schemaIndex) constants(s schema, depth int) ([]string, bool) {
	if depth > maxDepth || s.kind == kindAny {
		return nil, false
	}
	if s.kind == kindAll {
		return ix.commonConstants(s.parts, depth)
	}
	object, _ := s.node.(map[string]any)
	if value, ok := object["const"].(string); ok {
		return []string{value}, true
	}
	if values, ok := object["enum"].([]any); ok {
		return stringsOf(values)
	}
	if ref, ok := object["$ref"].(string); ok {
		if target, found := ix.resolve(ref, s.base); found {
			return ix.constants(target, depth+1)
		}
	}
	return nil, false
}

// commonConstants intersects the constants of every part that has some.
func (ix *schemaIndex) commonConstants(parts []schema, depth int) ([]string, bool) {
	var common []string
	constrained := false
	for _, part := range parts {
		allowed, ok := ix.constants(part, depth+1)
		switch {
		case !ok:
			continue
		case !constrained:
			common, constrained = allowed, true
		default:
			common = intersect(common, allowed)
		}
	}
	return common, constrained
}

func intersect(a, b []string) []string {
	var out []string
	for _, item := range a {
		if contains(b, item) {
			out = append(out, item)
		}
	}
	return out
}

func stringsOf(values []any) ([]string, bool) {
	out := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

// types returns the JSON types a schema admits.
func (ix *schemaIndex) types(s schema) typeSet {
	return ix.typesAt(s, 0)
}

func (ix *schemaIndex) typesAt(s schema, depth int) typeSet {
	if depth > maxDepth {
		return tAny
	}
	switch s.kind {
	case kindAll:
		admitted := tAny
		for _, part := range s.parts {
			admitted &= ix.typesAt(part, depth+1)
		}
		return admitted
	case kindAny:
		return ix.unionAt(s.parts, depth)
	case kindNode:
		return ix.nodeTypes(s, depth)
	}
	return tAny
}

func (ix *schemaIndex) unionAt(parts []schema, depth int) typeSet {
	if len(parts) == 0 {
		return tAny
	}
	var admitted typeSet
	for _, part := range parts {
		admitted |= ix.typesAt(part, depth+1)
	}
	return admitted
}

func (ix *schemaIndex) nodeTypes(s schema, depth int) typeSet {
	object, ok := s.node.(map[string]any)
	if !ok {
		return tAny
	}
	base := s.base
	if id, ok := idOf(object); ok {
		base = id
	}
	admitted := declaredTypes(object)
	for _, sub := range ix.inPlace(object, base, step{}) {
		admitted &= ix.typesAt(sub, depth+1)
	}
	return admitted
}

// declaredTypes reads the type, const and enum keywords of one schema object.
func declaredTypes(object map[string]any) typeSet {
	admitted := tAny
	switch declared := object["type"].(type) {
	case string:
		admitted &= typeNamed(declared)
	case []any:
		var union typeSet
		for _, name := range declared {
			text, _ := name.(string)
			union |= typeNamed(text)
		}
		admitted &= union
	}
	if value, ok := object["const"]; ok {
		admitted &= typeOfValue(value)
	}
	if values, ok := object["enum"].([]any); ok {
		var union typeSet
		for _, value := range values {
			union |= typeOfValue(value)
		}
		admitted &= union
	}
	return admitted
}
