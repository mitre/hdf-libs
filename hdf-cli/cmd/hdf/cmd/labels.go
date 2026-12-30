package cmd

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
)

// parseLabelsFlag parses a slice of "key=value" strings into a map.
// Returns an error if any entry does not contain an "=" sign.
func parseLabelsFlag(pairs []string) (map[string]string, error) {
	labels := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid label %q: must be in key=value format", pair)
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if key == "" {
			return nil, fmt.Errorf("invalid label %q: key must not be empty", pair)
		}
		labels[key] = value
	}
	return labels, nil
}

// parseExternalIDsFlag parses repeated --external-id "scheme=value" flags into a
// map. The value is carried verbatim — external identifiers have no format of
// their own — so only the first "=" splits and nothing is trimmed from it.
func parseExternalIDsFlag(pairs []string) (map[string]string, error) {
	ids := make(map[string]string, len(pairs))
	for _, pair := range pairs {
		scheme, value, found := strings.Cut(pair, "=")
		if !found {
			return nil, fmt.Errorf("invalid --external-id %q: must be in scheme=value format", pair)
		}
		scheme = strings.TrimSpace(scheme)
		if scheme == "" {
			return nil, fmt.Errorf("invalid --external-id %q: scheme must not be empty", pair)
		}
		if value == "" {
			return nil, fmt.Errorf("invalid --external-id %q: value must not be empty", pair)
		}
		if _, dup := ids[scheme]; dup {
			return nil, fmt.Errorf("invalid --external-id %q: scheme %q given more than once", pair, scheme)
		}
		ids[scheme] = value
	}
	return ids, nil
}

// parseExternalIDSchemes validates the schemes named by `label remove --external-id`.
func parseExternalIDSchemes(schemes []string) ([]string, error) {
	out := make([]string, 0, len(schemes))
	for _, scheme := range schemes {
		scheme = strings.TrimSpace(scheme)
		if scheme == "" {
			return nil, fmt.Errorf("invalid --external-id: scheme must not be empty")
		}
		out = append(out, scheme)
	}
	return out, nil
}

// removeLabels removes the specified keys from the "labels" field of every
// target in the HDF JSON document. Missing keys are silently ignored.
func removeLabels(data []byte, keys []string) ([]byte, error) {
	if len(keys) == 0 {
		return data, nil
	}

	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse JSON for label removal: %w", err)
	}

	targetsRaw, ok := doc["components"]
	if !ok {
		return data, nil
	}

	targets, ok := targetsRaw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("targets field is not an array")
	}

	for i, tRaw := range targets {
		target, ok := tRaw.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("target at index %d is not an object", i)
		}

		labelsRaw, ok := target["labels"]
		if !ok {
			continue
		}
		labelsMap, ok := labelsRaw.(map[string]interface{})
		if !ok {
			continue
		}

		for _, key := range keys {
			delete(labelsMap, key)
		}
		target["labels"] = labelsMap
	}

	return json.MarshalIndent(doc, "", "  ")
}

// componentLabelInfo is one component's effective labels and external IDs for
// display. The Inherited lists name, sorted, the keys that came from the document
// root; they are omitted when nothing was inherited.
type componentLabelInfo struct {
	Name                 string            `json:"name"`
	Type                 string            `json:"type"`
	Labels               map[string]string `json:"labels"`
	ExternalIDs          map[string]string `json:"externalIds"`
	InheritedLabels      []string          `json:"inheritedLabels,omitempty"`
	InheritedExternalIDs []string          `json:"inheritedExternalIds,omitempty"`
}

// rootLabelInfo is the document root's own labels and external IDs.
type rootLabelInfo struct {
	Labels      map[string]string `json:"labels"`
	ExternalIDs map[string]string `json:"externalIds"`
}

func (r rootLabelInfo) empty() bool {
	return len(r.Labels) == 0 && len(r.ExternalIDs) == 0
}

// labelShowView is what `label show` prints: the root's values and each
// component's effective ones. Components is nil when the document has none.
type labelShowView struct {
	Root       rootLabelInfo        `json:"root"`
	Components []componentLabelInfo `json:"components"`
}

// extractComponentLabels returns each component's name, type and effective labels
// and external IDs, the document root's values applied on read.
func extractComponentLabels(data []byte) ([]componentLabelInfo, error) {
	view, err := extractLabelView(data)
	return view.Components, err
}

func extractLabelView(data []byte) (labelShowView, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		return labelShowView{}, fmt.Errorf("failed to parse JSON: %w", err)
	}

	view := labelShowView{Root: rootLabelInfo{
		Labels:      stringMapField(doc, "labels"),
		ExternalIDs: stringMapField(doc, "externalIds"),
	}}

	componentsRaw, ok := doc["components"]
	if !ok {
		return view, nil
	}

	components, ok := componentsRaw.([]interface{})
	if !ok {
		return labelShowView{}, fmt.Errorf("components field is not an array")
	}

	root := hdfengine.LabelSet{Labels: view.Root.Labels, ExternalIDs: view.Root.ExternalIDs}
	result := make([]componentLabelInfo, 0, len(components))
	for i, cRaw := range components {
		comp, ok := cRaw.(map[string]interface{})
		if !ok {
			return labelShowView{}, fmt.Errorf("component at index %d is not an object", i)
		}

		effective := hdfengine.ResolveEffectiveLabels(root, hdfengine.LabelSet{
			Labels:      stringMapField(comp, "labels"),
			ExternalIDs: stringMapField(comp, "externalIds"),
		})
		var info componentLabelInfo
		info.Labels, info.InheritedLabels = splitEffective(effective.Labels)
		info.ExternalIDs, info.InheritedExternalIDs = splitEffective(effective.ExternalIDs)

		if name, ok := comp["name"].(string); ok {
			info.Name = name
		}
		if typ, ok := comp["type"].(string); ok {
			info.Type = typ
		}

		result = append(result, info)
	}

	view.Components = result
	return view, nil
}

// splitEffective returns the effective values as a plain map and the sorted keys
// that were inherited, nil when none were.
func splitEffective(effective map[string]hdfengine.EffectiveValue) (map[string]string, []string) {
	values := make(map[string]string, len(effective))
	var inherited []string
	for k, v := range effective {
		values[k] = v.Value
		if v.Inherited {
			inherited = append(inherited, k)
		}
	}
	sort.Strings(inherited)
	return values, inherited
}

// stringMapField reads a string-valued map field off a component, rendering any
// non-string value with %v. A missing or non-object field yields an empty map.
func stringMapField(comp map[string]interface{}, field string) map[string]string {
	out := make(map[string]string)
	raw, ok := comp[field].(map[string]interface{})
	if !ok {
		return out
	}
	for k, v := range raw {
		if vs, ok := v.(string); ok {
			out[k] = vs
		} else {
			out[k] = fmt.Sprintf("%v", v)
		}
	}
	return out
}
