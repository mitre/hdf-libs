package hdfdoc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// ErrNotResults reports a document a system file cannot be applied to: only an
// hdf-results document has a root and components to receive its values.
var ErrNotResults = errors.New("document is not an hdf-results document")

// System is the part of an hdf-system document a conversion writes onto results.
type System struct {
	Labels      map[string]string `json:"labels,omitempty"`
	ExternalIDs map[string]string `json:"externalIds,omitempty"`
	Components  []hdf.Component   `json:"components"`
}

// ParseSystem decodes a system document the system-file loader has validated.
func ParseSystem(data []byte) (*System, error) {
	var sys System
	if err := json.Unmarshal(data, &sys); err != nil {
		return nil, fmt.Errorf("failed to parse the system document: %w", err)
	}
	return &sys, nil
}

const (
	labelsField      = "labels"
	externalIDsField = "externalIds"
	fromScanner      = "the scanner's value"
	rootSubject      = "results root"
)

// LabelConflicts names each component label that the labels a caller passed will
// replace with a different value: the first step of the order caller > scanner >
// system file. source names how the caller passed them, such as --labels.
func LabelConflicts(data []byte, labels map[string]string, source string) ([]string, error) {
	if len(labels) == 0 {
		return nil, nil
	}
	_, components, err := parseComponents(data)
	if err != nil {
		return nil, err
	}
	keys := sortedKeys(labels)
	var warnings []string
	for _, comp := range components {
		existing, _ := comp[labelsField].(map[string]any)
		for _, k := range keys {
			if current, ok := existing[k].(string); ok && current != labels[k] {
				warnings = append(warnings, fmt.Sprintf("%s: label %q takes the %s value %q over the scanner's %q",
					componentSubject(comp), k, source, labels[k], current))
			}
		}
	}
	return warnings, nil
}

// ApplySystem writes a system's root labels and externalIds to the results root
// and a matched system component's to the results component, never overwriting a
// value already there. callerLabels are the labels already applied, passed as
// callerSource (such as --labels), so a conflict warning can say which source kept
// its value. A nil system returns the input unchanged.
func ApplySystem(data []byte, sys *System, callerLabels map[string]string, callerSource string) ([]byte, []string, error) {
	if sys == nil {
		return data, nil, nil
	}
	if hdfengine.Detect(data) != string(validators.TypeResults) {
		return nil, nil, ErrNotResults
	}
	doc, err := decodeKeepingNumbers(data)
	if err != nil {
		return nil, nil, err
	}

	var warnings []string
	for _, step := range []struct {
		field, noun string
		values      map[string]string
	}{
		{labelsField, "label", sys.Labels},
		{externalIDsField, "external ID", sys.ExternalIDs},
	} {
		w, err := mergeValues(doc, rootSubject, step.field, step.noun, step.values, caller{})
		if err != nil {
			return nil, nil, err
		}
		warnings = append(warnings, w...)
	}

	w, err := applySystemComponents(doc, sys.Components, caller{callerLabels, callerSource})
	if err != nil {
		return nil, nil, err
	}
	warnings = append(warnings, w...)

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return out, dedupe(warnings), nil
}

// caller is the labels a caller applied before the system file, and how it passed them.
type caller struct {
	labels map[string]string
	source string
}

func applySystemComponents(doc map[string]any, system []hdf.Component, labels caller) ([]string, error) {
	raw, ok := doc["components"]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("components field is not an array")
	}
	components, err := ComponentMaps(list)
	if err != nil {
		return nil, err
	}

	var warnings []string
	for i, comp := range components {
		typed, err := typedComponent(comp)
		if err != nil {
			return nil, fmt.Errorf("component at index %d: %w", i, err)
		}
		match := hdfengine.MatchComponent(typed, system)
		warnings = append(warnings, match.Warnings...)
		if !match.Matched() {
			continue
		}
		matched := system[match.Index]
		subject := componentSubject(comp)
		w, err := mergeValues(comp, subject, labelsField, "label", matched.Labels, labels)
		if err != nil {
			return nil, err
		}
		warnings = append(warnings, w...)
		if w, err = mergeValues(comp, subject, externalIDsField, "external ID", matched.ExternalIDS, caller{}); err != nil {
			return nil, err
		}
		warnings = append(warnings, w...)
	}
	return warnings, nil
}

// mergeValues adds each of values to holder[field] that it does not already
// carry. A key it carries with another value keeps it, and the warning names the
// source that won: the caller when it set that value, else the scanner.
func mergeValues(holder map[string]any, subject, field, noun string, values map[string]string, by caller) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	existing := map[string]any{}
	if raw, ok := holder[field]; ok {
		if existing, ok = raw.(map[string]any); !ok {
			return nil, fmt.Errorf("%s: %s is not an object", subject, field)
		}
	}
	var warnings []string
	for _, k := range sortedKeys(values) {
		current, has := existing[k]
		if !has {
			existing[k] = values[k]
			continue
		}
		kept, _ := current.(string)
		if kept == values[k] {
			continue
		}
		source := fromScanner
		if callerValue, ok := by.labels[k]; ok && callerValue == kept {
			source = "the " + by.source + " value"
		}
		warnings = append(warnings, fmt.Sprintf("%s: %s %q keeps %s %q over the system file's %q",
			subject, noun, k, source, kept, values[k]))
	}
	holder[field] = existing
	return warnings, nil
}

func typedComponent(comp map[string]any) (hdf.Component, error) {
	var typed hdf.Component
	data, err := json.Marshal(comp)
	if err != nil {
		return typed, err
	}
	err = json.Unmarshal(data, &typed)
	return typed, err
}

func componentSubject(comp map[string]any) string {
	name, _ := comp["name"].(string)
	return fmt.Sprintf("results component %q", name)
}

// decodeKeepingNumbers decodes with json.Number so a number the system file does
// not touch is written back with the digits it was read with.
func decodeKeepingNumbers(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %w", err)
	}
	return doc, nil
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// dedupe drops repeats, keeping first-seen order: the matcher repeats a system
// component's selector-key warning for every results component it is tried on.
func dedupe(warnings []string) []string {
	seen := make(map[string]bool, len(warnings))
	out := make([]string, 0, len(warnings))
	for _, w := range warnings {
		if !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}
