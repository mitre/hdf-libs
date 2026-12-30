package hdfengine

import hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"

// LabelSet is the labels and external IDs authored at one level of a document:
// its root, or one component.
type LabelSet struct {
	Labels      map[string]string `json:"labels,omitempty"`
	ExternalIDs map[string]string `json:"externalIds,omitempty"`
}

// EffectiveValue is one key's value as a component sees it. Inherited is true
// when the value came from the document root rather than the component itself.
type EffectiveValue struct {
	Value     string `json:"value"`
	Inherited bool   `json:"inherited"`
}

// EffectiveLabels is a component's labels and external IDs with the document
// root's values applied. Both maps are always non-nil.
type EffectiveLabels struct {
	Labels      map[string]EffectiveValue `json:"labels"`
	ExternalIDs map[string]EffectiveValue `json:"externalIds"`
}

// ResolveEffectiveLabels applies the root's values to one component: a root
// value applies unless the component has its own value for the same key. The
// inputs are not modified; the result shares no map with them.
func ResolveEffectiveLabels(root, component LabelSet) EffectiveLabels {
	return EffectiveLabels{
		Labels:      resolveEffectiveMap(root.Labels, component.Labels),
		ExternalIDs: resolveEffectiveMap(root.ExternalIDs, component.ExternalIDs),
	}
}

func resolveEffectiveMap(root, own map[string]string) map[string]EffectiveValue {
	out := make(map[string]EffectiveValue, len(root)+len(own))
	for k, v := range root {
		out[k] = EffectiveValue{Value: v, Inherited: true}
	}
	for k, v := range own {
		out[k] = EffectiveValue{Value: v}
	}
	return out
}

// ResultsEffectiveLabels returns the effective labels and external IDs of each
// component of a results document, in component order.
func ResultsEffectiveLabels(doc *hdf.HDFResults) []EffectiveLabels {
	if doc == nil {
		return []EffectiveLabels{}
	}
	return componentsEffectiveLabels(LabelSet{Labels: doc.Labels, ExternalIDs: doc.ExternalIDS}, doc.Components)
}

// SystemEffectiveLabels returns the effective labels and external IDs of each
// component of a system document, in component order.
func SystemEffectiveLabels(doc *hdf.HDFSystem) []EffectiveLabels {
	if doc == nil {
		return []EffectiveLabels{}
	}
	return componentsEffectiveLabels(LabelSet{Labels: doc.Labels, ExternalIDs: doc.ExternalIDS}, doc.Components)
}

func componentsEffectiveLabels(root LabelSet, components []hdf.Component) []EffectiveLabels {
	out := make([]EffectiveLabels, len(components))
	for i, c := range components {
		out[i] = ResolveEffectiveLabels(root, LabelSet{Labels: c.Labels, ExternalIDs: c.ExternalIDS})
	}
	return out
}
