package hdfparsers

import hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"

// Legacy exec-json reaches HDF v3 by two routes — the legacyhdf-to-hdf converter
// and hdf-diff's normalizer — which must agree on the shape, so the element
// mappings they share live here. Collection policy stays with each caller:
// whether an empty result is an empty slice or absent is its output contract.

// LegacyRefUnion maps a legacy ref value onto the schema's string-or-objects
// union. An empty string and an empty array both carry nothing, so they are
// absence rather than a value.
func LegacyRefUnion(raw any) *hdf.Ref {
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil
		}
		s := v
		return &hdf.Ref{String: &s}
	case []any:
		maps := make([]map[string]any, 0, len(v))
		for _, e := range v {
			if m, ok := e.(map[string]any); ok {
				maps = append(maps, m)
			}
		}
		if len(maps) == 0 {
			return nil
		}
		return &hdf.Ref{AnythingMapArray: maps}
	}
	return nil
}

// LegacyReference maps one legacy refs[] element onto a v3 Reference. An element
// is either a bare string or an object carrying ref, url or uri. One that
// carries none of them is nil, so a caller drops it rather than emitting an
// empty object.
func LegacyReference(raw any) *hdf.Reference {
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil
		}
		s := v
		return &hdf.Reference{Ref: &hdf.Ref{String: &s}}
	case map[string]any:
		ref := &hdf.Reference{}
		has := false
		if r := LegacyRefUnion(v["ref"]); r != nil {
			ref.Ref = r
			has = true
		}
		if u, ok := v["url"].(string); ok && u != "" {
			ref.URL = &u
			has = true
		}
		if u, ok := v["uri"].(string); ok && u != "" {
			ref.URI = &u
			has = true
		}
		if !has {
			return nil
		}
		return ref
	}
	return nil
}

// LegacySupportedPlatform maps one legacy supports[] element. InSpec writes these
// keys hyphenated; reading them camelCase silently drops every key but platform.
// The bool reports whether the element carried anything at all.
func LegacySupportedPlatform(s map[string]any) (hdf.SupportedPlatform, bool) {
	var sp hdf.SupportedPlatform
	has := false
	set := func(key string, field **string) {
		if v, ok := s[key].(string); ok && v != "" {
			value := v
			*field = &value
			has = true
		}
	}
	set("platform", &sp.Platform)
	set("platform-family", &sp.PlatformFamily)
	set("platform-name", &sp.PlatformName)
	set("release", &sp.Release)
	return sp, has
}

// LegacyStatusMessage resolves legacy's two overlapping explanations into the one
// slot HDF declares. status_message wins when it carries text; skip_message folds
// into the slot rather than being dropped, because the declared slot means the
// same thing.
func LegacyStatusMessage(statusMessage, skipMessage *string) *string {
	if (statusMessage == nil || *statusMessage == "") && skipMessage != nil {
		return skipMessage
	}
	return statusMessage
}
