package exportmap

// RegionTag is the requirement tag carrying source-region precision
// (startColumn/endLine/endColumn/offsets/snippet). HDF's Source_Location is
// {ref, line} and closed, so the rest of a region lives in this documented tag
// convention rather than in a schema field.
const RegionTag = "sarif-region"

// regionIntFields are the region members HDF can carry through RegionTag. They
// are integers; a carried value that is not a whole number is dropped rather
// than coerced.
var regionIntFields = []string{
	"startLine", "startColumn", "endLine", "endColumn",
	"charOffset", "charLength", "byteOffset", "byteLength",
}

// ResultLocation is where the result at ordinal was found: its source, shaped
// like a Source_Location ({ref, line}), and its region. The result's own
// sourceLocation wins, then a location carried per result (the sarif-results
// tag), then the requirement's sourceLocation: a rule with ten findings in ten
// places would otherwise report all ten at the first.
func ResultLocation(req map[string]interface{}, ordinal int) (source, region map[string]interface{}) {
	if own := ownSourceLocation(req, ordinal); own != nil {
		// The requirement's region tag positions the requirement's place, not this one.
		tags, _ := AsMap(req["tags"])
		carried, _ := AsMap(tags[RegionTag])
		region = map[string]interface{}{}
		if v, ok := wholeNumber(own["line"]); ok {
			region["startLine"] = v
		}
		SetIf(region, "sourceLanguage", GetStr(carried, "sourceLanguage"))
		return own, region
	}
	source, _ = AsMap(req["sourceLocation"])
	perRegion := map[string]interface{}{}
	if per := CarriedResultLocation(req, ordinal); len(per) > 0 {
		source = per
		perRegion, _ = AsMap(per["region"])
	}
	return source, resultRegion(req, source, perRegion)
}

// HasOwnLocation reports whether the result at ordinal carries a location of its
// own, its sourceLocation or a sarif-results entry, rather than its requirement's.
func HasOwnLocation(req map[string]interface{}, ordinal int) bool {
	return ownSourceLocation(req, ordinal) != nil || len(CarriedResultLocation(req, ordinal)) > 0
}

// ownSourceLocation is the result's own non-empty sourceLocation, or nil.
func ownSourceLocation(req map[string]interface{}, ordinal int) map[string]interface{} {
	results, ok := AsSlice(req["results"])
	if !ok || ordinal < 0 || ordinal >= len(results) {
		return nil
	}
	result, _ := AsMap(results[ordinal])
	own, ok := AsMap(result["sourceLocation"])
	if !ok || len(own) == 0 {
		return nil
	}
	return own
}

// resultRegion assembles a region, in precedence order: the per-result carried
// region, then the requirement-level RegionTag, then sourceLocation.line for
// startLine. The per-result region is most specific — it is the one the tool
// reported for THIS finding — so it wins.
func resultRegion(req, source, perResult map[string]interface{}) map[string]interface{} {
	tags, _ := AsMap(req["tags"])
	carried, _ := AsMap(tags[RegionTag])

	region := map[string]interface{}{}
	for _, field := range regionIntFields {
		if v, ok := wholeNumber(perResult[field]); ok {
			region[field] = v
			continue
		}
		if v, ok := wholeNumber(carried[field]); ok {
			region[field] = v
		}
	}
	if _, ok := region["startLine"]; !ok {
		if v, ok := wholeNumber(source["line"]); ok {
			region["startLine"] = v
		}
	}
	SetIf(region, "sourceLanguage", GetStr(carried, "sourceLanguage"))
	// Per-result snippet first, then the requirement-level region tag.
	for _, src := range []map[string]interface{}{perResult, carried} {
		snippet, ok := AsMap(src["snippet"])
		if !ok {
			continue
		}
		if text := GetStr(snippet, "text"); text != "" {
			region["snippet"] = map[string]interface{}{"text": text}
			break
		}
	}
	return region
}

// wholeNumber reports a JSON number that is a positive whole value, which is
// what every region position is. A fractional or non-positive value is not a
// line or column, so it is dropped rather than truncated into a wrong one.
func wholeNumber(v interface{}) (float64, bool) {
	f, ok := v.(float64)
	if !ok || f <= 0 || f != float64(int64(f)) {
		return 0, false
	}
	return f, true
}

// CarriedResultLocation reads the location sarif-to-hdf carried for the result
// at this ordinal, shaped like a Source_Location so it drops straight into the
// requirement-level path: {ref, region}. Returns nil when nothing was carried.
func CarriedResultLocation(req map[string]interface{}, ordinal int) map[string]interface{} {
	tags, ok := AsMap(req["tags"])
	if !ok {
		return nil
	}
	entries, ok := AsSlice(tags["sarif-results"])
	if !ok || ordinal < 0 || ordinal >= len(entries) {
		return nil
	}
	entry, ok := AsMap(entries[ordinal])
	if !ok {
		return nil
	}
	loc, ok := AsMap(entry["location"])
	if !ok || len(loc) == 0 {
		return nil
	}
	return loc
}
