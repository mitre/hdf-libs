// Package exportmap holds the generic, source-tool-agnostic mapping helpers
// shared by the HDF export converters (hdf-to-ecs, hdf-to-splunk, ...).
//
// The export converters deliberately operate on generically-parsed JSON
// (map[string]interface{}) rather than typed hdf structs, so their output can
// be held byte-identical with the TypeScript implementations. This package
// centralizes the generic accessors, the status roll-up, the requirement/
// document field extraction, and the canonical (key-sorted, HTML-unescaped)
// line encoder — everything common to more than one exporter. Target-specific
// event shaping (ECS field names, CIM field names, envelopes) stays in each
// converter.
package exportmap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// --- generic JSON access ---

// AsMap returns v as a JSON object, or (nil,false).
func AsMap(v interface{}) (map[string]interface{}, bool) {
	m, ok := v.(map[string]interface{})
	return m, ok
}

// AsSlice returns v as a JSON array, or (nil,false).
func AsSlice(v interface{}) ([]interface{}, bool) {
	s, ok := v.([]interface{})
	return s, ok
}

// GetStr returns m[key] as a string, or "" when absent/non-string/nil map.
func GetStr(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

// SetIf sets m[key]=val only when val is non-empty.
func SetIf(m map[string]interface{}, key, val string) {
	if val != "" {
		m[key] = val
	}
}

// StringSlice coerces a string or []string-ish value into []string.
func StringSlice(v interface{}) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []interface{}:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// --- status roll-up ---

// WorstOfResults returns the most-significant status across a requirement's
// results[] (lossless — does not consult effectiveStatus), using the canonical
// worst-wins ordering from hdf-utilities. Empty results yield "notReviewed".
func WorstOfResults(req map[string]interface{}) string {
	return hdfutil.WorstStatus(resultStatuses(req))
}

// IsFailing reports whether an HDF Result_Status is a failing verdict. Only
// "failed" fails; "error" is indeterminate (not a compliance failure) and every
// other value is non-failing. This is the single definition of "failing" shared
// by the suppression axis and the per-exporter outcome maps.
func IsFailing(status string) bool { return status == "failed" }

// Status carries the resolved status context for one requirement.
type Status struct {
	Raw        string // worstOf(results[].status) — the RAW verdict
	Rollup     string // canonical effective status (ladder: override → worst-wins roll-up)
	Overridden bool   // statusOverride records present
	// Suppressed is the acceptance axis, orthogonal to the raw verdict: the raw
	// result is failing but an override drove the effective status non-failing
	// (waiver / falsePositive / attestation). A riskAdjustment / operational-
	// requirement / poam that leaves effectiveStatus failing is NOT suppressed —
	// it stays actionable, only its impact is re-scored. This is why suppression
	// is keyed on the effective STATUS, not on "any override present".
	Suppressed bool
}

// StatusOf resolves the status context for a requirement via the canonical
// effective-status ladder — the stored effectiveStatus field is never read
// (see status-determination.md; the field is an output cache).
func StatusOf(req map[string]interface{}) Status {
	raw := WorstOfResults(req)
	overrides, _ := AsSlice(req["statusOverrides"])

	// The ladder ignores impact; it is carried only by the shared input shape.
	impact, _ := req["impact"].(float64)

	overrideIns := overrideInputs(overrides)
	rollup := hdfutil.ComputeEffectiveStatus(hdfutil.EffectiveStatusInput{
		Impact:         impact,
		ResultStatuses: resultStatuses(req),
		Overrides:      overrideIns,
	}, time.Time{})

	// Suppression is the ACCEPTANCE axis: a governing override drove a failing
	// raw verdict non-failing. A notApplicable result reaching the roll-up also
	// yields a non-failing status, but that is a scope claim, not an acceptance
	// decision — so suppression additionally requires a governing override.
	governed := hdfutil.GoverningStatusOverride(overrideIns, time.Time{}) != nil

	return Status{
		Raw:        raw,
		Rollup:     rollup,
		Overridden: len(overrides) > 0,
		Suppressed: governed && IsFailing(raw) && !IsFailing(rollup),
	}
}

// overrideInputs maps raw statusOverride objects onto the canonical helper's
// neutral shape, parsing timestamps with the repo's canonical parser.
func overrideInputs(overrides []interface{}) []hdfutil.StatusOverrideInput {
	inputs := make([]hdfutil.StatusOverrideInput, 0, len(overrides))
	for _, oRaw := range overrides {
		o, ok := AsMap(oRaw)
		if !ok {
			continue
		}
		inputs = append(inputs, hdfutil.StatusOverrideInput{
			Status:    GetStr(o, "status"),
			AppliedAt: hdfutil.ParseTimestamp(GetStr(o, "appliedAt")),
			ExpiresAt: hdfutil.ParseTimestamp(GetStr(o, "expiresAt")),
		})
	}
	return inputs
}

// resultStatuses lists results[].status losslessly for the canonical roll-up.
func resultStatuses(req map[string]interface{}) []string {
	results, _ := AsSlice(req["results"])
	statuses := make([]string, 0, len(results))
	for _, rRaw := range results {
		if r, ok := AsMap(rRaw); ok {
			statuses = append(statuses, GetStr(r, "status"))
		}
	}
	return statuses
}

// --- document / requirement field extraction ---

// FirstComponent returns doc.components[0] as a map, or nil.
func FirstComponent(doc map[string]interface{}) map[string]interface{} {
	comps, ok := AsSlice(doc["components"])
	if !ok || len(comps) == 0 {
		return nil
	}
	c, _ := AsMap(comps[0])
	return c
}

// FirstResultStartTime returns results[0].startTime, or fallback.
func FirstResultStartTime(req map[string]interface{}, fallback string) string {
	results, _ := AsSlice(req["results"])
	if len(results) > 0 {
		if r, ok := AsMap(results[0]); ok {
			if st := GetStr(r, "startTime"); st != "" {
				return st
			}
		}
	}
	return fallback
}

// DefaultDescription returns the "default"-labeled description data, or "".
func DefaultDescription(req map[string]interface{}) string {
	descs, _ := AsSlice(req["descriptions"])
	for _, dRaw := range descs {
		if d, ok := AsMap(dRaw); ok && GetStr(d, "label") == "default" {
			return GetStr(d, "data")
		}
	}
	return ""
}

// FirstRefURL returns the first refs[].url, or "".
func FirstRefURL(req map[string]interface{}) string {
	refs, _ := AsSlice(req["refs"])
	for _, rRaw := range refs {
		if r, ok := AsMap(rRaw); ok {
			if url := GetStr(r, "url"); url != "" {
				return url
			}
		}
	}
	return ""
}

// EventID builds a deterministic id: component | baseline | control.
func EventID(component map[string]interface{}, baselineName, controlID string) string {
	comp := ""
	if component != nil {
		comp = GetStr(component, "componentId")
		if comp == "" {
			comp = GetStr(component, "name")
		}
	}
	return strings.Join([]string{comp, baselineName, controlID}, "|")
}

// --- legacy hdf.* projection ---

// BuildHDFBlock builds the hdf.* block from a raw verdict and the two flags.
//
// Deprecated: use BuildHDFBlockFromStatus with the Status from StatusOf, which keeps
// the raw verdict and the effective rollup from being swapped.
func BuildHDFBlock(req, baseline map[string]interface{}, status string, overridden, suppressed bool, generator, tool map[string]interface{}, converterVersion string) map[string]interface{} {
	return BuildHDFBlockFromStatus(req, baseline, Status{Raw: status, Overridden: overridden, Suppressed: suppressed}, generator, tool, converterVersion)
}

// BuildHDFBlockFromStatus builds the lossless hdf.* namespace shared by the export
// converters: promoted snake_case scalars plus the full requirement sub-objects
// preserved verbatim. status.Raw is the lossless results verdict and
// status.Suppressed the acceptance axis; status.Rollup is not read, because the
// effective rollup does not replace the raw verdict.
func BuildHDFBlockFromStatus(req, baseline map[string]interface{}, status Status, generator, tool map[string]interface{}, converterVersion string) map[string]interface{} {
	hdf := map[string]interface{}{
		"status":           status.Raw,
		"overridden":       status.Overridden,
		"suppressed":       status.Suppressed,
		"exporter_version": converterVersion,
	}
	SetIf(hdf, "control_id", GetStr(req, "id"))
	SetIf(hdf, "baseline", GetStr(baseline, "name"))
	if v, ok := req["effectiveStatus"]; ok {
		hdf["effective_status"] = v
	}
	if v, ok := req["effectiveImpact"]; ok {
		hdf["effective_impact"] = v
	}
	if v, ok := req["impact"]; ok {
		hdf["impact"] = v
	}
	if v, ok := req["severity"]; ok {
		hdf["severity"] = v
	}
	if v, ok := req["disposition"]; ok {
		hdf["disposition"] = v
	}
	tags, _ := AsMap(req["tags"])
	if nist := tags["nist"]; nist != nil {
		hdf["nist"] = nist
	}
	if cci := tags["cci"]; cci != nil {
		hdf["cci"] = cci
	}
	passthrough := map[string]string{
		"tags":               "tags",
		"cvss":               "cvss",
		"cwe":                "cwe",
		"epss":               "epss",
		"kev":                "kev",
		"affectedPackages":   "affected_packages",
		"descriptions":       "descriptions",
		"results":            "results",
		"statusOverrides":    "status_overrides",
		"poams":              "poams",
		"code":               "code",
		"refs":               "refs",
		"evidence":           "evidence",
		"effectiveChecksum":  "effective_checksum",
		"controlType":        "control_type",
		"verificationMethod": "verification_method",
		"applicability":      "applicability",
		"externalReferences": "external_references",
	}
	for src, dst := range passthrough {
		if v, ok := req[src]; ok {
			hdf[dst] = v
		}
	}
	if generator != nil {
		hdf["generator"] = generator
	}
	if tool != nil {
		hdf["tool"] = tool
	}
	return hdf
}

// baselineMetadata maps the declared baseline fields the exporters carry to
// their hdf.* keys. Integrity is where a profile's hash lives (an InSpec sha256
// lands in integrity.checksum), so it goes whole, algorithm and signature with it.
var baselineMetadata = [...]struct{ src, dst string }{
	{"title", "baseline_title"},
	{"version", "baseline_version"},
	{"integrity", "baseline_integrity"},
}

// AddBaselineMetadata copies the baseline's declared metadata into an hdf.*
// block, verbatim, adding only the keys the baseline carries.
func AddBaselineMetadata(hdf, baseline map[string]interface{}) {
	for _, f := range baselineMetadata {
		if v, ok := baseline[f.src]; ok {
			hdf[f.dst] = v
		}
	}
}

// --- canonical line encoding ---

// EncodeLine returns v as compact JSON with HTML escaping disabled and a
// trailing newline (matching a json.Encoder), so exporters can concatenate
// per-event lines into byte-identical NDJSON with the TypeScript side. Go's
// encoding/json already sorts object keys.
func EncodeLine(v interface{}) ([]byte, error) {
	return encode(v, "")
}

// EncodeDocument returns v as two-space-indented JSON, otherwise identical to
// EncodeLine: HTML escaping disabled, negative zero normalized, object keys
// sorted, trailing newline. For an exporter whose output is one JSON DOCUMENT
// rather than a stream of events, where a single-line file is needlessly hostile
// to a human reader.
func EncodeDocument(v interface{}) ([]byte, error) {
	return encode(v, "  ")
}

func encode(v interface{}, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(normalizeNegativeZero(v, 0)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// maxNormalizeDepth mirrors the threshold encoding/json itself uses before it
// starts looking for reference cycles. Past it this walk stops descending and
// hands the rest of the tree to the encoder, which reports a cycle as an error.
// Without the cap a cyclic map — legal to construct, and something the encoder
// used to reject cleanly — would recurse until the stack overflowed, turning a
// returned error into a crash. Real HDF events nest around ten deep.
const maxNormalizeDepth = 1000

// normalizeNegativeZero rewrites IEEE negative zero to positive zero anywhere in
// the tree, because Go's encoder keeps the sign where JSON.stringify drops it.
// The hashing path (hdfutil.CanonicalJSON) deliberately KEEPS the sign, since a
// checksum must reflect the bytes it was handed — do not unify the two.
// Rebuilds containers rather than editing in place, so this never mutates its
// caller's map.
func normalizeNegativeZero(v interface{}, depth int) interface{} {
	if depth > maxNormalizeDepth {
		return v
	}
	switch t := v.(type) {
	case float64:
		if t == 0 {
			return 0.0 // drops the sign bit on -0 and leaves +0 untouched
		}
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			out[k] = normalizeNegativeZero(val, depth+1)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, val := range t {
			out[i] = normalizeNegativeZero(val, depth+1)
		}
		return out
	}
	return v
}

// FloatToken renders a float as a JSON number that always bears a decimal point,
// so a whole-number value serializes as `10.0` rather than the integer `10`.
// Some consumers type-check strictly (OCSF's `float_t` rejects an integer-shaped
// token); json.Number marshals verbatim, keeping this byte-identical with the
// TypeScript RawNumber. strconv 'f' renders positionally at every magnitude,
// which is the contract: an exponent token carries no decimal point at all. The
// TypeScript peer matches by going through formatJsonNumber, not String().
func FloatToken(f float64) json.Number {
	if f == 0 {
		return "0.0" // matches -0 too, which strconv would otherwise render "-0.0"
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.ContainsAny(s, ".eE") {
		s += ".0"
	}
	return json.Number(s)
}

// --- shared export driver ---

// EventBuilder maps one requirement (with its baseline and doc-level context) to
// one output object. The doc-level context (docTimestamp/tool/generator/
// component) is supplied by the driver; per-exporter constants (e.g. the
// converter version) are captured by the closure the exporter passes in. This
// keeps the driver target-agnostic — a new exporter only writes a builder.
type EventBuilder func(req, baseline map[string]interface{}, docTimestamp string, tool, generator, component map[string]interface{}) map[string]interface{}

// Export is the shared entry-point driver for the HDF→SIEM exporters. It runs
// the identical prologue every exporter needs — empty guard, JSON-size
// validation, parse, baselines extraction, doc-level context — then fans out one
// output object per requirement via build and concatenates the canonical NDJSON
// lines (byte-identical with the TypeScript side via EncodeLine). converterName
// prefixes every error and drives ValidateJSONSize's limit lookup.
func Export(input []byte, converterName string, build EventBuilder) ([]byte, error) {
	doc, baselines, err := shared.RequireHDFResults(input, converterName)
	if err != nil {
		return nil, err
	}

	docTimestamp := GetStr(doc, "timestamp")
	tool, _ := AsMap(doc["tool"])
	generator, _ := AsMap(doc["generator"])
	component := FirstComponent(doc)

	var buf bytes.Buffer
	for _, bRaw := range baselines {
		baseline, ok := AsMap(bRaw)
		if !ok {
			continue
		}
		reqs, _ := AsSlice(baseline["requirements"])
		for _, rRaw := range reqs {
			req, ok := AsMap(rRaw)
			if !ok {
				continue
			}
			line, err := EncodeLine(build(req, baseline, docTimestamp, tool, generator, component))
			if err != nil {
				return nil, fmt.Errorf("%s: encode: %w", converterName, err)
			}
			buf.Write(line)
		}
	}
	return buf.Bytes(), nil
}

// FirstCVE returns the first cvss[].source that looks like a CVE id
// (case-insensitive "CVE-" prefix), or "". Shared by the exporters that key a
// vulnerability identity off the CVE (splunk, ocsf).
func FirstCVE(cvssList []interface{}) string {
	for _, c := range cvssList {
		if m, ok := AsMap(c); ok {
			src := GetStr(m, "source")
			if len(src) >= 4 && strings.EqualFold(src[:4], "CVE-") {
				return src
			}
		}
	}
	return ""
}

// EpochSeconds parses an HDF RFC3339 timestamp into integer epoch seconds via
// the canonical parser, returning (0,false) when empty/unparseable. Splunk HEC
// stamps `time` in epoch seconds.
func EpochSeconds(s string) (int64, bool) {
	t := hdfutil.ParseTimestamp(s)
	if t.IsZero() {
		return 0, false
	}
	return t.Unix(), true
}

// EpochMillis parses an HDF RFC3339 timestamp into integer epoch milliseconds
// via the canonical parser, returning (0,false) when empty/unparseable. OCSF's
// `time` is epoch millis. Integer epoch keeps Go and TypeScript byte-identical.
func EpochMillis(s string) (int64, bool) {
	t := hdfutil.ParseTimestamp(s)
	if t.IsZero() {
		return 0, false
	}
	return t.UnixMilli(), true
}

// GoverningOverrideIndex returns the index of the override that governs a
// requirement — the most recently applied non-expired one — or -1 when none
// does. The map-shaped twin of shared.GoverningOverrideIndex, for the exporters
// that work on generically-parsed JSON. A zero ref means now.
//
// Resolution is by appliedAt, never by array position. The schema's description
// says the most recent override "should be first in array", but nothing sorts
// and this repo's own writers append, so on a document amended twice the newest
// override is LAST and overrides[0] is the oldest.
//
// An entry that is not an object, or whose appliedAt will not parse, sorts
// earliest rather than failing the export: a malformed override should not be
// able to take a whole document's conversion down, and it must not govern.
func GoverningOverrideIndex(overrides []interface{}, ref time.Time) int {
	inputs := make([]hdfutil.StatusOverrideInput, len(overrides))
	for i, raw := range overrides {
		m, ok := AsMap(raw)
		if !ok {
			continue
		}
		inputs[i] = hdfutil.StatusOverrideInput{
			Status:    GetStr(m, "status"),
			AppliedAt: parseOverrideTime(m, "appliedAt"),
			ExpiresAt: parseOverrideTime(m, "expiresAt"),
		}
	}
	anyOverride := func(i int) bool { _, ok := AsMap(overrides[i]); return ok }
	return hdfutil.GoverningOverrideIndex(inputs, anyOverride, ref)
}

// GoverningOverride returns the override map that governs a requirement, or
// (nil,false) when none does.
func GoverningOverride(overrides []interface{}, ref time.Time) (map[string]interface{}, bool) {
	if i := GoverningOverrideIndex(overrides, ref); i >= 0 {
		return AsMap(overrides[i])
	}
	return nil, false
}

// parseOverrideTime reads an RFC3339 timestamp from an override map, yielding
// the zero time when absent or unparseable — which the governing rule treats as
// "sorts earliest" for appliedAt and "never expires" for expiresAt.
func parseOverrideTime(m map[string]interface{}, key string) time.Time {
	s := GetStr(m, key)
	if s == "" {
		return time.Time{}
	}
	return hdfutil.ParseTimestamp(s)
}

// Disposition is the type of the override that governs a requirement, or "" when
// none does — the map-shaped twin of shared.RequirementDisposition, including its
// no-overrides fallback to the stored field. A zero ref means now.
func Disposition(req map[string]interface{}, ref time.Time) string {
	overrides, _ := AsSlice(req["statusOverrides"])
	if gov, ok := GoverningOverride(overrides, ref); ok {
		return GetStr(gov, "type")
	}
	if len(overrides) == 0 {
		return GetStr(req, "disposition")
	}
	return ""
}

// --- rawSourceRecord carriage ---

// RecordLayout selects how a rawSourceRecord's JSON content is laid out.
type RecordLayout int

const (
	// RecordCompact is EncodeLine's single-line form.
	RecordCompact RecordLayout = iota
	// RecordIndented is EncodeDocument's two-space-indented form.
	RecordIndented
)

// BuildJSONRawSourceRecord carries a source tool's JSON record on an HDF result: the
// bytes are decoded with UseNumber, so every number token survives as written, then
// re-encoded canonically (keys sorted, < > & raw, U+2028/U+2029 escaped) so the
// TypeScript peer, buildJsonRawSourceRecord, is byte-identical. Returns nil when
// there is nothing to carry or the bytes do not decode.
func BuildJSONRawSourceRecord(raw json.RawMessage, pointer string, layout RecordLayout) *hdf.RawSourceRecord {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var untyped interface{}
	if err := dec.Decode(&untyped); err != nil {
		return nil
	}
	return BuildJSONRawSourceRecordFromValue(untyped, pointer, layout)
}

// BuildJSONRawSourceRecordFromValue is BuildJSONRawSourceRecord for a value already
// in hand, encoded as it stands: a struct keeps its declaration order. Returns nil
// when v does not encode.
func BuildJSONRawSourceRecordFromValue(v interface{}, pointer string, layout RecordLayout) *hdf.RawSourceRecord {
	encode := EncodeLine
	if layout == RecordIndented {
		encode = EncodeDocument
	}
	encoded, err := encode(v)
	if err != nil {
		return nil
	}
	return &hdf.RawSourceRecord{
		Content:   string(bytes.TrimRight(encoded, "\n")),
		Encoding:  hdf.UTF8,
		MediaType: "application/json",
		Pointer:   &pointer,
	}
}

// ImpactOverrideInForce is the impact the governing impact override sets now,
// and whether one governs: the most recently applied non-expired override that
// carries an impact (hdfutil.GoverningImpactOverrideIndex).
func ImpactOverrideInForce(req map[string]interface{}) (float64, bool) {
	overrides, _ := AsSlice(req["statusOverrides"])
	inputs := make([]hdfutil.StatusOverrideInput, 0, len(overrides))
	for _, oRaw := range overrides {
		o, _ := AsMap(oRaw)
		in := hdfutil.StatusOverrideInput{
			Status:    GetStr(o, "status"),
			AppliedAt: hdfutil.ParseTimestamp(GetStr(o, "appliedAt")),
			ExpiresAt: hdfutil.ParseTimestamp(GetStr(o, "expiresAt")),
		}
		if override, ok := AsMap(o["impact"]); ok {
			if value, ok := override["value"].(float64); ok {
				in.Impact = &value
			}
		}
		inputs = append(inputs, in)
	}
	if i := hdfutil.GoverningImpactOverrideIndex(inputs, time.Time{}); i >= 0 {
		return *inputs[i].Impact, true
	}
	return 0, false
}
