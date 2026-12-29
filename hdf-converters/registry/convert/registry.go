// Package convert is the importable, cobra/console-free converter registry for
// the HDF ecosystem. It holds the format-pair map, the Register/Get/List API,
// the wrapper types + register helpers, and self-registers every converter via
// init() in this package. Both the CLI (package cmd) and the MCP
// (hdf-cli/internal/mcp) import it and share one populated registry.
//
// It is a sibling to registry/all (the fingerprint aggregator): both are
// downstream of the converter packages, importing them to trigger init(). It
// must NOT live in package registry itself — converters import that package for
// fingerprints, so a converter-importing registry there would be an import
// cycle.
//
// Keeping this package free of cobra and any console/output dependency is a
// hard requirement: the stdio MCP process imports it, and stray stdout or a
// cobra dependency would corrupt the protocol stream (ADR-0007 §14).
package convert

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

// ErrConverterNotFound is returned when no converter exists for the requested format pair.
var ErrConverterNotFound = errors.New("converter not found")

// version is the generator version stamped into converter output. Adapters
// (the CLI, the MCP) inject it at startup via SetVersion; it defaults to "dev".
// Replaces the former package cmd `version` global the wrappers used to close
// over, so the registry no longer depends on cmd-internal state.
var version = "dev"

// SetVersion sets the generator version the converter wrappers stamp into HDF
// output. Call it once at process startup from each adapter.
func SetVersion(v string) { version = v }

// Converter defines the interface for format converters.
type Converter interface {
	// Convert transforms input bytes to output bytes.
	Convert(input []byte) ([]byte, error)

	// Name returns a human-readable name for this converter (used in help text).
	Name() string
}

// IncompleteOutput is an error a converter returns together with output that is
// still to be written: valid, but missing what the error describes, so the
// command writes it and then fails.
type IncompleteOutput interface {
	error
	IncompleteOutput() bool
}

// conversionResult names the converter in a failure, and passes output that comes
// with an IncompleteOutput error through with it.
func conversionResult(converterName string, out []byte, err error) ([]byte, error) {
	if err == nil {
		return out, nil
	}
	var incomplete IncompleteOutput
	if errors.As(err, &incomplete) && out != nil {
		return out, err
	}
	return nil, fmt.Errorf("%s conversion failed: %w", converterName, err)
}

// VersionedConverter is an optional interface for converters that support
// multiple input format versions (e.g. legacy HDF 2 vs 3). Single-version
// converters need not implement this — they are unaffected.
type VersionedConverter interface {
	Converter
	// SetInputVersion sets the version of the input format to use for conversion.
	// An empty string means "use the latest supported version" (default behavior).
	SetInputVersion(version string)
	// SupportedVersions returns the list of supported input versions, latest first.
	SupportedVersions() []string
}

// OutputVersionSetter is an optional interface for converters that support
// setting the output schema version, from --to <format>@<version>. It is called
// for every conversion, an empty version meaning the converter's default,
// because the registry holds one instance and a choice must not carry over.
type OutputVersionSetter interface {
	SetOutputVersion(version string)
}

// BaselineSetter is an optional interface for converters that can export one
// baseline of a document (--baseline). An empty name selects every baseline.
// Like OutputVersionSetter it is called for every conversion.
type BaselineSetter interface {
	SetBaseline(name string)
}

// HDFDetailsSetter is an optional interface for the GitLab report exporters,
// which write each requirement into details["hdf"] only when asked
// (--gitlab-hdf-details, ADR-0027 §5). Like BaselineSetter it is called for
// every conversion.
type HDFDetailsSetter interface {
	SetHDFDetails(on bool)
}

// ProjectRootSetter is an optional interface for the GitLab SAST, Code Quality
// and Dependency Scanning exporters, which write an absolute path relative to
// the project root (--project-root, ADR-0027 §2). Like BaselineSetter it is
// called for every conversion.
type ProjectRootSetter interface {
	SetProjectRoot(root string)
}

// TrustReportOverridesSetter is an optional interface for the GitLab report
// reader, which drops the overrides a requirement carried in details["hdf"]
// brings unless trusted (--trust-report-overrides, ADR-0027 §5). It is called
// for every conversion.
type TrustReportOverridesSetter interface {
	SetTrustReportOverrides(on bool)
}

// ReportTypeSetter is an optional interface for converters whose output comes
// at selectable levels of detail (the HTML report). It returns an error for a
// level the converter does not offer; an empty value selects its default.
type ReportTypeSetter interface {
	SetReportType(reportType string) error
}

// NamedInput is one input to a converter that combines several; Name is how the
// output refers to it, usually the file name.
type NamedInput struct {
	Name string
	Data []byte
}

// MultiInputConverter is an optional interface for converters that can combine
// several inputs into one output (the aggregated HTML report). Inputs are HDF
// documents of the type Convert takes, in the order the output should list them.
type MultiInputConverter interface {
	ConvertMany(inputs []NamedInput) ([]byte, error)
}

// EmptyInputAccepting is an optional interface a converter implements when empty
// input is a valid signal rather than an error — e.g. exit-code-first scanners
// (TruffleHog) that emit no report on a clean run. The convert command consults
// it before applying the standard "no input provided" guard. This is
// deliberately format-agnostic: any converter can opt in, and the CLI hardcodes
// no format name. Empty input carries no bytes to fingerprint, so it is only
// honored alongside an explicit --from.
type EmptyInputAccepting interface {
	AcceptsEmptyInput() bool
}

// RequirementRollingUp is an optional interface reporting whether a converter
// rolls its output up to one requirement per id within a baseline (ADR-0017 §6),
// so the instance that was a second requirement becomes a result. Declared at
// registration alongside the count declarations, never as a user-facing flag:
// grouping is the converter's statement about its own emission unit, exactly as
// the fidelity count is.
type RequirementRollingUp interface {
	RollsUpRequirements() bool
}

// converterOptions collects optional behaviors set at registration time.
type converterOptions struct {
	acceptsEmpty  bool
	rollsUp       bool
	expect        ExpectedCountFn
	expectResults ExpectedCountFn
}

// ConverterOption customizes a converter registration.
type ConverterOption func(*converterOptions)

// WithEmptyInputOK marks a converter as accepting empty input as a valid
// zero-findings signal (see EmptyInputAccepting). Pass it to the register*
// helpers for converters of exit-code-first tools.
func WithEmptyInputOK() ConverterOption {
	return func(o *converterOptions) { o.acceptsEmpty = true }
}

// WithRequirementRollUp marks a converter as emitting one requirement per id
// within a baseline, with each instance carried as a result (see
// RequirementRollingUp). It requires WithExpectedResultCount: without it the
// converter would have no under-extraction guard, because roll-up is exactly
// what stops the requirement count tracking the findings.
func WithRequirementRollUp() ConverterOption {
	return func(o *converterOptions) { o.rollsUp = true }
}

// applyConverterOptions folds a set of options into a converterOptions value. It
// refuses a roll-up declaration that is not backed by a result count — the pair
// cannot be allowed to drift apart, or the guard silently weakens — the same way
// registry.go refuses a duplicate fingerprint: loudly, at registration.
func applyConverterOptions(opts []ConverterOption) converterOptions {
	var o converterOptions
	for _, opt := range opts {
		opt(&o)
	}
	if o.rollsUp && o.expectResults == nil {
		panic("convert: WithRequirementRollUp requires WithExpectedResultCount — roll-up moves the raw-finding count from requirements to results, so a rolled-up converter without a result-count declaration has no under-extraction guard (ADR-0017 §6)")
	}
	return o
}

// FormatPair represents a source-to-destination format conversion.
type FormatPair struct {
	Source string
	Dest   string
}

// String returns a human-readable representation of the format pair.
func (fp FormatPair) String() string {
	return fmt.Sprintf("%s -> %s", fp.Source, fp.Dest)
}

// converterRegistry holds all registered converters.
var converterRegistry = make(map[FormatPair]Converter)

// RegisterConverter adds a converter to the registry.
// Format names are normalized (lowercase, trimmed) before registration.
func RegisterConverter(source, dest string, converter Converter) {
	// The roll-up/result-count invariant is enforced here as well as in
	// applyConverterOptions, because this entry point accepts any Converter —
	// a hand-built or re-wrapped one can declare RollsUpRequirements() without
	// ever passing through the option helpers, and would otherwise register
	// with the guard silently absent.
	if r, rolls := converter.(RequirementRollingUp); rolls && r.RollsUpRequirements() {
		if _, counts := converter.(ResultCountExpecter); !counts {
			panic("convert: a converter declaring RollsUpRequirements() must also implement ResultCountExpecter — roll-up moves the raw-finding count from requirements to results, so without a result-count declaration it has no under-extraction guard (ADR-0017 §6)")
		}
	}
	pair := FormatPair{
		Source: normalizeFormat(source),
		Dest:   normalizeFormat(dest),
	}
	converterRegistry[pair] = converter
}

// UnregisterConverter removes a converter registered under the format pair.
// Tests that register doubles use it to leave the registry as they found it.
func UnregisterConverter(source, dest string) {
	delete(converterRegistry, FormatPair{Source: normalizeFormat(source), Dest: normalizeFormat(dest)})
}

// GetConverter retrieves a converter for the given format pair.
// Format names are normalized (lowercase, trimmed) before lookup.
// Returns ErrConverterNotFound if no converter is registered for the pair.
func GetConverter(source, dest string) (Converter, error) {
	pair := FormatPair{
		Source: normalizeFormat(source),
		Dest:   normalizeFormat(dest),
	}
	if conv, ok := converterRegistry[pair]; ok {
		return conv, nil
	}
	return nil, fmt.Errorf("%w: %s to %s", ErrConverterNotFound, source, dest)
}

// ListConverters returns all registered format pairs, sorted. The order is
// stable here rather than in each caller because one of them joins the result
// straight into user-facing error text.
func ListConverters() []FormatPair {
	pairs := make([]FormatPair, 0, len(converterRegistry))
	for pair := range converterRegistry {
		pairs = append(pairs, pair)
	}
	slices.SortFunc(pairs, func(a, b FormatPair) int { return strings.Compare(a.String(), b.String()) })
	return pairs
}

// normalizeFormat canonicalizes format names (lowercase, trimmed).
func normalizeFormat(f string) string {
	return strings.ToLower(strings.TrimSpace(f))
}

// HDFResultsConvertFn is the standard signature for converters that produce HDF Results.
// Most converters in the monorepo share this signature.
type HDFResultsConvertFn func(input []byte, converterVersion string) (*hdf.HDFResults, error)

// HDFBaselineConvertFn is the signature for converters that produce HDF Baseline.
type HDFBaselineConvertFn func(input []byte, converterVersion string) (*hdf.HDFBaseline, error)

// HDFPlanConvertFn is the signature for converters that produce HDF Plan.
type HDFPlanConvertFn func(input []byte, converterVersion string) (*hdf.HDFPlan, error)

// HDFAmendmentsConvertFn is the signature for converters that produce HDF Amendments.
type HDFAmendmentsConvertFn func(input []byte, converterVersion string) (*hdf.HDFAmendments, error)

// RawConvertFn is the signature for converters that handle their own JSON
// serialization (e.g., auto-detect converters where the output type varies).
type RawConvertFn func(input []byte, converterVersion string) ([]byte, error)

// typedConverter wraps a convert function returning a typed HDF document,
// handling JSON serialization and error wrapping. One generic wrapper serves
// every output type — the per-type wrappers it replaces differed only in T,
// which meant four places to get the error wording wrong.
type typedConverter[T any] struct {
	displayName  string
	errPrefix    string
	convertFn    func(input []byte, converterVersion string) (*T, error)
	acceptsEmpty bool
	rollsUp      bool
}

func (c *typedConverter[T]) Name() string {
	return c.displayName
}

// AcceptsEmptyInput reports whether this converter treats empty input as a valid
// zero-findings signal. Implements EmptyInputAccepting.
func (c *typedConverter[T]) AcceptsEmptyInput() bool {
	return c.acceptsEmpty
}

// RollsUpRequirements reports whether this converter emits one requirement per id
// within a baseline. Implements RequirementRollingUp.
func (c *typedConverter[T]) RollsUpRequirements() bool {
	return c.rollsUp
}

func (c *typedConverter[T]) Convert(input []byte) ([]byte, error) {
	result, err := c.convertFn(input, version)
	if err != nil {
		return nil, fmt.Errorf("%s conversion failed: %w", c.errPrefix, err)
	}

	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to serialize HDF output: %w", err)
	}

	return output, nil
}

// newTypedConverter builds the wrapper every register helper below shares.
func newTypedConverter[T any](displayName, errPrefix string, fn func([]byte, string) (*T, error), o converterOptions) *typedConverter[T] {
	return &typedConverter[T]{
		displayName:  displayName,
		errPrefix:    errPrefix,
		convertFn:    fn,
		acceptsEmpty: o.acceptsEmpty,
		rollsUp:      o.rollsUp,
	}
}

// registerHDFConverter registers a standard HDF Results converter under one
// source format name. The dest is always "hdf". Use registerHDFConverterMulti
// for converters that accept multiple source format names (e.g., xccdf + arf).
// Optional ConverterOption values (e.g. WithEmptyInputOK) tune its behavior.
func registerHDFConverter(source, displayName, errPrefix string, fn HDFResultsConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	RegisterConverter(source, "hdf", withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o))
}

// registerHDFConverterMulti registers a standard HDF Results converter under
// multiple source format names, sharing a single converter instance.
// The dest is always "hdf". Optional ConverterOption values tune its behavior.
func registerHDFConverterMulti(sources []string, displayName, errPrefix string, fn HDFResultsConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	c := withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o)
	for _, src := range sources {
		RegisterConverter(src, "hdf", c)
	}
}

// registerHDFBaselineConverter registers an HDF Baseline converter under one
// source format name. The dest is always "hdf". Optional ConverterOption
// values (e.g. WithExpectedRequirementCount) tune its behavior.
func registerHDFBaselineConverter(source, displayName, errPrefix string, fn HDFBaselineConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	RegisterConverter(source, "hdf", withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o))
}

// registerHDFBaselineConverterMulti registers an HDF Baseline converter under
// multiple source format names, sharing a single converter instance.
func registerHDFBaselineConverterMulti(sources []string, displayName, errPrefix string, fn HDFBaselineConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	c := withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o)
	for _, src := range sources {
		RegisterConverter(src, "hdf", c)
	}
}

// registerHDFPlanConverter registers an HDF Plan converter under one source
// format name. The dest is always "hdf". Optional ConverterOption values tune
// its behavior.
func registerHDFPlanConverter(source, displayName, errPrefix string, fn HDFPlanConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	RegisterConverter(source, "hdf", withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o))
}

// registerHDFPlanConverterMulti registers an HDF Plan converter under multiple
// source format names, sharing a single converter instance.
func registerHDFPlanConverterMulti(sources []string, displayName, errPrefix string, fn HDFPlanConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	c := withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o)
	for _, src := range sources {
		RegisterConverter(src, "hdf", c)
	}
}

// registerHDFAmendmentsConverter registers an HDF Amendments converter under
// one source format name. The dest is always "hdf". Optional ConverterOption
// values tune its behavior.
func registerHDFAmendmentsConverter(source, displayName, errPrefix string, fn HDFAmendmentsConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	RegisterConverter(source, "hdf", withExpectation(newTypedConverter(displayName, errPrefix, fn, o), o))
}

// rawConverter wraps a RawConvertFn, handling error wrapping. It stays separate
// from typedConverter because it emits its own bytes rather than a document to
// serialize.
type rawConverter struct {
	displayName  string
	errPrefix    string
	convertFn    RawConvertFn
	acceptsEmpty bool
	rollsUp      bool
}

func (c *rawConverter) Name() string {
	return c.displayName
}

// AcceptsEmptyInput reports whether this converter treats empty input as a valid
// zero-findings signal. Implements EmptyInputAccepting.
func (c *rawConverter) AcceptsEmptyInput() bool {
	return c.acceptsEmpty
}

// RollsUpRequirements reports whether this converter emits one requirement per id
// within a baseline. Implements RequirementRollingUp.
func (c *rawConverter) RollsUpRequirements() bool {
	return c.rollsUp
}

func (c *rawConverter) Convert(input []byte) ([]byte, error) {
	result, err := c.convertFn(input, version)
	if err != nil {
		return nil, fmt.Errorf("%s conversion failed: %w", c.errPrefix, err)
	}
	return result, nil
}

// registerRawConverter registers a raw converter (handles its own JSON
// serialization) under one source format name. The dest is always "hdf".
func registerRawConverter(source, displayName, errPrefix string, fn RawConvertFn, opts ...ConverterOption) {
	o := applyConverterOptions(opts)
	RegisterConverter(source, "hdf", withExpectation(&rawConverter{
		displayName:  displayName,
		errPrefix:    errPrefix,
		convertFn:    fn,
		acceptsEmpty: o.acceptsEmpty,
		rollsUp:      o.rollsUp,
	}, o))
}

// oscalCatalogPath is the filesystem path to the OSCAL catalog used to resolve
// oscal-profile conversions. The CLI binds its --catalog flag to it via
// SetOSCALCatalogPath before invoking the profile converter; the MCP would set
// it from a tool argument. It replaces the former package cmd `oscalCatalogFlag`
// global the profile converter read directly.
var oscalCatalogPath string

// SetOSCALCatalogPath sets the catalog path the oscal-profile converter reads.
func SetOSCALCatalogPath(p string) { oscalCatalogPath = p }

// HandlesOutputVersionInternally reports whether c takes the output version
// itself (it is an OutputVersionSetter: the hdf→hdf version converter, and
// exporters whose target format has versions), so callers skip the HDF version
// post-processing that is otherwise applied to an HDF result.
func HandlesOutputVersionInternally(c Converter) bool {
	_, ok := c.(OutputVersionSetter)
	return ok
}
