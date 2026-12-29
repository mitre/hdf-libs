// Package gitlabreport builds GitLab security reports — the SAST, Dependency
// Scanning and Container Scanning artifacts — from HDF results, as ADR-0027
// decides. It works on generically parsed JSON and encodes with sorted keys, so
// the TypeScript peer (shared/typescript/gitlabreport.ts) produces the same bytes.
package gitlabreport

import (
	"crypto/sha256"
	"fmt"
	"log"
	"math"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/xeipuuv/gojsonschema"
)

// Kind is the report type, GitLab's scan.type.
type Kind string

const (
	SAST               Kind = "sast"
	DependencyScanning Kind = "dependency_scanning"
	ContainerScanning  Kind = "container_scanning"
)

// DefaultVersion is the schema version a bare --to target writes: the oldest
// GitLab supports, so every supported installation accepts it (ADR-0027 §7).
const DefaultVersion = "15.0.7"

// Versions are the schema versions offered: the newest patch of each minor
// GitLab supports, each vendored beside its exporter.
var Versions = []string{DefaultVersion, "15.1.4", "15.2.5"}

// dependencyFilesVersion is the one schema version that requires dependency_files.
const dependencyFilesVersion = "15.0.7"

// Reasons a failed requirement produced no finding (ADR-0027 §2).
const (
	SkipNoFile   = "no file"
	SkipNotAFile = "a location that is not a file"
	// SkipOutsideRepo is a relative path whose ".." segments climb above it.
	SkipOutsideRepo = "a path outside the repository"
	// SkipNoID is a requirement with an empty id, which gives no identifier.
	SkipNoID = "no requirement id"
	// SkipNoSourceTreeLocation is a Dependency Scanning package with no location
	// in the source tree to name as its manifest (ADR-0027 §2).
	SkipNoSourceTreeLocation = "a package with no sourceTree location"
	// The Container Scanning reasons: no image, or no operating system, or no
	// package to name; never filled with a placeholder (ADR-0027 §2).
	SkipNoImage           = "no containerImage component"
	SkipAmbiguousImage    = "no one containerImage component for its baseline"
	SkipNoOperatingSystem = "an image with no osName or osVersion"
	SkipNoPackage         = "no affected package (as with a license finding)"
	SkipNoPackageVersion  = "a package with no name or version"
)

// rxURIScheme is RFC 3986 §3.1's scheme, two characters or more so that a
// Windows drive letter such as C:\ is still read as a path.
var rxURIScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`)

// configPathGenerators write sourceLocation refs that are configuration paths,
// which nothing in the string tells apart from a file name (ADR-0027 §2).
var configPathGenerators = []string{"scoutsuite-to-hdf"}

// Options select what one conversion writes.
type Options struct {
	// Version is the schema version; empty means DefaultVersion.
	Version string
	// Baseline names the one baseline to export; empty means all of them.
	Baseline string
	// HDFDetails writes each requirement into details["hdf"] on its first
	// finding (ADR-0027 §5); off by default for size and exposure.
	HDFDetails bool
	// ProjectRoot is the checkout an absolute SAST path is made relative to
	// (ADR-0027 §2); empty means none was given.
	ProjectRoot string
}

// Report is a built report and the findings that could not be written.
type Report struct {
	Document map[string]interface{}
	Skipped  map[string]int
	// Rerooted counts the written SAST findings whose absolute path was not
	// under the project root and was written as repo-relative.
	Rerooted int
	// Unwritable counts the skipped findings of requirements no override cleared.
	Unwritable int
	// Unlocated counts the failed results not written again at their
	// requirement's location, having none of their own (ADR-0027 §2).
	Unlocated int
}

// Export builds, validates and encodes a report. schemaFor returns the vendored
// schema for a version; an invalid report is an error, never output.
func Export(input []byte, kind Kind, converterName, converterVersion string, opts Options, schemaFor func(string) ([]byte, error)) ([]byte, error) {
	version := versionOf(opts)
	if !slices.Contains(Versions, version) {
		return nil, fmt.Errorf("%s: unsupported GitLab report schema version %q; supported: %s", converterName, version, strings.Join(Versions, ", "))
	}
	raw, err := schemaFor(version)
	if err != nil {
		return nil, fmt.Errorf("%s: no vendored schema for %s: %w", converterName, version, err)
	}
	report, err := Build(input, kind, converterName, converterVersion, opts, raw)
	if err != nil {
		return nil, err
	}
	if err := Validate(report.Document, raw); err != nil {
		return nil, fmt.Errorf("%s: the report does not validate against GitLab schema %s: %w", converterName, version, err)
	}
	warnSkipped(converterName, report.Skipped)
	warnRerooted(converterName, report.Rerooted, opts.ProjectRoot)
	warnUnlocated(converterName, report.Unlocated)
	out, err := exportmap.EncodeDocument(report.Document)
	if err != nil {
		return nil, err
	}
	vulns, _ := exportmap.AsSlice(report.Document["vulnerabilities"])
	return out, emptyReport(converterName, len(vulns), report.Unwritable)
}

// EmptyReportError is returned with a report that is written but holds no
// finding although failed findings could not be written: in GitLab an empty
// report reads as clean. A finding an override cleared does not count.
type EmptyReportError struct {
	Converter  string
	Unwritable int
}

func (e *EmptyReportError) Error() string {
	return fmt.Sprintf("%s: no finding was written, but %d failed finding(s) that no override "+
		"leaves out could not be written: the report is empty, which does not mean they are fixed",
		e.Converter, e.Unwritable)
}

// IncompleteOutput marks the output that comes with this error as written.
func (e *EmptyReportError) IncompleteOutput() bool { return true }

func emptyReport(converterName string, written, unwritable int) error {
	if written > 0 || unwritable == 0 {
		return nil
	}
	return &EmptyReportError{Converter: converterName, Unwritable: unwritable}
}

// open reports whether c's findings are still open in GitLab's eyes: no override
// cleared them, or a falsePositive did, which is written with a flag.
func open(c consideredRequirement) bool {
	return c.cleared == "" || c.cleared == falsePositive
}

func total(counts map[string]int) int {
	n := 0
	for _, v := range counts {
		n += v
	}
	return n
}

func warnSkipped(converterName string, skipped map[string]int) {
	if len(skipped) == 0 {
		return
	}
	reasons := make([]string, 0, len(skipped))
	for reason := range skipped {
		reasons = append(reasons, reason)
	}
	sort.Strings(reasons)
	total := 0
	parts := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		total += skipped[reason]
		parts = append(parts, fmt.Sprintf("%d with %s", skipped[reason], reason))
	}
	log.Printf("WARNING: %s: %d failed finding(s) not written: %s", converterName, total, strings.Join(parts, ", "))
}

// warnRerooted names the findings written as repo-relative, so a wrong or
// missing project root shows.
func warnRerooted(converterName string, n int, root string) {
	if n == 0 {
		return
	}
	if root = strings.TrimRight(root, "/"); root == "" {
		log.Printf("WARNING: %s: %d finding(s) not under the project root, written as repo-relative: no project root was given", converterName, n)
		return
	}
	log.Printf("WARNING: %s: %d finding(s) not under the project root %s, written as repo-relative", converterName, n, root)
}

// warnUnlocated counts the failed results that, with no location of their own,
// were not written again at their requirement's location.
func warnUnlocated(converterName string, n int) {
	if n == 0 {
		return
	}
	log.Printf("WARNING: %s: %d failed result(s) carry no location of their own and were not written again at their requirement's location", converterName, n)
}

func versionOf(opts Options) string {
	if opts.Version == "" {
		return DefaultVersion
	}
	return opts.Version
}

// Build assembles a report without validating it. schema is the vendored schema
// for opts' version, which says which CVSS vectors that version admits.
func Build(input []byte, kind Kind, converterName, converterVersion string, opts Options, schema []byte) (Report, error) {
	vectors, err := vectorPatterns(schema)
	if err != nil {
		return Report{}, fmt.Errorf("%s: reading the cvss_vectors patterns of schema %s: %w", converterName, versionOf(opts), err)
	}
	doc, selected, considered, err := selection(input, converterName, opts.Baseline, kind)
	if err != nil {
		return Report{}, err
	}
	generator, _ := exportmap.AsMap(doc["generator"])
	t := target{
		kind:         kind,
		vectors:      vectors,
		refsAreFiles: !slices.Contains(configPathGenerators, exportmap.GetStr(generator, "name")),
		ownRecords:   recordKind(doc) == kind,
		root:         opts.ProjectRoot,
		images:       containerImages(doc),
	}
	vulns := []interface{}{}
	skipped := map[string]int{}
	rerooted, unwritable := 0, 0
	keys := newFixKeys()
	unlocated := 0
	for _, c := range considered {
		f := findings(c.req, c.baseline, t)
		for reason, n := range f.skipped {
			skipped[reason] += n
		}
		if open(c) {
			unwritable += total(f.skipped)
		}
		if !written(c, f.vulns, skipped) {
			continue
		}
		rerooted += f.rerooted
		unlocated += f.unlocated
		keys.add(c.req, f.vulns, t)
		if opts.HDFDetails && len(f.vulns) > 0 {
			first := f.vulns[0].(map[string]interface{})
			merged, ok := first["details"].(map[string]interface{})
			if !ok {
				merged = map[string]interface{}{}
			}
			for key, value := range details(c.req) {
				merged[key] = value
			}
			first["details"] = merged
		}
		vulns = append(vulns, f.vulns...)
	}
	version := versionOf(opts)
	document := map[string]interface{}{
		"version":         version,
		"scan":            buildScan(doc, selected, kind, t.ownRecords, converterName, converterVersion),
		"vulnerabilities": vulns,
	}
	if kind == DependencyScanning && version == dependencyFilesVersion {
		document["dependency_files"] = dependencyFiles(doc)
	}
	if restored, ok := restoredRemediations(doc, keys, t.ownRecords); ok {
		document["remediations"] = restored
	}
	return Report{Document: document, Skipped: skipped, Rerooted: rerooted, Unlocated: unlocated, Unwritable: unwritable}, nil
}

// written reports whether c's findings are exported: flagged when a falsePositive
// cleared c, counted in skipped when another override type did.
func written(c consideredRequirement, found []interface{}, skipped map[string]int) bool {
	switch c.cleared {
	case "":
		return true
	case falsePositive:
		for _, f := range found {
			flagFalsePositive(f.(map[string]interface{}), c.req)
		}
		return true
	}
	if len(found) > 0 {
		skipped[clearedReason(c.cleared)] += len(found)
	}
	return false
}

// dependencyFiles is the dependency_files block gitlab-to-hdf carried, or none.
func dependencyFiles(doc map[string]interface{}) []interface{} {
	files, ok := exportmap.AsSlice(carriedBlock(doc)["dependency_files"])
	if !ok {
		return []interface{}{}
	}
	return files
}

const falsePositive = "falsePositive"

// linkPattern is the pattern every vendored schema gives links[].url.
const linkPattern = `^(https?|ftp)://.+`

// linkURL is linkPattern as ECMA-262 reads it: its "." matches no line terminator.
var linkURL = regexp.MustCompile(`^(https?|ftp)://[^\n\r\x{2028}\x{2029}]`)

// links are one {url} per refs URL the schema admits, in order, without repeats.
func links(req map[string]interface{}) []interface{} {
	refs, _ := exportmap.AsSlice(req["refs"])
	var out []interface{}
	seen := map[string]bool{}
	for _, raw := range refs {
		ref, _ := exportmap.AsMap(raw)
		url := exportmap.GetStr(ref, "url")
		if !linkURL.MatchString(url) || seen[url] {
			continue
		}
		seen[url] = true
		out = append(out, map[string]interface{}{"url": url})
	}
	return out
}

// consideration is ADR-0027 §2: only a requirement whose results failed before
// overrides is considered; cleared names the override type that drove it
// non-failing, if one did, which decides whether it is flagged or omitted.
func consideration(req map[string]interface{}) (cleared string, considered bool) {
	status := exportmap.StatusOf(req)
	if status.Raw != "failed" {
		return "", false
	}
	if status.Rollup == "failed" {
		return "", true
	}
	if !status.Suppressed {
		return "", false
	}
	overrides, _ := exportmap.AsSlice(req["statusOverrides"])
	governing, _ := exportmap.GoverningOverride(overrides, time.Time{})
	return exportmap.GetStr(governing, "type"), true
}

// clearedReason names an omitted override type in the skipped-findings warning.
func clearedReason(overrideType string) string {
	if overrideType == "" {
		return "an override in force"
	}
	article := "a"
	if strings.ContainsRune("aeiou", rune(overrideType[0])) {
		article = "an"
	}
	return fmt.Sprintf("%s %s in force", article, overrideType)
}

func flagFalsePositive(vuln, req map[string]interface{}) {
	overrides, _ := exportmap.AsSlice(req["statusOverrides"])
	governing, _ := exportmap.GoverningOverride(overrides, time.Time{})
	description := exportmap.GetStr(governing, "reason")
	if description == "" {
		description = "HDF falsePositive override"
	}
	carried, _ := exportmap.AsSlice(vuln["flags"])
	vuln["flags"] = append(slices.Clone(carried), map[string]interface{}{
		"type":        "flagged-as-likely-false-positive",
		"origin":      "hdf",
		"description": description,
	})
}

// target is what one report's findings are built against.
type target struct {
	kind         Kind
	vectors      []vectorPattern
	refsAreFiles bool
	ownRecords   bool
	root         string
	// images are the document's containerImage components.
	images []map[string]interface{}
}

// found is one requirement's vulnerabilities, the locations that could not be
// written by reason, the SAST paths written as repo-relative, and the failed
// results that shared the requirement's location.
type found struct {
	vulns     []interface{}
	skipped   map[string]int
	rerooted  int
	unlocated int
}

// findings maps one failed requirement onto its vulnerabilities, one per location.
func findings(req map[string]interface{}, baseline string, t target) found {
	var origin map[string]interface{}
	if t.ownRecords {
		origin = originVulnerability(req, t.kind)
	}
	if origin != nil {
		return found{vulns: []interface{}{fromOrigin(req, origin, t.vectors)}}
	}
	if t.kind == DependencyScanning {
		vulns, skipped, rerooted := dependencyFindings(req, baseline, t)
		if exportmap.GetStr(req, "id") == "" {
			return found{skipped: skipNoID(skipped, len(vulns))}
		}
		return found{vulns: vulns, skipped: skipped, rerooted: rerooted}
	}
	if t.kind == ContainerScanning {
		vulns, skipped := containerFindings(req, baseline, t)
		if exportmap.GetStr(req, "id") == "" {
			return found{skipped: skipNoID(skipped, len(vulns))}
		}
		return found{vulns: vulns, skipped: skipped}
	}
	places, skipped, rerooted, unlocated := sastPlaces(req, t.refsAreFiles, t.root)
	if exportmap.GetStr(req, "id") == "" {
		return found{skipped: skipNoID(skipped, len(places))}
	}
	var out []interface{}
	for _, loc := range places {
		out = append(out, vulnerability(req, idName(baseline, req, loc, "", nil), sastLocation(loc), nil, t.vectors))
	}
	return found{vulns: out, skipped: skipped, rerooted: rerooted, unlocated: unlocated}
}

// skipNoID counts the n findings of a requirement with no id, which gives none.
func skipNoID(skipped map[string]int, n int) map[string]int {
	if n > 0 {
		skipped[SkipNoID] += n
	}
	return skipped
}

// image is the container image a Container Scanning finding names.
type image struct{ name, os string }

// containerImages are the document's containerImage components.
func containerImages(doc map[string]interface{}) []map[string]interface{} {
	components, _ := exportmap.AsSlice(doc["components"])
	var out []map[string]interface{}
	for _, raw := range components {
		if c, ok := exportmap.AsMap(raw); ok && exportmap.GetStr(c, "type") == "containerImage" {
			out = append(out, c)
		}
	}
	return out
}

// imageFor is the baseline's image: the only containerImage component, else the
// one whose baselineRefs names the baseline (ADR-0027 §2), or why there is none.
func imageFor(images []map[string]interface{}, baseline string) (image, string) {
	var chosen map[string]interface{}
	if len(images) == 1 {
		chosen = images[0]
	}
	for _, c := range images {
		if len(images) > 1 && slices.Contains(exportmap.StringSlice(c["baselineRefs"]), baseline) {
			if chosen != nil {
				return image{}, SkipAmbiguousImage
			}
			chosen = c
		}
	}
	switch {
	case len(images) == 0:
		return image{}, SkipNoImage
	case chosen == nil:
		return image{}, SkipAmbiguousImage
	}
	name := exportmap.GetStr(chosen, "name")
	osName, osVersion := exportmap.GetStr(chosen, "osName"), exportmap.GetStr(chosen, "osVersion")
	if name == "" {
		return image{}, SkipNoImage
	}
	if osName == "" || osVersion == "" {
		return image{}, SkipNoOperatingSystem
	}
	return image{name: name, os: osName + ":" + osVersion}, ""
}

// containerFindings are one finding per package GitLab can name, on the
// baseline's image, and the packages that could not be written, by reason.
func containerFindings(req map[string]interface{}, baseline string, t target) ([]interface{}, map[string]int) {
	entries := packageEntries(req)
	if entries == 0 {
		return nil, map[string]int{SkipNoPackage: 1}
	}
	img, reason := imageFor(t.images, baseline)
	if reason != "" {
		return nil, map[string]int{reason: entries}
	}
	named := packages(req)
	skipped := map[string]int{}
	if missing := entries - len(named); missing > 0 {
		skipped[SkipNoPackageVersion] = missing
	}
	var out []interface{}
	var written []pkg
	for _, p := range named {
		if slices.Contains(written, p) {
			continue
		}
		written = append(written, p)
		out = append(out, vulnerability(req, idName(baseline, req, location{}, img.name, &p), containerLocation(img, p), nil, t.vectors))
	}
	return out, skipped
}

func containerLocation(img image, p pkg) map[string]interface{} {
	return map[string]interface{}{
		"image":            img.name,
		"operating_system": img.os,
		"dependency": map[string]interface{}{
			"package": map[string]interface{}{"name": p.name},
			"version": p.version,
		},
	}
}

// sastPlaces are the requirement's locations as repository paths GitLab can
// link (ADR-0027 §2), without repeats, the locations skipped by reason, and
// how many of the places were rerooted, and the failed results that shared the
// requirement's location.
func sastPlaces(req map[string]interface{}, refsAreFiles bool, root string) ([]location, map[string]int, int, int) {
	var out []location
	skipped := map[string]int{}
	rerooted := 0
	all, unlocated := locations(req)
	for _, loc := range all {
		for _, ref := range splitPaths(loc.file) {
			file, moved, reason := repoFile(ref, refsAreFiles, root)
			if reason != "" {
				skipped[reason]++
				continue
			}
			place := location{file: file, start: loc.start, end: loc.end}
			if slices.Contains(out, place) {
				continue
			}
			out = append(out, place)
			if moved {
				rerooted++
			}
		}
	}
	return out, skipped, rerooted, unlocated
}

// splitPaths are the paths a ref joins with newlines (Veracode), or the ref.
func splitPaths(ref string) []string {
	var out []string
	for _, part := range strings.Split(ref, "\n") {
		if part = strings.TrimSuffix(part, "\r"); part != "" {
			out = append(out, part)
		}
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// rxFileScheme is the file scheme in any case; (?i) folds no letter of "file"
// beyond ASCII, as JavaScript's /i does not.
var rxFileScheme = regexp.MustCompile(`(?i)^file:`)

// rxDrivePath is a Windows drive at the start of a file URI's path (RFC 8089 E.2).
var rxDrivePath = regexp.MustCompile(`^/[A-Za-z]:(/|$)`)

// repoFile is ref as GitLab can link it: a path from the repository root, with
// moved set when an absolute path outside root was written as repo-relative.
// A ref that names no file gives the skip reason instead. The rule never asks
// the host OS how to read a path, so every OS and both languages agree.
func repoFile(ref string, refsAreFiles bool, root string) (file string, moved bool, reason string) {
	switch {
	case ref == "":
		return "", false, SkipNoFile
	case !refsAreFiles:
		return "", false, SkipNotAFile
	case rxFileScheme.MatchString(ref):
		path, ok := fileURIPath(ref[5:])
		if !ok {
			return "", false, SkipNotAFile
		}
		if rxDrivePath.MatchString(path) {
			path = path[1:]
		}
		ref = path
	case rxURIScheme.MatchString(ref):
		return "", false, SkipNotAFile
	}
	p, ok := parsePath(ref)
	switch {
	case !ok:
		return "", false, SkipNotAFile
	case p.escapes:
		return "", false, SkipOutsideRepo
	case len(p.segments) == 0:
		return "", false, SkipNotAFile
	case !p.absolute:
		return strings.Join(p.segments, "/"), false, ""
	}
	base, ok := parsePath(root)
	if !ok || !base.absolute || base.drive != p.drive || !hasPrefix(p.segments, base.segments, p.drive != "") {
		return strings.Join(p.segments, "/"), true, ""
	}
	if len(p.segments) == len(base.segments) {
		return "", false, SkipNotAFile
	}
	return strings.Join(p.segments[len(base.segments):], "/"), false, ""
}

// hasPrefix reports whether path starts with root's segments, ignoring ASCII
// case on a Windows drive as NTFS does. Only ASCII folds, so Go and JavaScript,
// whose Unicode case folding differs, agree.
func hasPrefix(path, root []string, windows bool) bool {
	if len(path) < len(root) {
		return false
	}
	for i, segment := range root {
		if segment != path[i] && (!windows || asciiLower(segment) != asciiLower(path[i])) {
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, s)
}

// parsedPath is a ref read as a path: its drive letter (upper case, Windows
// only), whether it is absolute, its segments with dot segments resolved
// (RFC 3986 §5.2.4), and whether ".." climbed above a relative path's start.
type parsedPath struct {
	drive    string
	absolute bool
	segments []string
	escapes  bool
}

// parsePath reads ref as a POSIX or Windows path, a backslash being a
// separator. A UNC path and a drive-relative one (C:src) are not read.
func parsePath(ref string) (parsedPath, bool) {
	if strings.HasPrefix(ref, `\\`) {
		return parsedPath{}, false
	}
	s := strings.ReplaceAll(ref, `\`, "/")
	var p parsedPath
	switch {
	case len(s) >= 2 && s[1] == ':' && isASCIILetter(s[0]):
		if len(s) == 2 || s[2] != '/' {
			return parsedPath{}, false
		}
		p.drive, p.absolute, s = strings.ToUpper(s[:1]), true, s[3:]
	case strings.HasPrefix(s, "/"):
		p.absolute = true
	}
	for _, segment := range strings.Split(s, "/") {
		switch segment {
		case "", ".":
		case "..":
			if len(p.segments) > 0 {
				p.segments = p.segments[:len(p.segments)-1]
			} else if !p.absolute {
				p.escapes = true
			}
		default:
			p.segments = append(p.segments, segment)
		}
	}
	return p, true
}

func isASCIILetter(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z')
}

// fileURIPath is the decoded path of a file URI after its scheme, when its
// authority is empty or localhost (RFC 8089 §2) and the path decodes to UTF-8.
func fileURIPath(rest string) (string, bool) {
	if strings.HasPrefix(rest, "//") {
		authority, path, found := strings.Cut(rest[2:], "/")
		if !found || (authority != "" && strings.ToLower(authority) != "localhost") {
			return "", false
		}
		rest = "/" + path
	}
	if !strings.HasPrefix(rest, "/") {
		return "", false
	}
	path, err := url.PathUnescape(rest)
	if err != nil || !utf8.ValidString(path) {
		return "", false
	}
	return path, true
}

type location struct {
	file       string
	start, end float64
}

// place is one failed result's location and message.
type place struct {
	location
	message string
}

// places are where the requirement failed, without repeats: each failed result's
// own location and message, or the requirement's sourceLocation. With several
// failed results, those with no location of their own share the requirement's
// once (ADR-0027 §2); unlocated counts the rest.
func places(req map[string]interface{}) (out []place, unlocated int) {
	results, _ := exportmap.AsSlice(req["results"])
	var ordinals []int
	for i, raw := range results {
		if r, ok := exportmap.AsMap(raw); ok && exportmap.GetStr(r, "status") == "failed" {
			ordinals = append(ordinals, i)
		}
	}
	sharing := false
	for _, ordinal := range ordinals {
		if len(ordinals) > 1 && !exportmap.HasOwnLocation(req, ordinal) {
			if sharing {
				unlocated++
				continue
			}
			sharing = true
		}
		result, _ := exportmap.AsMap(results[ordinal])
		if p := placeOf(req, ordinal, exportmap.GetStr(result, "message")); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, unlocated
}

// placeOf is the result at ordinal's location, with its message.
func placeOf(req map[string]interface{}, ordinal int, message string) place {
	source, region := exportmap.ResultLocation(req, ordinal)
	p := place{location: location{file: exportmap.GetStr(source, "ref")}, message: message}
	p.start, _ = region["startLine"].(float64)
	p.end, _ = region["endLine"].(float64)
	return p
}

// locations are the requirement's places without their messages, without
// repeats, and the failed results that share the requirement's location.
func locations(req map[string]interface{}) ([]location, int) {
	var out []location
	all, unlocated := places(req)
	for _, p := range all {
		if !slices.Contains(out, p.location) {
			out = append(out, p.location)
		}
	}
	return out, unlocated
}

func sastLocation(loc location) map[string]interface{} {
	out := map[string]interface{}{"file": loc.file}
	if loc.start > 0 {
		out["start_line"] = loc.start
	}
	if loc.end > 0 {
		out["end_line"] = loc.end
	}
	return out
}

const idPrefix = "https://mitre.github.io/hdf-libs/gitlab-report-id/"

type pkg struct{ name, version string }

// packageMaps are the requirement's affectedPackages entries.
func packageMaps(req map[string]interface{}) []map[string]interface{} {
	list, _ := exportmap.AsSlice(req["affectedPackages"])
	var out []map[string]interface{}
	for _, raw := range list {
		if p, ok := exportmap.AsMap(raw); ok {
			out = append(out, p)
		}
	}
	return out
}

// packageEntries counts the requirement's affectedPackages entries.
func packageEntries(req map[string]interface{}) int {
	return len(packageMaps(req))
}

// packages are the requirement's affectedPackages GitLab can name.
func packages(req map[string]interface{}) []pkg {
	var out []pkg
	for _, p := range packageMaps(req) {
		if named, ok := namedPackage(p); ok {
			out = append(out, named)
		}
	}
	return out
}

// osPurlTypes are the purl types of operating-system packages, which GitLab's
// own Container Scanning report names without the distribution namespace.
var osPurlTypes = []string{"apk", "deb", "rpm"}

// namedPackage is a package as GitLab names it: a purl's name (with its
// namespace unless an operating-system type), else name and version; ok is
// false without both.
func namedPackage(p map[string]interface{}) (pkg, bool) {
	name, version := exportmap.GetStr(p, "name"), exportmap.GetStr(p, "version")
	if parsed := hdfutil.ParsePurl(exportmap.GetStr(p, "purl")); parsed != nil {
		name = purlName(parsed)
		if parsed.Version != nil {
			version = *parsed.Version
		}
	}
	return pkg{name, version}, name != "" && version != ""
}

// sourceTreePaths are the paths of a package's sourceTree locations, its
// manifests; a containerImage location is never one (ADR-0027 §2).
func sourceTreePaths(p map[string]interface{}) []string {
	list, _ := exportmap.AsSlice(p["locations"])
	var out []string
	for _, raw := range list {
		if loc, ok := exportmap.AsMap(raw); ok && exportmap.GetStr(loc, "context") == "sourceTree" {
			out = append(out, exportmap.GetStr(loc, "path"))
		}
	}
	return out
}

// dependencyFindings are one finding per package GitLab can name and per
// sourceTree location of it (ADR-0027 §2), the packages and locations not
// written by reason, and how many paths were written as repo-relative.
func dependencyFindings(req map[string]interface{}, baseline string, t target) ([]interface{}, map[string]int, int) {
	list := packageMaps(req)
	if len(list) == 0 {
		return nil, map[string]int{SkipNoPackage: 1}, 0
	}
	b := &manifestFindings{req: req, baseline: baseline, t: t, skipped: map[string]int{}}
	for _, p := range list {
		named, ok := namedPackage(p)
		if !ok {
			b.skipped[SkipNoPackageVersion]++
			continue
		}
		paths := sourceTreePaths(p)
		if len(paths) == 0 {
			b.skipped[SkipNoSourceTreeLocation]++
			continue
		}
		for _, path := range paths {
			b.add(named, path)
		}
	}
	return b.out, b.skipped, b.rerooted
}

// manifestFindings accumulates one requirement's Dependency Scanning findings.
type manifestFindings struct {
	req      map[string]interface{}
	baseline string
	t        target
	out      []interface{}
	ids      []string
	skipped  map[string]int
	rerooted int
}

// add writes p at path as a repository path by SAST's rule, once per id.
func (b *manifestFindings) add(p pkg, path string) {
	for _, ref := range splitPaths(path) {
		file, moved, reason := repoFile(ref, b.t.refsAreFiles, b.t.root)
		if reason != "" {
			b.skipped[reason]++
			continue
		}
		name := idName(b.baseline, b.req, location{file: file}, "", &p)
		if slices.Contains(b.ids, name) {
			continue
		}
		b.ids = append(b.ids, name)
		if moved {
			b.rerooted++
		}
		b.out = append(b.out, vulnerability(b.req, name, dependencyLocation(file, p), nil, b.t.vectors))
	}
}

func dependencyLocation(file string, p pkg) map[string]interface{} {
	return map[string]interface{}{
		"file": file,
		"dependency": map[string]interface{}{
			"package": map[string]interface{}{"name": p.name},
			"version": p.version,
		},
	}
}

// purlName is the purl's name, after its namespace unless an operating-system type.
func purlName(parsed *hdfutil.ParsedPurl) string {
	if parsed.Namespace == nil || *parsed.Namespace == "" || slices.Contains(osPurlTypes, parsed.Type) {
		return parsed.Name
	}
	return *parsed.Namespace + "/" + parsed.Name
}

// idName is ADR-0027 §4's id key; image is empty outside Container Scanning.
func idName(baseline string, req map[string]interface{}, loc location, image string, p *pkg) string {
	parts := []string{baseline, exportmap.GetStr(req, "id"), loc.file, ""}
	if loc.start > 0 {
		parts[3] = strconv.FormatInt(int64(loc.start), 10)
	}
	if loc.end > 0 {
		parts = append(parts, strconv.FormatInt(int64(loc.end), 10))
	}
	if image != "" {
		parts = append(parts, image)
	}
	if p != nil {
		parts = append(parts, p.name, p.version)
	}
	return idPrefix + strings.Join(parts, "\x00")
}

// nameBasedUUID is RFC 9562 Appendix B.2: a UUIDv8 from SHA-256 over the URL
// namespace and the name. UUIDv5 would need SHA-1, a hash the gosec gate rejects.
func nameBasedUUID(name string) string {
	urlNamespace := []byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	sum := sha256.Sum256(append(urlNamespace, name...))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x80
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// vulnerability is one finding. origin, when set, supplies id, identifiers,
// location and severity (ADR-0027 §5).
func vulnerability(req map[string]interface{}, name string, loc, origin map[string]interface{}, vectors []vectorPattern) map[string]interface{} {
	vuln := map[string]interface{}{
		"id":          nameBasedUUID(name),
		"identifiers": identifiers(req),
		"location":    loc,
		"name":        capped(title(req), maxName),
		"severity":    severity(req, origin),
	}
	exportmap.SetIf(vuln, "description", exportmap.DefaultDescription(req))
	exportmap.SetIf(vuln, "solution", capped(labelled(req, "fix"), maxSolution))
	if found := links(req); len(found) > 0 {
		vuln["links"] = found
	}
	if found := cvssVectors(req, vectors); len(found) > 0 {
		vuln["cvss_vectors"] = found
	}
	return vuln
}

// carriedBlock is extensions.passthrough.gitlab, which gitlab-to-hdf writes so a
// GitLab report's scan, dependency_files and remediations survive a trip
// through HDF.
func carriedBlock(doc map[string]interface{}) map[string]interface{} {
	ext, _ := exportmap.AsMap(doc["extensions"])
	pass, _ := exportmap.AsMap(ext["passthrough"])
	block, _ := exportmap.AsMap(pass["gitlab"])
	return block
}

type consideredRequirement struct {
	baseline string
	req      map[string]interface{}
	cleared  string
}

// selection is the document, the baselines chosen for export, and their
// requirements that consideration admits (ADR-0027 §2 and §3).
func selection(input []byte, converterName, want string, kind Kind) (map[string]interface{}, []map[string]interface{}, []consideredRequirement, error) {
	doc, baselines, err := shared.RequireHDFResults(input, converterName)
	if err != nil {
		return nil, nil, nil, err
	}
	selected, err := selectBaselines(baselines, want, converterName, kind)
	if err != nil {
		return nil, nil, nil, err
	}
	var considered []consideredRequirement
	for _, baseline := range selected {
		reqs, _ := exportmap.AsSlice(baseline["requirements"])
		for _, rawReq := range reqs {
			req, ok := exportmap.AsMap(rawReq)
			if !ok {
				continue
			}
			if cleared, admitted := consideration(req); admitted {
				considered = append(considered, consideredRequirement{exportmap.GetStr(baseline, "name"), req, cleared})
			}
		}
	}
	return doc, selected, considered, nil
}

// recordKind is the report type gitlab-to-hdf read the document from, or empty
// when it did not (ADR-0027 §5).
func recordKind(doc map[string]interface{}) Kind {
	scan, _ := exportmap.AsMap(carriedBlock(doc)["scan"])
	return Kind(exportmap.GetStr(scan, "type"))
}

// gitlabRecord is the content of the first result's rawSourceRecord, when that
// record is UTF-8 JSON; never requirement.code (ADR-0017 §5).
func gitlabRecord(req map[string]interface{}) string {
	results, _ := exportmap.AsSlice(req["results"])
	for _, raw := range results {
		res, _ := exportmap.AsMap(raw)
		rec, ok := exportmap.AsMap(res["rawSourceRecord"])
		if !ok {
			continue
		}
		if exportmap.GetStr(rec, "encoding") != "utf-8" || exportmap.GetStr(rec, "mediaType") != "application/json" {
			return ""
		}
		return exportmap.GetStr(rec, "content")
	}
	return ""
}

// selectBaselines is the baseline named want, else every baseline except those
// recorded as another GitLab report type than kind; kind empty keeps them all.
func selectBaselines(baselines []interface{}, want, converterName string, kind Kind) ([]map[string]interface{}, error) {
	var selected []map[string]interface{}
	var names, otherTypes []string
	for _, raw := range baselines {
		b, ok := exportmap.AsMap(raw)
		if !ok {
			continue
		}
		name := exportmap.GetStr(b, "name")
		names = append(names, name)
		switch {
		case want != "":
			if name == want {
				selected = append(selected, b)
			}
		case kind != "" && !ofReportType(b, kind):
			otherTypes = append(otherTypes, name)
		default:
			selected = append(selected, b)
		}
	}
	if want != "" && len(selected) == 0 {
		return nil, fmt.Errorf("%s: no baseline named %q; the document has: %s", converterName, want, strings.Join(names, ", "))
	}
	if len(otherTypes) > 0 {
		log.Printf("WARNING: %s: %d baseline(s) of other GitLab report types left out: %s",
			converterName, len(otherTypes), strings.Join(otherTypes, ", "))
	}
	return selected, nil
}

// ofReportType reports whether baseline b may hold findings of kind: it records
// no GitLab report type (gitlab-vulnerabilities-to-hdf writes one per baseline),
// or records kind's, which GitLab's API spells in upper case.
func ofReportType(b map[string]interface{}, kind Kind) bool {
	ext, _ := exportmap.AsMap(b["extensions"])
	pass, _ := exportmap.AsMap(ext["passthrough"])
	block, _ := exportmap.AsMap(pass["gitlab"])
	recorded := exportmap.GetStr(block, "reportType")
	return recorded == "" || strings.EqualFold(recorded, string(kind))
}

const (
	vendorName = "MITRE"
	analyzerID = "hdf"
	unknown    = "unknown"
	timeLayout = "2006-01-02T15:04:05"
)

func buildScan(doc map[string]interface{}, baselines []map[string]interface{}, kind Kind, ownRecords bool, converterName, converterVersion string) map[string]interface{} {
	if scan, ok := exportmap.AsMap(carriedBlock(doc)["scan"]); ok && ownRecords {
		restored := make(map[string]interface{}, len(scan))
		for k, v := range scan {
			restored[k] = v
		}
		restored["type"] = string(kind)
		// The HDF decoder rewrote GitLab's zone-less times to canonical UTC.
		for _, key := range []string{"start_time", "end_time"} {
			if t, ok := rfc3339(exportmap.GetStr(scan, key)); ok {
				restored[key] = t.UTC().Format(timeLayout)
			}
		}
		return restored
	}
	// With no time recorded anywhere, the zero time is HDF's own "not recorded".
	start, end, _ := scanTimes(doc, baselines)
	return map[string]interface{}{
		"type":       string(kind),
		"status":     "success",
		"start_time": start.UTC().Format(timeLayout),
		"end_time":   end.UTC().Format(timeLayout),
		"scanner":    scanner(doc),
		"analyzer": map[string]interface{}{
			"id":      analyzerID,
			"name":    converterName,
			"version": orUnknown(converterVersion),
			"vendor":  map[string]interface{}{"name": vendorName},
		},
	}
}

// scanTimes are the earliest result start and the latest result end across the
// exported baselines, else the document timestamp for both.
func scanTimes(doc map[string]interface{}, baselines []map[string]interface{}) (start, end time.Time, ok bool) {
	for _, res := range exportedResults(baselines) {
		s, e, timed := resultSpan(res)
		if !timed {
			continue
		}
		if !ok || s.Before(start) {
			start = s
		}
		if !ok || e.After(end) {
			end = e
		}
		ok = true
	}
	if ok {
		return start, end, true
	}
	ts, parsed := rfc3339(exportmap.GetStr(doc, "timestamp"))
	return ts, ts, parsed && !ts.IsZero()
}

func exportedResults(baselines []map[string]interface{}) []map[string]interface{} {
	var out []map[string]interface{}
	for _, b := range baselines {
		reqs, _ := exportmap.AsSlice(b["requirements"])
		for _, rawReq := range reqs {
			req, _ := exportmap.AsMap(rawReq)
			results, _ := exportmap.AsSlice(req["results"])
			for _, rawRes := range results {
				res, _ := exportmap.AsMap(rawRes)
				out = append(out, res)
			}
		}
	}
	return out
}

// resultSpan is a result's start and start plus run time, when it has a start.
func resultSpan(res map[string]interface{}) (start, end time.Time, ok bool) {
	start, parsed := rfc3339(exportmap.GetStr(res, "startTime"))
	if !parsed || start.IsZero() {
		return time.Time{}, time.Time{}, false
	}
	runTime, _ := res["runTime"].(float64)
	return start, start.Add(runDuration(runTime)), true
}

// rfc3339Pattern is RFC 3339 §5.6 date-time, either case of T and Z. Reading
// only this grammar keeps Go and TypeScript agreeing on which strings are times.
var rfc3339Pattern = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])[Tt]([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d+)?([Zz]|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

func rfc3339(s string) (time.Time, bool) {
	if !rfc3339Pattern.MatchString(s) {
		return time.Time{}, false
	}
	// The pattern requires a zone, so no host-local reading. timestamp-guard:allow
	t, err := time.Parse(time.RFC3339Nano, strings.ToUpper(s))
	return t, err == nil
}

// runDuration truncates toward zero and saturates, as the TypeScript twin does.
func runDuration(seconds float64) time.Duration {
	ns := seconds * float64(time.Second)
	switch {
	case ns >= math.MaxInt64:
		return math.MaxInt64
	case ns <= math.MinInt64:
		return math.MinInt64
	case math.IsNaN(ns):
		return 0
	}
	return time.Duration(ns)
}

func identifiers(req map[string]interface{}) []interface{} {
	id := exportmap.GetStr(req, "id")
	out := []interface{}{map[string]interface{}{"type": "hdf_requirement", "name": id, "value": id}}
	for _, cwe := range exportmap.StringSlice(req["cwe"]) {
		out = append(out, map[string]interface{}{"type": "cwe", "name": cwe, "value": strings.TrimPrefix(cwe, "CWE-")})
	}
	seen := map[string]bool{}
	for _, c := range cvssEntries(req) {
		cve := exportmap.GetStr(c, "source")
		if len(cve) >= 4 && strings.EqualFold(cve[:4], "CVE-") && !seen[cve] {
			seen[cve] = true
			out = append(out, map[string]interface{}{"type": "cve", "name": cve, "value": cve})
		}
	}
	return out
}

func cvssEntries(req map[string]interface{}) []map[string]interface{} {
	list, _ := exportmap.AsSlice(req["cvss"])
	var out []map[string]interface{}
	for _, raw := range list {
		if c, ok := exportmap.AsMap(raw); ok {
			out = append(out, c)
		}
	}
	return out
}

const maxCVSS = 10

func cvssVectors(req map[string]interface{}, forms []vectorPattern) []interface{} {
	var pairs []vendorVector
	for _, c := range cvssEntries(req) {
		pairs = append(pairs, vendorVector{unknown, exportmap.GetStr(c, "baseVector")})
	}
	return admitted(pairs, forms)
}

// originVectors are a GitLab-origin record's own cvss_vectors, vendor kept.
func originVectors(origin map[string]interface{}) ([]vendorVector, bool) {
	list, ok := exportmap.AsSlice(origin["cvss_vectors"])
	if !ok || len(list) == 0 {
		return nil, false
	}
	var pairs []vendorVector
	for _, raw := range list {
		entry, _ := exportmap.AsMap(raw)
		vendor := exportmap.GetStr(entry, "vendor")
		if vendor == "" {
			vendor = unknown
		}
		pairs = append(pairs, vendorVector{vendor, exportmap.GetStr(entry, "vector")})
	}
	return pairs, true
}

type vendorVector struct{ vendor, vector string }

// admitted are the pairs the target version admits, at most maxCVSS.
func admitted(pairs []vendorVector, forms []vectorPattern) []interface{} {
	var out []interface{}
	for _, p := range pairs {
		ok := slices.ContainsFunc(forms, func(f vectorPattern) bool {
			n := utf8.RuneCountInString(p.vector)
			return n >= f.min && n <= f.max && f.re.MatchString(p.vector)
		})
		if ok && len(out) < maxCVSS {
			out = append(out, map[string]interface{}{"vendor": p.vendor, "vector": p.vector})
		}
	}
	return out
}

func fromOrigin(req, origin map[string]interface{}, vectors []vectorPattern) map[string]interface{} {
	loc, _ := exportmap.AsMap(origin["location"])
	vuln := vulnerability(req, "", loc, origin, vectors)
	vuln["id"] = origin["id"]
	vuln["identifiers"] = origin["identifiers"]
	delete(vuln, "links")
	if carried, ok := exportmap.AsSlice(origin["links"]); ok {
		vuln["links"] = carried
	}
	if carried, ok := exportmap.AsSlice(origin["flags"]); ok {
		vuln["flags"] = carried
	}
	if pairs, ok := originVectors(origin); ok {
		delete(vuln, "cvss_vectors")
		if found := admitted(pairs, vectors); len(found) > 0 {
			vuln["cvss_vectors"] = found
		}
	}
	// A record with no name has the reader's id fallback as title; GitLab titles it itself.
	if exportmap.GetStr(origin, "name") == "" && title(req) == exportmap.GetStr(origin, "id") {
		delete(vuln, "name")
	}
	if restored := originDetails(origin); len(restored) > 0 {
		vuln["details"] = restored
	}
	return vuln
}

// originDetails is the record's own details, without a details["hdf"] it carried.
func originDetails(origin map[string]interface{}) map[string]interface{} {
	carried, _ := exportmap.AsMap(origin["details"])
	restored := map[string]interface{}{}
	for key, value := range carried {
		if key != detailsKey {
			restored[key] = value
		}
	}
	return restored
}

// originVulnerability is the GitLab vulnerability gitlab-to-hdf kept in the
// result's rawSourceRecord, when there is one this report type can restore.
func originVulnerability(req map[string]interface{}, kind Kind) map[string]interface{} {
	// Decoding into a map rejects anything that is not one JSON object.
	var v map[string]interface{}
	if err := shared.DecodeHDF([]byte(gitlabRecord(req)), &v); err != nil {
		return nil
	}
	ids, _ := exportmap.AsSlice(v["identifiers"])
	loc, _ := exportmap.AsMap(v["location"])
	if exportmap.GetStr(v, "id") == "" || len(ids) == 0 || !locatedFor(kind, loc) {
		return nil
	}
	return v
}

// locatedFor reports whether loc has every member kind's location requires.
func locatedFor(kind Kind, loc map[string]interface{}) bool {
	required := []string{"file"}
	if kind == ContainerScanning {
		required = []string{"image", "operating_system"}
	}
	for _, key := range required {
		if exportmap.GetStr(loc, key) == "" {
			return false
		}
	}
	if kind == SAST {
		return true
	}
	dep, _ := exportmap.AsMap(loc["dependency"])
	p, _ := exportmap.AsMap(dep["package"])
	return exportmap.GetStr(p, "name") != "" && exportmap.GetStr(dep, "version") != ""
}

var gitlabSeverities = map[string]string{
	"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
	"informational": "Info", "info": "Info", "unknown": "Unknown",
}

// severity is ADR-0027 §6: an impact override in force, then the GitLab-origin
// severity, then a structured severity, then the unrated marker, then impact.
func severity(req, origin map[string]interface{}) string {
	if impact, ok := exportmap.ImpactOverrideInForce(req); ok {
		return gitlabSeverities[hdfutil.ImpactToSeverity(impact)]
	}
	for _, s := range []string{exportmap.GetStr(origin, "severity"), exportmap.GetStr(req, "severity")} {
		if v, ok := gitlabSeverities[strings.ToLower(s)]; ok {
			return v
		}
	}
	if tags, _ := exportmap.AsMap(req["tags"]); exportmap.GetStr(tags, shared.UnratedSeverityTag) == shared.UnratedSeverityValue {
		return "Unknown"
	}
	impact, _ := req["impact"].(float64)
	return gitlabSeverities[hdfutil.ImpactToSeverity(impact)]
}

const (
	maxName     = 255
	maxSolution = 7000
	detailsKey  = "hdf"
	detailsName = "HDF requirement"
)

func labelled(req map[string]interface{}, label string) string {
	descs, _ := exportmap.AsSlice(req["descriptions"])
	for _, raw := range descs {
		if d, ok := exportmap.AsMap(raw); ok && exportmap.GetStr(d, "label") == label {
			return exportmap.GetStr(d, "data")
		}
	}
	return ""
}

// capped cuts s to at most limit characters, ending in an ellipsis when cut.
// JSON Schema's maxLength counts code points, as this does.
func capped(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}

// details carries the whole requirement, so gitlab-to-hdf restores it unchanged.
func details(req map[string]interface{}) map[string]interface{} {
	line, err := exportmap.EncodeLine(req)
	if err != nil {
		line = []byte("{}\n")
	}
	return map[string]interface{}{detailsKey: map[string]interface{}{
		"name":  detailsName,
		"type":  "code",
		"lang":  "json",
		"value": strings.TrimSuffix(string(line), "\n"),
	}}
}

func title(req map[string]interface{}) string {
	if t := exportmap.GetStr(req, "title"); t != "" {
		return t
	}
	return exportmap.GetStr(req, "id")
}

// scanner is the document's tool, or the HDF generator when it names none.
func scanner(doc map[string]interface{}) map[string]interface{} {
	tool, _ := exportmap.AsMap(doc["tool"])
	name, version := exportmap.GetStr(tool, "name"), exportmap.GetStr(tool, "version")
	if name == "" {
		generator, _ := exportmap.AsMap(doc["generator"])
		name, version = exportmap.GetStr(generator, "name"), exportmap.GetStr(generator, "version")
	}
	return map[string]interface{}{
		"id":      slug(name),
		"name":    name,
		"version": orUnknown(version),
		"vendor":  map[string]interface{}{"name": vendorName},
	}
}

// ASCII only: Go and JS lowercase "İ" differently, so Unicode would split them.
var nonSlug = regexp.MustCompile(`[^A-Za-z0-9]+`)

func slug(name string) string {
	if s := strings.Trim(strings.ToLower(nonSlug.ReplaceAllString(name, "-")), "-"); s != "" {
		return s
	}
	return name
}

func orUnknown(s string) string {
	if s == "" {
		return unknown
	}
	return s
}

// Validate checks a report against a GitLab schema.
func Validate(document map[string]interface{}, schema []byte) error {
	compiled, err := shared.CompileDraft07(schema, nil)
	if err != nil {
		return err
	}
	result, err := compiled.Validate(gojsonschema.NewGoLoader(document))
	if err != nil {
		return err
	}
	if result.Valid() {
		return nil
	}
	msgs := make([]string, 0, len(result.Errors()))
	for _, e := range result.Errors() {
		msgs = append(msgs, e.String())
	}
	return fmt.Errorf("%s", strings.Join(msgs, "; "))
}

// vectorPattern is one CVSS vector form a schema version admits.
type vectorPattern struct {
	re       *regexp.Regexp
	min, max int
}

// vectorPatterns reads cvss_vectors' forms from the vendored schema itself, so
// each version admits exactly what GitLab's does: v2 and v3.x, and from 15.2.0 v4.0.
func vectorPatterns(schema []byte) ([]vectorPattern, error) {
	var doc map[string]interface{}
	if err := shared.DecodeHDF(schema, &doc); err != nil {
		return nil, err
	}
	node := interface{}(doc)
	for _, key := range []string{"properties", "vulnerabilities", "items", "properties", "cvss_vectors", "items", "oneOf"} {
		m, _ := exportmap.AsMap(node)
		node = m[key]
	}
	forms, _ := exportmap.AsSlice(node)
	out := make([]vectorPattern, 0, len(forms))
	for _, raw := range forms {
		form, _ := exportmap.AsMap(raw)
		props, _ := exportmap.AsMap(form["properties"])
		vector, _ := exportmap.AsMap(props["vector"])
		re, err := regexp.Compile(exportmap.GetStr(vector, "pattern"))
		if err != nil {
			return nil, err
		}
		minLen, _ := vector["minLength"].(float64)
		maxLen, _ := vector["maxLength"].(float64)
		out = append(out, vectorPattern{re: re, min: int(minLen), max: int(maxLen)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no cvss_vectors forms found")
	}
	return out, nil
}
