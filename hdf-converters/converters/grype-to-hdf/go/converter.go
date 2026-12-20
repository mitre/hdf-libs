package grype_to_hdf

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"
	"github.com/mitre/hdf-libs/hdf-mappings/go/v3/cci"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// Grype JSON report input structures

type GrypeReport struct {
	Descriptor     GrypeDescriptor `json:"descriptor"`
	Source         GrypeSource     `json:"source"`
	Distro         *GrypeDistro    `json:"distro,omitempty"`
	Matches        []GrypeMatch    `json:"matches"`
	IgnoredMatches []GrypeMatch    `json:"ignoredMatches,omitempty"`
}

type GrypeDescriptor struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Timestamp string `json:"timestamp,omitempty"`
}

type GrypeSource struct {
	Type   string      `json:"type,omitempty"`
	Target GrypeTarget `json:"target"`
}

// GrypeTarget mirrors source.target for an image scan. Grype carries the full
// scanned-image identity here; the converter previously read only userInput and
// dropped the rest. A directory scan emits target as a bare string instead, so
// only UserInput is guaranteed across scan types.
type GrypeTarget struct {
	UserInput      string       `json:"userInput,omitempty"`
	ImageID        string       `json:"imageID,omitempty"`
	ManifestDigest string       `json:"manifestDigest,omitempty"`
	RepoDigests    []string     `json:"repoDigests,omitempty"`
	Tags           []string     `json:"tags,omitempty"`
	Architecture   string       `json:"architecture,omitempty"`
	OS             string       `json:"os,omitempty"`
	Layers         []GrypeLayer `json:"layers,omitempty"`
}

// UnmarshalJSON accepts both shapes grype emits for source.target: the object of
// an image scan, and the bare string of a directory or SBOM scan (where that
// string is the scan target). A bare string populates UserInput — the one field
// guaranteed across scan types — so a directory scan no longer fails to parse.
func (t *GrypeTarget) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*t = GrypeTarget{UserInput: s}
		return nil
	}
	type grypeTargetObject GrypeTarget // avoid recursing into this method
	var obj grypeTargetObject
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	*t = GrypeTarget(obj)
	return nil
}

type GrypeLayer struct {
	Digest string `json:"digest,omitempty"`
	Size   int64  `json:"size,omitempty"`
}

type GrypeDistro struct {
	Name    string   `json:"name,omitempty"`
	Version string   `json:"version,omitempty"`
	IDLike  []string `json:"idLike,omitempty"`
}

type GrypeMatch struct {
	Vulnerability          GrypeVulnerability          `json:"vulnerability"`
	RelatedVulnerabilities []GrypeRelatedVulnerability `json:"relatedVulnerabilities,omitempty"`
	MatchDetails           []GrypeMatchDetail          `json:"matchDetails"`
	Artifact               GrypeArtifact               `json:"artifact"`

	// raw is the match exactly as Grype emitted it. Grype carries no literal
	// source snippet, so the result's rawSourceRecord is the whole match, with
	// every field the typed struct does not model and the source number tokens
	// (see exportmap.BuildJSONRawSourceRecord).
	raw json.RawMessage
}

func (m *GrypeMatch) UnmarshalJSON(data []byte) error {
	type plain GrypeMatch
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*m = GrypeMatch(p)
	m.raw = append(json.RawMessage(nil), data...)
	return nil
}

type GrypeVulnerability struct {
	ID          string      `json:"id"`
	DataSource  string      `json:"dataSource,omitempty"`
	Namespace   string      `json:"namespace,omitempty"`
	Severity    string      `json:"severity,omitempty"`
	URLs        []string    `json:"urls,omitempty"`
	Description string      `json:"description,omitempty"`
	CVSS        []GrypeCVSS `json:"cvss,omitempty"`
	Fix         *GrypeFix   `json:"fix,omitempty"`
	CWE         []string    `json:"cwe,omitempty"`
	EPSS        []GrypeEPSS `json:"epss,omitempty"`
	KEV         *GrypeKEV   `json:"kev,omitempty"`
}

// GrypeEPSS mirrors Grype's vulnerability.epss[] element shape. Grype emits
// the FIRST.org EPSS score and percentile alongside the CVE.
type GrypeEPSS struct {
	CVE        string  `json:"cve,omitempty"`
	EPSS       float64 `json:"epss,omitempty"`
	Percentile float64 `json:"percentile,omitempty"`
	Date       string  `json:"date,omitempty"`
}

// GrypeKEV mirrors Grype's vulnerability.kev block (CISA Known Exploited
// Vulnerabilities). Emitted by newer Grype versions when a CVE appears in the
// CISA KEV catalog.
type GrypeKEV struct {
	InKev     bool   `json:"inKev,omitempty"`
	DateAdded string `json:"dateAdded,omitempty"`
	DueDate   string `json:"dueDate,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

type GrypeRelatedVulnerability struct {
	ID          string      `json:"id"`
	DataSource  string      `json:"dataSource,omitempty"`
	Namespace   string      `json:"namespace,omitempty"`
	Severity    string      `json:"severity,omitempty"`
	URLs        []string    `json:"urls,omitempty"`
	Description string      `json:"description,omitempty"`
	CVSS        []GrypeCVSS `json:"cvss,omitempty"`
}

type GrypeCVSS struct {
	Source  string       `json:"source,omitempty"`
	Type    string       `json:"type,omitempty"`
	Version string       `json:"version,omitempty"`
	Vector  string       `json:"vector,omitempty"`
	Metrics *CVSSMetrics `json:"metrics,omitempty"`

	// raw is the entry exactly as Grype emitted it. The CVSS blob is echoed back
	// into a description verbatim, so re-marshaling the typed fields would silently
	// drop whatever Grype added that this struct does not model (vendorMetadata,
	// for one) and would reorder the keys away from the TypeScript converter's
	// pass-through of the same input.
	raw json.RawMessage
}

func (c *GrypeCVSS) UnmarshalJSON(data []byte) error {
	type plain GrypeCVSS
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*c = GrypeCVSS(p)
	c.raw = append(json.RawMessage(nil), data...)
	return nil
}

func (c GrypeCVSS) MarshalJSON() ([]byte, error) {
	if len(c.raw) > 0 {
		return c.raw, nil
	}
	type plain GrypeCVSS
	return json.Marshal(plain(c))
}

type CVSSMetrics struct {
	BaseScore           float64 `json:"baseScore,omitempty"`
	ExploitabilityScore float64 `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64 `json:"impactScore,omitempty"`
}

type GrypeFix struct {
	Versions []string `json:"versions,omitempty"`
	State    string   `json:"state,omitempty"` // "fixed", "unknown", "wontfix", "not-fixed"
}

type GrypeMatchDetail struct {
	Type       string                 `json:"type,omitempty"` // "exact-direct-match", "exact-indirect-match", "cpe-match"
	Matcher    string                 `json:"matcher,omitempty"`
	SearchedBy map[string]interface{} `json:"searchedBy,omitempty"`
	Found      map[string]interface{} `json:"found,omitempty"`
}

type GrypeArtifact struct {
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	Type      string          `json:"type,omitempty"` // "apk", "rpm", "deb", "npm", etc.
	Locations []GrypeLocation `json:"locations,omitempty"`
	Licenses  []string        `json:"licenses,omitempty"`
	Language  string          `json:"language,omitempty"`
	CPEs      []string        `json:"cpes,omitempty"`
	PURL      string          `json:"purl,omitempty"`
}

type GrypeLocation struct {
	Path    string `json:"path,omitempty"`
	LayerID string `json:"layerID,omitempty"`
}

// Severity to impact mapping.
// Grype maps "critical" to 0.9 (not the standard 1.0) and adds "negligible"=0.0.

var grypeAliases = map[string]float64{
	"critical":   0.9,
	"negligible": 0.0,
}

func getImpact(severity string) float64 {
	return hdfutil.SeverityToImpactWithAliases(severity, grypeAliases, 0.5)
}

func isNegligibleOrUnknown(severity string) bool {
	lower := strings.ToLower(severity)
	return lower == "negligible" || lower == "unknown" || lower == ""
}

func getDescription(vuln GrypeVulnerability, relatedVulns []GrypeRelatedVulnerability) string {
	// Use primary vulnerability description if available
	if vuln.Description != "" {
		return vuln.Description
	}

	// Fall back to related vulnerability with matching ID
	for _, related := range relatedVulns {
		if related.ID == vuln.ID && related.Description != "" {
			return related.Description
		}
	}

	return fmt.Sprintf("Vulnerability %s", vuln.ID)
}

func getFixInfo(fix *GrypeFix) string {
	if fix == nil || fix.State == "" {
		return "vulnerability is not known to be fixed in any versions"
	}

	if fix.State == "fixed" && len(fix.Versions) > 0 {
		return fmt.Sprintf("vulnerability is %s for versions %s", fix.State, strings.Join(fix.Versions, ", "))
	}

	return fmt.Sprintf("vulnerability is %s", fix.State)
}

// cvssInfo and relatedCVSS are structs rather than maps because this blob is
// embedded in a description as a string and compared verbatim against the
// TypeScript converter's output — map marshaling would sort the keys instead.
type cvssInfo struct {
	Primary []GrypeCVSS   `json:"primary,omitempty"`
	Related []relatedCVSS `json:"related,omitempty"`
}

type relatedCVSS struct {
	ID         string      `json:"id"`
	DataSource string      `json:"dataSource,omitempty"`
	CVSS       []GrypeCVSS `json:"cvss"`
}

func getCVSSInfo(vuln GrypeVulnerability, relatedVulns []GrypeRelatedVulnerability) string {
	info := cvssInfo{Primary: vuln.CVSS}

	for _, r := range relatedVulns {
		if len(r.CVSS) > 0 {
			info.Related = append(info.Related, relatedCVSS{
				ID:         r.ID,
				DataSource: r.DataSource,
				CVSS:       r.CVSS,
			})
		}
	}

	jsonBytes, err := json.Marshal(info)
	if err != nil {
		return "{}"
	}
	return string(jsonBytes)
}

func getReferences(vuln GrypeVulnerability, relatedVulns []GrypeRelatedVulnerability) []string {
	seen := make(map[string]bool)
	refs := make([]string, 0, len(vuln.URLs))

	// Dedupe while preserving first-seen order. The TS converter dedupes with a
	// Set, which iterates in insertion order; ranging a Go map here instead
	// would randomize the order on every run and never match TS.
	add := func(urls []string) {
		for _, url := range urls {
			if seen[url] {
				continue
			}
			seen[url] = true
			refs = append(refs, url)
		}
	}

	add(vuln.URLs)
	for _, related := range relatedVulns {
		add(related.URLs)
	}

	return refs
}

func buildCodeDesc(match GrypeMatch) string {
	parts := []string{
		fmt.Sprintf("Package: %s@%s", match.Artifact.Name, match.Artifact.Version),
	}

	// Package type if available
	if match.Artifact.Type != "" {
		parts = append(parts, fmt.Sprintf("Type: %s", match.Artifact.Type))
	}

	// Location if available
	if len(match.Artifact.Locations) > 0 && match.Artifact.Locations[0].Path != "" {
		parts = append(parts, fmt.Sprintf("Location: %s", match.Artifact.Locations[0].Path))
	}

	// Match type if available
	if len(match.MatchDetails) > 0 && match.MatchDetails[0].Type != "" {
		parts = append(parts, fmt.Sprintf("Match Type: %s", match.MatchDetails[0].Type))
	}

	return strings.Join(parts, " | ")
}

// cvssForMatch returns the CVSS metric sets of the match's own CVE: the
// vulnerability's cvss[] when present, otherwise those of the related entry
// with the same id (Grype puts NVD's record there for distro-namespace
// matches), as getDescription does for descriptions. A related entry with a
// different id is another vulnerability and is never used.
func cvssForMatch(vuln GrypeVulnerability, relatedVulns []GrypeRelatedVulnerability) []GrypeCVSS {
	if len(vuln.CVSS) > 0 {
		return vuln.CVSS
	}
	for _, related := range relatedVulns {
		if related.ID == vuln.ID && len(related.CVSS) > 0 {
			return related.CVSS
		}
	}
	return nil
}

// buildCvssEntries maps each CVSS metric set of the match's own CVE (see
// cvssForMatch) to a schema Cvss primitive, with the CVE id as its source.
func buildCvssEntries(vuln GrypeVulnerability, relatedVulns []GrypeRelatedVulnerability) []hdf.Cvss {
	metricSets := cvssForMatch(vuln, relatedVulns)
	if len(metricSets) == 0 {
		return nil
	}
	out := make([]hdf.Cvss, 0, len(metricSets))
	for _, c := range metricSets {
		var bs *float64
		if c.Metrics != nil {
			s := c.Metrics.BaseScore
			bs = &s
		}
		entry := shared.BuildCvss(shared.CvssInput{
			Version:    shared.CvssVersionFromString(c.Version),
			BaseScore:  bs,
			BaseVector: c.Vector,
			Source:     vuln.ID,
		})
		// Parity with the TS converter: an entry with neither score nor
		// vector cannot satisfy the schema anyOf and is skipped.
		if entry.BaseScore == nil && entry.BaseVector == nil {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// mapGrypeTypeToEcosystem translates Grype's artifact.type to the schema
// Ecosystem enum. Only the Grype spellings that differ from the PURL type
// vocabulary are listed; the rest defer to the shared resolver, which falls
// back to "generic" for anything outside the schema's enum (apk, binary,
// future types) per the schema's documented convention.
func mapGrypeTypeToEcosystem(grypeType string) hdf.Ecosystem {
	switch strings.ToLower(grypeType) {
	case "python":
		return hdf.Pypi
	case "go-module":
		return hdf.Go
	case "java-archive", "jenkins-plugin":
		return hdf.Maven
	case "dotnet":
		return hdf.Nuget
	case "rust-crate":
		return hdf.Cargo
	default:
		return shared.EcosystemFromPurlType(grypeType)
	}
}

// packageInstanceID is the per-result instance identity for a grype match: the
// matched package's purl, which is what distinguishes two entries reporting the
// same CVE. Falls back to name@version when a source omits purl (the field is
// optional in grype's schema, though every committed fixture carries it) — the
// same identity twistlock uses, whose source has no purl at all. Returns "" when
// the artifact names nothing at all, so the caller leaves both fields unset
// rather than emitting an empty identity.
func packageInstanceID(a GrypeArtifact) string {
	return shared.PackageInstanceID(a.PURL, a.Name, a.Version)
}

// buildAffectedPackages produces a single AffectedPackage from the match's
// artifact block. Grype emits one artifact per match, so the slice always has
// exactly one entry. The first cpes[] element is used (Grype lists multiple
// CPE variations from its alias generator; the first is the canonical form
// matching the package's primary vendor:product identity).
func buildAffectedPackages(match GrypeMatch, sourceType string) []hdf.AffectedPackage {
	artifact := match.Artifact
	opts := shared.AffectedPackageOptions{
		Name:      artifact.Name,
		Version:   artifact.Version,
		Ecosystem: mapGrypeTypeToEcosystem(artifact.Type),
		Purl:      artifact.PURL,
	}
	if len(artifact.CPEs) > 0 {
		opts.CPE = artifact.CPEs[0]
	}
	if match.Vulnerability.Fix != nil && match.Vulnerability.Fix.State == "fixed" && len(match.Vulnerability.Fix.Versions) > 0 {
		opts.FixedInVersion = match.Vulnerability.Fix.Versions[0]
	}
	pkg := shared.BuildAffectedPackage(opts)
	if pkg == nil {
		return nil
	}
	pkg.Locations = buildPackageLocations(artifact.Locations, sourceType)
	return []hdf.AffectedPackage{*pkg}
}

// buildPackageLocations maps artifact.locations by source.type: a directory
// scan's paths are in the source tree, an image scan's inside the image. Any
// other source type does not say which, so nothing is carried.
func buildPackageLocations(locations []GrypeLocation, sourceType string) []hdf.PackageLocation {
	var context hdf.PackageLocationContext
	switch sourceType {
	case "directory":
		context = hdf.SourceTree
	case "image":
		context = hdf.PackageLocationContextContainerImage
	default:
		return nil
	}
	var out []hdf.PackageLocation
	for _, loc := range locations {
		if loc.Path == "" {
			continue
		}
		entry := hdf.PackageLocation{Path: loc.Path, Context: context}
		if context == hdf.PackageLocationContextContainerImage && loc.LayerID != "" {
			entry.LayerID = hdfutil.Ptr(loc.LayerID)
		}
		out = append(out, entry)
	}
	return out
}

// cweIDPattern matches valid CWE-N identifiers per the MITRE catalog. N is a
// positive integer with no leading zeros.
var cweIDPattern = regexp.MustCompile(`^CWE-[1-9]\d*$`)

// extractCWE filters a Grype-emitted vulnerability.cwe array down to valid
// canonical CWE-N entries. Malformed entries ("CWE-0", "CWE-bogus", "junk")
// are dropped silently — the schema layer would reject them anyway.
func extractCWE(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		if cweIDPattern.MatchString(c) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// buildEpss picks the most-recent EPSS entry from vulnerability.epss[].
// Grype's EPSS array is typically ordered newest-first; we trust that order
// and take element 0 when present.
func buildEpss(epssEntries []GrypeEPSS) *hdf.Epss {
	if len(epssEntries) == 0 {
		return nil
	}
	e := epssEntries[0]
	if e.Date == "" {
		return nil
	}
	return &hdf.Epss{
		Score:      e.EPSS,
		Percentile: e.Percentile,
		Date:       e.Date,
	}
}

// buildKev maps Grype's optional vulnerability.kev block to the schema Kev
// primitive. Returns nil when the block is absent.
func buildKev(k *GrypeKEV) *hdf.Kev {
	if k == nil {
		return nil
	}
	out := &hdf.Kev{InKev: k.InKev}
	if k.DateAdded != "" {
		d := k.DateAdded
		out.DateAdded = &d
	}
	if k.DueDate != "" {
		d := k.DueDate
		out.DueDate = &d
	}
	if k.Notes != "" {
		n := k.Notes
		out.Notes = &n
	}
	return out
}

func convertMatchToRequirement(match GrypeMatch, isIgnored bool, targetName, sourceType string, startTime time.Time, sourcePointer string) hdf.EvaluatedRequirement {
	vuln := match.Vulnerability
	cveID := vuln.ID
	severity := vuln.Severity
	impact := getImpact(severity)
	description := getDescription(vuln, match.RelatedVulnerabilities)
	fixInfo := getFixInfo(vuln.Fix)
	cvssInfo := getCVSSInfo(vuln, match.RelatedVulnerabilities)
	refs := getReferences(vuln, match.RelatedVulnerabilities)

	// Determine status. Severity never changes it (unknown-severity
	// convention): a detected vulnerability is failed regardless of rating
	// confidence; only the ignore-rules triage axis differs. An ignore rule
	// suppresses evaluation rather than adjudicating a verdict, so there is no
	// verdict to override — the claim belongs in results[] as notApplicable.
	var status hdf.ResultStatus
	if isIgnored {
		status = hdf.NotApplicable
	} else {
		status = hdf.Failed
	}

	// Build result message
	messageParts := []string{}
	if isIgnored {
		messageParts = append(messageParts, "This vulnerability was ignored by configured rules.")
	}
	if isNegligibleOrUnknown(severity) && !isIgnored {
		messageParts = append(messageParts, "Manual review required because a Grype rating severity is set to `negligible` or `unknown`.")
	}
	if severity != "" {
		messageParts = append(messageParts, fmt.Sprintf("Severity: %s", severity))
	} else {
		messageParts = append(messageParts, "Severity: unknown")
	}
	messageParts = append(messageParts, fixInfo)
	message := strings.Join(messageParts, " ")

	result := hdf.RequirementResult{
		Status:    status,
		CodeDesc:  buildCodeDesc(match),
		Message:   &message,
		StartTime: startTime,
	}
	// Both fields or neither: an artifact that names nothing gets no identity
	// rather than an empty-string resourceId, matching every other converter.
	if id := packageInstanceID(match.Artifact); id != "" {
		result.Resource = hdfutil.Ptr("package")
		result.ResourceID = hdfutil.Ptr(id)
	}

	// The match that produced this result, carried on the RESULT per ADR-0017 §5
	// — which is where it has to live, because one CVE against two packages is
	// two matches, and roll-up's first-wins on `code` would otherwise discard
	// the second. `code` stays absent — Grype runs no executable check — and the
	// v2 downgrade reconstructs its CODE tab from this record.
	result.RawSourceRecord = exportmap.BuildJSONRawSourceRecord(match.raw, sourcePointer, exportmap.RecordIndented)

	// Get CCI tags from curated NIST → CCI mapping
	cciTags := cci.NISTToCCI(shared.DefaultStaticAnalysisNIST)

	// Build tags - only include cci if not empty
	tags := shared.BuildNISTCCITags(shared.DefaultStaticAnalysisNIST, cciTags)
	shared.MarkUnratedSeverity(tags, severity)

	// Build requirement ID
	requirementID := buildRequirementID(cveID, isIgnored)

	// Build descriptions
	descriptions := []hdf.Description{
		{Label: "default", Data: description},
		{Label: "fix", Data: fixInfo},
		{Label: "check", Data: cvssInfo},
	}

	// Build refs (not a pointer)
	var hdfRefs []hdf.Reference
	if len(refs) > 0 {
		hdfRefs = make([]hdf.Reference, len(refs))
		for i, url := range refs {
			urlCopy := url
			hdfRefs[i] = hdf.Reference{URL: &urlCopy}
		}
	}

	title := fmt.Sprintf("Grype found a vulnerability to %s in %s", cveID, targetName)

	requirement := hdf.EvaluatedRequirement{
		ID:                 requirementID,
		Title:              &title,
		Impact:             impact,
		Results:            []hdf.RequirementResult{result},
		Tags:               tags,
		Descriptions:       descriptions,
		Refs:               hdfRefs,
		ControlType:        shared.DeriveControlTypeFromTags(shared.DefaultStaticAnalysisNIST),
		VerificationMethod: hdfutil.Ptr(hdf.VerificationMethodEnumAutomated),
		Cvss:               buildCvssEntries(vuln, match.RelatedVulnerabilities),
		AffectedPackages:   buildAffectedPackages(match, sourceType),
		Cwe:                extractCWE(vuln.CWE),
		Epss:               buildEpss(vuln.EPSS),
		Kev:                buildKev(vuln.KEV),
	}

	return requirement
}

// buildComponent surfaces the scan target's identity into a top-level HDF
// component. An image scan yields a containerImage component carrying the image
// digest, id, and distro OS; anything without image identity (e.g. a directory
// scan) falls back to a bare artifact component named for the scan target.
func buildComponent(report GrypeReport, targetName string) hdf.Component {
	t := report.Source.Target
	isImage := t.ImageID != "" || t.ManifestDigest != "" || len(t.RepoDigests) > 0 || len(t.Tags) > 0
	if !isImage {
		return hdf.Component{Name: targetName, Type: hdf.Artifact}
	}

	firstRepoDigest := firstNonEmpty(t.RepoDigests)
	firstTag := firstNonEmpty(t.Tags)

	name := firstRepoDigest
	if name == "" {
		name = firstTag
	}
	if name == "" {
		name = t.ImageID
	}

	component := hdf.Component{Name: name, Type: hdf.TargetTypeContainerImage}
	if t.ImageID != "" {
		component.ImageID = hdfutil.Ptr(t.ImageID)
	}
	// Image the container was started from: a repoDigest pins it exactly; a tag
	// is the fallback when the scan carries no repoDigest.
	if image := firstRepoDigest; image != "" {
		component.Image = hdfutil.Ptr(image)
	} else if firstTag != "" {
		component.Image = hdfutil.Ptr(firstTag)
	}
	if report.Distro != nil {
		if report.Distro.Name != "" {
			component.OSName = hdfutil.Ptr(report.Distro.Name)
		}
		if report.Distro.Version != "" {
			component.OSVersion = hdfutil.Ptr(report.Distro.Version)
		}
	}
	if integrity := shared.DigestToChecksums(t.ManifestDigest); len(integrity) > 0 {
		component.Integrity = integrity
	}
	if t.Architecture != "" {
		component.Labels = map[string]string{"architecture": t.Architecture}
	}
	return component
}

func firstNonEmpty(values []string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// parseInput applies the converter's input guards and decodes the report.
// ConvertGrypeToHDF and ExpectedRequirementCount share it so they accept and
// reject exactly the same inputs.
func parseInput(input []byte) (*GrypeReport, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("grype: empty input")
	}
	if err := shared.ValidateJSONSize(input, "grype", 0); err != nil {
		return nil, fmt.Errorf("grype: %w", err)
	}

	var grypeData GrypeReport
	if err := json.Unmarshal(input, &grypeData); err != nil {
		return nil, fmt.Errorf("invalid Grype JSON: %w", err)
	}
	return &grypeData, nil
}

// buildRequirementID is the one place the requirement id is spelled. Roll-up
// groups on it and ExpectedRequirementCount counts distinct values of it, so a
// second expression here would let the declared count and the emitted output
// disagree. The ignored-match prefix matters: an ignored match sharing a CVE
// with a regular one is a DIFFERENT requirement, not a duplicate of it.
func buildRequirementID(cveID string, isIgnored bool) string {
	if isIgnored {
		return fmt.Sprintf("Grype-Ignored-Match/%s", cveID)
	}
	return fmt.Sprintf("Grype/%s", cveID)
}

// ExpectedRequirementCount states how many requirements the input must convert
// to: one per matches[] entry plus one per ignoredMatches[] entry, each array
// within its own size limit, or one no-findings requirement when both are empty.
func ExpectedRequirementCount(input []byte) (int, string, error) {
	const unit = "distinct grype vulnerability ids"
	report, err := parseInput(input)
	if err != nil {
		return 0, unit, err
	}
	limitedMatches, _ := hdfutil.LimitSlice(report.Matches, 0)
	limitedIgnored, _ := hdfutil.LimitSlice(report.IgnoredMatches, 0)

	// Roll-up emits one requirement per id, so the requirement count is the
	// number of DISTINCT ids — not the number of findings, which is what
	// ExpectedResultCount measures. The id must be derived the same way the
	// converter derives it, prefix included, or an ignored match that shares a
	// CVE with a regular one would be counted once instead of twice.
	ids := make(map[string]bool, len(limitedMatches)+len(limitedIgnored))
	for _, m := range limitedMatches {
		ids[buildRequirementID(m.Vulnerability.ID, false)] = true
	}
	for _, m := range limitedIgnored {
		ids[buildRequirementID(m.Vulnerability.ID, true)] = true
	}
	count := len(ids)
	if count == 0 {
		count = 1 // the no-findings placeholder
	}
	return count, unit, nil
}

// ExpectedResultCount is the raw-finding relation ADR-0017 §6 makes mandatory
// for a rolled-up converter: roll-up moves the finding count off the
// requirements, so only this still catches a silently dropped match.
func ExpectedResultCount(input []byte) (int, string, error) {
	const unit = "grype matches and ignored matches"
	report, err := parseInput(input)
	if err != nil {
		return 0, unit, err
	}
	limitedMatches, _ := hdfutil.LimitSlice(report.Matches, 0)
	limitedIgnored, _ := hdfutil.LimitSlice(report.IgnoredMatches, 0)
	count := len(limitedMatches) + len(limitedIgnored)
	if count == 0 {
		count = 1 // the no-findings placeholder carries one result
	}
	return count, unit, nil
}

// ConvertGrypeToHDF converts Grype JSON to HDF
func ConvertGrypeToHDF(input []byte, converterVersion string) (*hdf.HDFResults, error) {
	report, err := parseInput(input)
	if err != nil {
		return nil, err
	}
	grypeData := *report

	// Calculate checksum of input data
	resultsChecksum := shared.InputChecksum(input)

	// Build baseline name from source
	targetName := grypeData.Source.Target.UserInput
	if targetName == "" {
		targetName = "Grype Scan"
	}

	// The scan timestamp anchors every result's start_time; a valid Go zero time is
	// the schema-safe fallback when Grype omits descriptor.timestamp.
	var scanTime *time.Time
	if grypeData.Descriptor.Timestamp != "" {
		if parsed := hdfutil.ParseTimestamp(grypeData.Descriptor.Timestamp); !parsed.IsZero() {
			scanTime = &parsed
		}
	}
	resultStart := time.Time{}
	if scanTime != nil {
		resultStart = *scanTime
	}

	// Build requirements from matches
	requirements := []hdf.EvaluatedRequirement{}

	// Process regular matches
	limitedMatches := shared.LimitSliceWithWarning(grypeData.Matches, 0, "match")
	for i, match := range limitedMatches {
		requirements = append(requirements, convertMatchToRequirement(match, false, targetName, grypeData.Source.Type, resultStart, fmt.Sprintf("/matches/%d", i)))
	}

	// Process ignored matches
	limitedIgnored := shared.LimitSliceWithWarning(grypeData.IgnoredMatches, 0, "ignored match")
	for i, match := range limitedIgnored {
		requirements = append(requirements, convertMatchToRequirement(match, true, targetName, grypeData.Source.Type, resultStart, fmt.Sprintf("/ignoredMatches/%d", i)))
	}

	// One requirement per CVE, one result per affected package: Grype reports a
	// CVE once per matched package, which is one requirement with several results
	// rather than several requirements sharing an id. Grype emits a single
	// baseline, so this slice is that baseline's — which is the helper's contract.
	requirements = shared.RollUpRequirements(requirements)

	if len(requirements) == 0 {
		requirements = []hdf.EvaluatedRequirement{
			shared.BuildNoFindingsRequirement(
				"grype-no-findings",
				fmt.Sprintf("Grype scanned %s and reported zero vulnerable components.", targetName),
				time.Now().UTC(),
			),
		}
	}

	// Create baseline
	baseline := hdf.EvaluatedBaseline{
		Name:            targetName,
		Requirements:    requirements,
		ResultsChecksum: resultsChecksum,
	}

	// Build target component from scan source (image identity when present)
	target := buildComponent(grypeData, targetName)

	// Build HDF results
	hdfResult := shared.BuildHDFResults(shared.HDFResultsOptions{
		GeneratorName:    "grype-to-hdf",
		ConverterVersion: converterVersion,
		ToolName:         "Grype",
		ToolVersion:      grypeData.Descriptor.Version,
		Baselines:        []hdf.EvaluatedBaseline{baseline},
		Components:       []hdf.Component{target},
		Timestamp:        scanTime,
	})

	return hdfResult, nil
}
