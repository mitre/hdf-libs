package gitlab_to_hdf

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"
	"github.com/mitre/hdf-libs/hdf-mappings/go/v3/cci"
	"github.com/mitre/hdf-libs/hdf-mappings/go/v3/cwe"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// --- GitLab Security Report input structures ---

// GitLabReport is the top-level GitLab security report JSON object.
type GitLabReport struct {
	Version         string                `json:"version,omitempty"`
	Scan            *GitLabScan           `json:"scan,omitempty"`
	Vulnerabilities []GitLabVulnerability `json:"vulnerabilities"`
	Remediations    []GitLabRemediation   `json:"remediations,omitempty"`
}

// GitLabScan describes the scan that produced the report.
type GitLabScan struct {
	Analyzer  *GitLabTool `json:"analyzer,omitempty"`
	Scanner   *GitLabTool `json:"scanner,omitempty"`
	StartTime string      `json:"start_time,omitempty"`
	EndTime   string      `json:"end_time,omitempty"`
	Status    string      `json:"status,omitempty"`
	Type      string      `json:"type,omitempty"`
}

// GitLabTool describes an analyzer or scanner.
type GitLabTool struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

// GitLabVulnerability is a single finding in the report.
type GitLabVulnerability struct {
	ID          string             `json:"id"`
	Name        string             `json:"name,omitempty"`
	Description string             `json:"description,omitempty"`
	Severity    string             `json:"severity,omitempty"`
	Solution    string             `json:"solution,omitempty"`
	Identifiers []GitLabIdentifier `json:"identifiers,omitempty"`
	Location    *GitLabLocation    `json:"location,omitempty"`
	Links       []GitLabLink       `json:"links,omitempty"`
	CVSSVectors []GitLabCVSSVector `json:"cvss_vectors,omitempty"`
	Details     carriedDetails     `json:"details,omitempty"`

	// raw is the vulnerability as read, kept in its result's rawSourceRecord with
	// every field the typed struct drops (links, identifiers[].url, location detail).
	raw json.RawMessage
}

func (v *GitLabVulnerability) UnmarshalJSON(data []byte) error {
	type plain GitLabVulnerability
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*v = GitLabVulnerability(p)
	v.raw = append(json.RawMessage(nil), data...)
	return nil
}

// GitLabIdentifier is a vulnerability identifier (CWE, CVE, etc.).
type GitLabIdentifier struct {
	Type  string `json:"type,omitempty"`
	Name  string `json:"name,omitempty"`
	Value string `json:"value,omitempty"`
	URL   string `json:"url,omitempty"`
}

// GitLabCVSSVector is one vendor's CVSS vector for a vulnerability.
type GitLabCVSSVector struct {
	Vendor string `json:"vendor,omitempty"`
	Vector string `json:"vector,omitempty"`
}

// GitLabLocation describes where a vulnerability was found.
// The "method" field is polymorphic: for SAST it's the code method name,
// for DAST it's the HTTP method. Same JSON key, different semantics per scan type.
type GitLabLocation struct {
	File            string            `json:"file,omitempty"`
	StartLine       *int              `json:"start_line,omitempty"`
	EndLine         *int              `json:"end_line,omitempty"`
	Class           string            `json:"class,omitempty"`
	Method          string            `json:"method,omitempty"`
	Hostname        string            `json:"hostname,omitempty"`
	Path            string            `json:"path,omitempty"`
	Param           string            `json:"param,omitempty"`
	Image           string            `json:"image,omitempty"`
	OperatingSystem string            `json:"operating_system,omitempty"`
	Dependency      *GitLabDependency `json:"dependency,omitempty"`
}

// GitLabDependency describes a dependency in the location.
type GitLabDependency struct {
	Package *GitLabPackage `json:"package,omitempty"`
	Version string         `json:"version,omitempty"`
}

// GitLabPackage describes a package name.
type GitLabPackage struct {
	Name string `json:"name,omitempty"`
}

// GitLabLink is a reference URL.
type GitLabLink struct {
	URL string `json:"url,omitempty"`
}

// GitLabRemediation describes an available fix.
type GitLabRemediation struct {
	Fixes   []GitLabFix `json:"fixes,omitempty"`
	Summary string      `json:"summary,omitempty"`
	Diff    string      `json:"diff,omitempty"`
}

// GitLabFix identifies which vulnerability a remediation fixes.
type GitLabFix struct {
	ID  string `json:"id,omitempty"`
	CVE string `json:"cve,omitempty"`
}

// --- Severity to impact ---

func severityToImpact(severity string) float64 {
	return hdfutil.SeverityToImpact(severity, 0.5)
}

// --- Scan type to target type ---

func scanTypeToTargetType(scanType string) hdf.TargetType {
	switch scanType {
	case "dast":
		return hdf.Application
	case "container_scanning":
		return hdf.TargetTypeContainerImage
	default:
		return hdf.Repository
	}
}

// --- Scan type label ---

func scanTypeLabel(scanType string) string {
	labels := map[string]string{
		"sast":                "SAST",
		"dast":                "DAST",
		"dependency_scanning": "Dependency Scanning",
		"container_scanning":  "Container Scanning",
		"secret_detection":    "Secret Detection",
		"api_fuzzing":         "API Fuzzing",
	}
	if label, ok := labels[scanType]; ok {
		return label
	}
	return strings.ToUpper(scanType)
}

// --- NIST tag building ---

func buildNistTags(identifiers []GitLabIdentifier) []string {
	seen := make(map[string]bool)
	var controls []string
	for _, id := range identifiers {
		if strings.EqualFold(id.Type, "cwe") && id.Value != "" {
			for _, ctrl := range cwe.NISTControls(id.Value) {
				if !seen[ctrl] {
					seen[ctrl] = true
					controls = append(controls, ctrl)
				}
			}
		}
	}
	if len(controls) > 0 {
		return controls
	}
	return shared.DefaultStaticAnalysisNIST
}

// buildRefs collects external reference URLs for a vulnerability from its
// links[] and identifiers[] (e.g. CWE/CVE pages), de-duplicated so a URL that
// appears in both never shows up twice. Returns nil when the source carries none.
func buildRefs(vuln GitLabVulnerability) []hdf.Reference {
	var refs []hdf.Reference
	seen := make(map[string]bool)
	appendURL := func(u string) {
		if u == "" || seen[u] {
			return
		}
		seen[u] = true
		urlCopy := u
		refs = append(refs, hdf.Reference{URL: &urlCopy})
	}
	for _, link := range vuln.Links {
		appendURL(link.URL)
	}
	for _, id := range vuln.Identifiers {
		appendURL(id.URL)
	}
	return refs
}

// buildRemediationMap maps a vulnerability identifier (matched via a
// remediation's fixes[].id or fixes[].cve) to the remediation summary text.
// A remediation with no summary carries no guidance and is skipped.
func buildRemediationMap(remediations []GitLabRemediation) map[string][]string {
	result := make(map[string][]string)
	for _, rem := range remediations {
		if rem.Summary == "" {
			continue
		}
		for _, fix := range rem.Fixes {
			for _, key := range []string{fix.ID, fix.CVE} {
				if key != "" {
					result[key] = append(result[key], rem.Summary)
				}
			}
		}
	}
	return result
}

// --- Collect identifier tags ---

func collectIdentifierExtras(identifiers []GitLabIdentifier) map[string]interface{} {
	result := make(map[string][]string)
	for _, id := range identifiers {
		if id.Type != "" && id.Value != "" {
			key := strings.ToLower(id.Type)
			result[key] = append(result[key], id.Value)
		}
	}
	extras := make(map[string]interface{})
	for k, v := range result {
		extras[k] = hdfutil.StringsToInterfaces(v)
	}
	return extras
}

// buildSourceLocation promotes a finding's file locus into the structured
// requirement.sourceLocation field (machine-addressable, distinct from the
// codeDesc freetext). Ref is the source file path; Line is the start line,
// falling back to end_line only when start_line is absent. Returns nil when the
// location carries no file (e.g. DAST URL findings) so the field is omitted.
func buildSourceLocation(loc *GitLabLocation) *hdf.SourceLocation {
	if loc == nil || loc.File == "" {
		return nil
	}
	ref := loc.File
	sl := &hdf.SourceLocation{Ref: &ref}
	line := loc.StartLine
	if line == nil {
		line = loc.EndLine
	}
	if line != nil {
		l := float64(*line)
		sl.Line = &l
	}
	return sl
}

// --- Build code description by scan type ---

func buildCodeDesc(scanType string, loc *GitLabLocation) string {
	if loc == nil {
		return ""
	}

	switch scanType {
	case "sast", "secret_detection":
		return buildSASTCodeDesc(loc)
	case "dast":
		return buildDASTCodeDesc(loc)
	case "dependency_scanning":
		return buildDepScanCodeDesc(loc)
	case "container_scanning":
		return buildContainerCodeDesc(loc)
	default:
		raw, _ := json.Marshal(loc)
		return fmt.Sprintf("Location: %s", string(raw))
	}
}

func buildSASTCodeDesc(loc *GitLabLocation) string {
	var parts []string
	if loc.File != "" {
		parts = append(parts, fmt.Sprintf("File: %s", loc.File))
	}
	if loc.StartLine != nil {
		if loc.EndLine != nil && *loc.EndLine != *loc.StartLine {
			parts = append(parts, fmt.Sprintf("Line: %d-%d", *loc.StartLine, *loc.EndLine))
		} else {
			parts = append(parts, fmt.Sprintf("Line: %d", *loc.StartLine))
		}
	}
	if loc.Class != "" {
		parts = append(parts, fmt.Sprintf("Class: %s", loc.Class))
	}
	if loc.Method != "" {
		parts = append(parts, fmt.Sprintf("Method: %s", loc.Method))
	}
	return strings.Join(parts, " | ")
}

func buildDASTCodeDesc(loc *GitLabLocation) string {
	var parts []string
	if loc.Hostname != "" {
		url := loc.Hostname
		if loc.Path != "" {
			url += loc.Path
		}
		parts = append(parts, fmt.Sprintf("URL: %s", url))
	}
	if loc.Method != "" {
		parts = append(parts, fmt.Sprintf("Method: %s", loc.Method))
	}
	if loc.Param != "" {
		parts = append(parts, fmt.Sprintf("Param: %s", loc.Param))
	}
	return strings.Join(parts, " | ")
}

func buildDepScanCodeDesc(loc *GitLabLocation) string {
	var parts []string
	if loc.File != "" {
		parts = append(parts, fmt.Sprintf("File: %s", loc.File))
	}
	if loc.Dependency != nil && loc.Dependency.Package != nil && loc.Dependency.Package.Name != "" {
		pkg := loc.Dependency.Package.Name
		if loc.Dependency.Version != "" {
			pkg += "@" + loc.Dependency.Version
		}
		parts = append(parts, fmt.Sprintf("Package: %s", pkg))
	}
	return strings.Join(parts, " | ")
}

func buildContainerCodeDesc(loc *GitLabLocation) string {
	var parts []string
	if loc.Image != "" {
		parts = append(parts, fmt.Sprintf("Image: %s", loc.Image))
	}
	if loc.Dependency != nil && loc.Dependency.Package != nil && loc.Dependency.Package.Name != "" {
		pkg := loc.Dependency.Package.Name
		if loc.Dependency.Version != "" {
			pkg += "@" + loc.Dependency.Version
		}
		parts = append(parts, fmt.Sprintf("Package: %s", pkg))
	}
	return strings.Join(parts, " | ")
}

// parseInput applies the converter's input guards and decodes the report.
// ConvertGitlabToHDF and ExpectedRequirementCount share it so they accept and
// reject exactly the same inputs.
func parseInput(input []byte) (*GitLabReport, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	if err := shared.ValidateJSONSize(input, "gitlab", 0); err != nil {
		return nil, fmt.Errorf("gitlab: %w", err)
	}

	var report GitLabReport
	if err := json.Unmarshal(input, &report); err != nil {
		return nil, fmt.Errorf("invalid GitLab JSON: %w", err)
	}
	return &report, nil
}

// ExpectedRequirementCount states how many requirements the input must convert
// to: one per vulnerabilities[] entry within the size limit, except that the
// entries carrying one valid details["hdf"] requirement count once (ADR-0027
// §5); or one no-findings requirement when the array is empty or absent.
func ExpectedRequirementCount(input []byte) (int, string, error) {
	const unit = "GitLab vulnerabilities, a requirement several carry counted once"
	report, err := parseInput(input)
	if err != nil {
		return 0, unit, err
	}
	limited, _ := hdfutil.LimitSlice(report.Vulnerabilities, 0)
	count := 0
	plan := newCarriagePlan()
	for _, vuln := range limited {
		req, key, _ := decodeCarried(vuln)
		if plan.converts(vuln, req, key) {
			count++
		}
	}
	if count == 0 {
		count = 1
	}
	return count, unit, nil
}

// Options are the reader's choices.
type Options struct {
	// TrustReportOverrides keeps the override fields of a requirement carried in
	// details["hdf"], which are otherwise dropped (ADR-0027 §5).
	TrustReportOverrides bool
}

// ConvertGitlabToHDF converts a GitLab Security Report JSON to HDF Results,
// dropping the overrides a carried requirement brings.
func ConvertGitlabToHDF(input []byte, converterVersion string) (*hdf.HDFResults, error) {
	return ConvertGitlabToHDFWithOptions(input, converterVersion, Options{})
}

// ConvertGitlabToHDFWithOptions is ConvertGitlabToHDF with the reader's options.
func ConvertGitlabToHDFWithOptions(input []byte, converterVersion string, opts Options) (*hdf.HDFResults, error) {
	report, err := parseInput(input)
	if err != nil {
		return nil, err
	}

	resultsChecksum := shared.InputChecksum(input)
	meta := readScanMeta(report.Scan)
	limitedVulns := shared.LimitSliceWithWarning(report.Vulnerabilities, 0, "vulnerability")

	remediationMap := buildRemediationMap(report.Remediations)
	carriage := readCarriage(input)

	var requirements []hdf.EvaluatedRequirement
	plan := newCarriagePlan()
	dropped := droppedOverrides{}

	for n, vuln := range limitedVulns {
		carried, key := carriedRequirement(vuln)
		if !plan.converts(vuln, carried, key) {
			continue
		}
		if carried == nil {
			requirements = append(requirements, vulnRequirement(vuln, n, meta, remediationMap[vuln.ID], carriage))
			continue
		}
		if !opts.TrustReportOverrides {
			dropped.from(carried)
		}
		requirements = append(requirements, *carried)
	}

	label := scanTypeLabel(meta.scanType)
	if len(requirements) == 0 {
		requirements = []hdf.EvaluatedRequirement{noFindings(meta, label)}
	}

	baselineTitle := fmt.Sprintf("GitLab %s Security Scan", label)
	summary := fmt.Sprintf("Scanner: %s", meta.scannerName)
	if meta.scannerVersion != "" {
		summary += fmt.Sprintf(" v%s", meta.scannerVersion)
	}
	scanLabel := "GitLab Security Scan"

	baseline := hdf.EvaluatedBaseline{
		Name:            scanLabel,
		Title:           &baselineTitle,
		Summary:         &summary,
		Requirements:    requirements,
		ResultsChecksum: resultsChecksum,
	}

	targets := imageComponents(meta.scanType, limitedVulns)
	if len(targets) == 0 {
		targets = []hdf.Component{{Name: meta.scannerName, Type: scanTypeToTargetType(meta.scanType)}}
	}
	dropped.warn()

	hdfResult := shared.BuildHDFResults(shared.HDFResultsOptions{
		GeneratorName:    "gitlab-to-hdf",
		ConverterVersion: converterVersion,
		ToolName:         meta.scannerName,
		ToolVersion:      meta.scannerVersion,
		Baselines:        []hdf.EvaluatedBaseline{baseline},
		Components:       targets,
		Timestamp:        scanEndTime(report.Scan),
	})
	hdfResult.Extensions = carriage.passthrough()

	return hdfResult, nil
}

// scanMeta is what the report's scan says about the run, with the reader's defaults.
type scanMeta struct {
	scanType, scannerName, scannerVersion, startTime string
}

func readScanMeta(scan *GitLabScan) scanMeta {
	meta := scanMeta{scanType: "sast", scannerName: "GitLab Security Scanner"}
	if scan == nil {
		return meta
	}
	if scan.Type != "" {
		meta.scanType = scan.Type
	}
	if scan.Scanner != nil {
		if scan.Scanner.Name != "" {
			meta.scannerName = scan.Scanner.Name
		}
		meta.scannerVersion = scan.Scanner.Version
	}
	meta.startTime = scan.StartTime
	return meta
}

// vulnRequirement is the requirement one GitLab vulnerability becomes; n is its
// index in the report, which the raw record's pointer names.
func vulnRequirement(vuln GitLabVulnerability, n int, meta scanMeta, remediations []string, carriage reportCarriage) hdf.EvaluatedRequirement {
	nistTags := buildNistTags(vuln.Identifiers)
	result := hdf.RequirementResult{
		Status:          hdf.Failed,
		CodeDesc:        buildCodeDesc(meta.scanType, vuln.Location),
		RawSourceRecord: exportmap.BuildJSONRawSourceRecord(vuln.raw, fmt.Sprintf("/vulnerabilities/%d", n), exportmap.RecordIndented),
	}
	if meta.startTime != "" {
		if ts := hdfutil.ParseTimestamp(meta.startTime); !ts.IsZero() {
			result.StartTime = ts
		}
	}
	title := vuln.Name
	if title == "" {
		title = vuln.ID
	}
	// The default description stays empty, not vuln.Name: the source carried none.
	return hdf.EvaluatedRequirement{
		ID:                 vuln.ID,
		Title:              &title,
		Impact:             severityToImpact(vuln.Severity),
		Results:            []hdf.RequirementResult{result},
		Tags:               vulnTags(vuln, nistTags),
		Descriptions:       shared.EnsureDefaultDescription(vulnDescriptions(vuln, remediations), ""),
		Refs:               buildRefs(vuln),
		ControlType:        shared.DeriveControlTypeFromTags(nistTags),
		VerificationMethod: hdfutil.Ptr(hdf.VerificationMethodEnumAutomated),
		SourceLocation:     buildSourceLocation(vuln.Location),
		AffectedPackages:   carriage.affectedPackages(vuln.Location),
		Cvss:               cvssFromVectors(vuln.CVSSVectors, cveIdentifier(vuln.Identifiers)),
	}
}

// cvssFromVectors maps each cvss_vectors entry, in GitLab's order, to a CVSS entry
// scored from its vector. source is the CVE the score belongs to, never the
// vendor; HDF has no field for who issued a score yet.
func cvssFromVectors(vectors []GitLabCVSSVector, cve string) []hdf.Cvss {
	var out []hdf.Cvss
	for _, v := range vectors {
		if v.Vector == "" {
			continue
		}
		out = append(out, shared.BuildCvss(shared.CvssInput{
			Version:    shared.CvssVersionFromVector(v.Vector),
			BaseVector: v.Vector,
			Source:     cve,
		}))
	}
	return out
}

func cveIdentifier(identifiers []GitLabIdentifier) string {
	for _, id := range identifiers {
		if strings.EqualFold(id.Type, "cve") && id.Value != "" {
			return id.Value
		}
	}
	return ""
}

func vulnTags(vuln GitLabVulnerability, nistTags []string) map[string]interface{} {
	cciTags := cci.NISTToCCI(nistTags)
	extras := collectIdentifierExtras(vuln.Identifiers)
	var tags map[string]interface{}
	if len(extras) > 0 {
		tags = shared.BuildNISTCCITagsWithExtras(nistTags, cciTags, extras)
	} else {
		tags = shared.BuildNISTCCITags(nistTags, cciTags)
	}
	shared.MarkUnratedSeverity(tags, vuln.Severity)
	return tags
}

// vulnDescriptions are the description, the solution as fix, and each distinct
// remediation summary.
func vulnDescriptions(vuln GitLabVulnerability, remediations []string) []hdf.Description {
	var descriptions []hdf.Description
	if vuln.Description != "" {
		descriptions = append(descriptions, hdf.Description{Label: "default", Data: vuln.Description})
	}
	if vuln.Solution != "" {
		descriptions = append(descriptions, hdf.Description{Label: "fix", Data: vuln.Solution})
	}
	seen := make(map[string]bool)
	for _, summary := range remediations {
		if seen[summary] {
			continue
		}
		seen[summary] = true
		descriptions = append(descriptions, hdf.Description{Label: "remediation", Data: summary})
	}
	return descriptions
}

func noFindings(meta scanMeta, label string) hdf.EvaluatedRequirement {
	ts := time.Now().UTC()
	if meta.startTime != "" {
		if parsed := hdfutil.ParseTimestamp(meta.startTime); !parsed.IsZero() {
			ts = parsed
		}
	}
	return shared.BuildNoFindingsRequirement(
		"gitlab-no-findings",
		fmt.Sprintf("GitLab %s scan via %s reported zero findings.", label, meta.scannerName),
		ts,
	)
}

// scanEndTime is the scan's end time, the document timestamp, when it parses.
func scanEndTime(scan *GitLabScan) *time.Time {
	if scan == nil || scan.EndTime == "" {
		return nil
	}
	ts := hdfutil.ParseTimestamp(scan.EndTime)
	if ts.IsZero() {
		return nil
	}
	return &ts
}
