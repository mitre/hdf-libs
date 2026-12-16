package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/spf13/cobra"

	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
)

// Global flag variables for list command (used by runList).
var (
	statusFilter       string
	showAll            bool
	listExpiringWithin int
)

// defaultExpiringWithinDays is the summary's "expiring soon" window.
const defaultExpiringWithinDays = 30

// NewListCmd creates a new list command with fresh state.
func NewListCmd() *cobra.Command {
	var (
		localStatusFilter string
		localShowAll      bool
		detailSection     string
		localExpiring     int
	)

	cmd := &cobra.Command{
		Use:     "list <file> [file...] [--detail <section>]",
		Aliases: []string{"ls"},
		Short:   "Show contents of an HDF results or system document",
		Long: `Show a summary of an HDF results or system document. Another document
type is refused with the command that reads it: see hdf amend list, hdf plan
info and hdf evidence info.

Multiple files and glob patterns are supported:
  hdf list file1.json file2.json
  hdf list "scans/*.json"

Either summary counts components by type. The results summary also lists every
status, even at zero, shows compliance beside compliance on raw scan statuses,
and counts amendments: how many of each type, how many requirements in each
status are governed by each type, how many have lapsed, and how many lapse
within --expiring-within days.

Use --detail to expand a specific section to item-level detail.

Detail sections by document type:
  results: requirements, baselines, components, amendments
  system:  components, dataFlows

Short aliases for --detail: r (requirements), b (baselines), c or t
  (components), o (amendments), d (dataFlows)

Examples:
  hdf list results.json                                Summary of a results file
  hdf list results.json --detail requirements          List individual requirements
  hdf list results.json --detail requirements -s failed
  hdf list file1.json file2.json                       Summary of multiple files
  hdf list results.json --detail amendments            List applied amendments
  hdf list system.json                                 Summary of a system document
  hdf list system.json --detail components             List components`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// Refused here rather than where it filters, so a typo cannot ride
			// along on an invocation that ignores the flag (the summary view does).
			if err := ValidateStatusFilter(localStatusFilter); err != nil {
				return err
			}
			if localExpiring < 0 {
				return fmt.Errorf("--expiring-within must be zero or more days, got %d", localExpiring)
			}
			listExpiringWithin = localExpiring
			statusFilter = localStatusFilter
			showAll = localShowAll
			return runListBulk(cmd, args, detailSection)
		},
	}

	cmd.Flags().StringVar(&detailSection, "detail", "", "Section to expand (requirements, baselines, components, ...)")
	cmd.Flags().StringVarP(&localStatusFilter, "status", "s", "",
		"Filter by status: "+FilterHelpVocabulary("status"))
	cmd.Flags().BoolVarP(&localShowAll, "all", "a", false,
		"With --detail requirements, print a flat ID/Status/Title table instead of grouping by status")
	cmd.Flags().IntVar(&localExpiring, "expiring-within", defaultExpiringWithinDays,
		"Summary: count governing amendments that lapse within this many days")

	return cmd
}

// resolveDetailAlias maps short aliases to canonical detail section names.
func resolveDetailAlias(s string) string {
	aliases := map[string]string{
		"r": "requirements", "requirement": "requirements",
		"b": "baselines", "baseline": "baselines",
		"t": "components",
		"c": "components", "component": "components",
		"g": "groups", "group": "groups",
		"a": "assessments", "assessment": "assessments",
		"o": "amendments", "override": "amendments", "overrides": "amendments", "amendment": "amendments",
		"d": "dataFlows", "dataflow": "dataFlows", "dataflows": "dataFlows",
		"p": "baselines", // legacy alias
	}
	if canonical, ok := aliases[s]; ok {
		return canonical
	}
	return s
}

func runList(_ *cobra.Command, filename, detail string) error {
	data, err := readInputFile(filename)
	if err != nil {
		return err
	}

	// Detect and validate document type
	docType, typeErr := requireDocumentType(data, []string{"results", "system"}, "hdf list")
	if typeErr != nil {
		return typeErr
	}

	if docType == string(validators.TypeSystem) {
		return runListSystem(data, detail)
	}

	results, err := parseHDFResults(data)
	if err != nil {
		return fmt.Errorf("failed to parse HDF file: %w", err)
	}

	if detail == "" {
		return listSummary(results)
	}

	section := resolveDetailAlias(strings.ToLower(detail))
	switch section {
	case "requirements":
		return listControls(results)
	case "baselines":
		return listProfiles(results)
	case "components":
		return listComponents(results)
	case "amendments":
		return listAppliedAmendments(results)
	default:
		return fmt.Errorf("unknown detail section: %s\nValid sections for results: requirements, baselines, components, amendments", detail)
	}
}

func runListSystem(data []byte, detail string) error {
	doc, err := loadAndValidateHDFDoc(data, "system")
	if err != nil {
		return fmt.Errorf("system document: %w", err)
	}

	if detail == "" {
		return listSystemSummary(doc)
	}

	section := resolveDetailAlias(strings.ToLower(detail))
	switch section {
	case "components":
		return listSystemComponents(doc)
	case "dataFlows":
		return listSystemDataFlows(doc)
	default:
		return fmt.Errorf("unknown detail section: %s\nValid sections for system: components, dataFlows", detail)
	}
}

func listSystemSummary(doc map[string]interface{}) error {
	name, _ := doc["name"].(string)
	components, _ := doc["components"].([]interface{})
	flows, _ := doc["dataFlows"].([]interface{})

	if jsonOutput {
		summary := map[string]interface{}{
			"name":             name,
			"components":       len(components),
			"componentsByType": systemComponentTypes(components),
			"dataFlows":        len(flows),
		}
		if owner, ok := doc["owner"].(map[string]interface{}); ok {
			summary["owner"] = owner
		}
		output, _ := json.MarshalIndent(summary, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	blocks := []summaryBlock{
		{header: "System: " + sanitizeOutput(name)},
		componentBlock(len(components), systemComponentTypes(components)),
		{header: fmt.Sprintf("Data Flows:   %d", len(flows))},
	}
	if owner, ok := doc["owner"].(map[string]interface{}); ok {
		if id, ok := owner["identifier"].(string); ok {
			blocks = append(blocks, summaryBlock{header: "Owner:        " + sanitizeOutput(id)})
		}
	}
	fmt.Print(summaryLines(blocks))
	return nil
}

// systemComponentTypes counts a system document's components by type.
func systemComponentTypes(components []interface{}) map[string]int {
	byType := map[string]int{}
	for _, c := range components {
		if comp, ok := c.(map[string]interface{}); ok {
			kind, _ := comp["type"].(string)
			byType[kind]++
		}
	}
	return byType
}

func listSystemComponents(doc map[string]interface{}) error {
	components, _ := doc["components"].([]interface{})

	if jsonOutput {
		output, _ := json.MarshalIndent(components, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	if len(components) == 0 {
		fmt.Println("No components defined in this system document.")
		return nil
	}

	fmt.Printf("Components: %d\n\n", len(components))
	for _, cRaw := range components {
		comp, ok := cRaw.(map[string]interface{})
		if !ok {
			continue
		}
		name, _ := comp["name"].(string)
		compType, _ := comp["type"].(string)
		fmt.Printf("  [%s] %s\n", sanitizeOutput(compType), sanitizeOutput(name))
	}
	return nil
}

func listSystemDataFlows(doc map[string]interface{}) error {
	flows, _ := doc["dataFlows"].([]interface{})

	if jsonOutput {
		output, _ := json.MarshalIndent(flows, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	if len(flows) == 0 {
		fmt.Println("No data flows defined in this system document.")
		return nil
	}

	fmt.Printf("Data Flows: %d\n\n", len(flows))
	printDataFlowList(flows)
	return nil
}

func listSummary(results hdf.HDFResults) error {
	// One instant for every figure, so a deadline passing mid-run cannot split them.
	ref := time.Now()
	statusOf := func(r hdf.EvaluatedRequirement) string {
		return hdfutil.ComputeEffectiveStatus(shared.RequirementStatusInput(r), ref)
	}
	displayStatus := func(r hdf.EvaluatedRequirement) string {
		return SchemaStatusToDisplay(hdf.ResultStatus(statusOf(r)))
	}
	amendments := hdfengine.CountAmendments(results, statusOf, ref, listExpiringWithin)
	componentTypes := map[string]int{}
	for _, c := range results.Components {
		componentTypes[string(c.Type)]++
	}
	compliance := hdfengine.CalculateCompliance(hdfengine.CountControlsByStatusAt(results, statusOf, ref))

	if jsonOutput {
		summary := struct {
			Baselines        int                       `json:"baselines"`
			Requirements     int                       `json:"requirements"`
			Components       int                       `json:"components"`
			ComponentsByType map[string]int            `json:"componentsByType"`
			Passed           int                       `json:"passed"`
			Failed           int                       `json:"failed"`
			Error            int                       `json:"error"`
			NotApplicable    int                       `json:"not_applicable"`
			NotReviewed      int                       `json:"not_reviewed"`
			Compliance       float64                   `json:"compliance"`
			Amendments       hdfengine.AmendmentCounts `json:"amendments"`
		}{
			Baselines:        len(results.Baselines),
			Components:       len(results.Components),
			ComponentsByType: componentTypes,
			Compliance:       compliance,
			Amendments:       amendments,
		}
		for _, b := range results.Baselines {
			summary.Requirements += len(b.Requirements)
			for _, r := range b.Requirements {
				switch displayStatus(r) {
				case StatusPassed:
					summary.Passed++
				case StatusFailed:
					summary.Failed++
				case StatusError:
					summary.Error++
				case StatusNotApplicable:
					summary.NotApplicable++
				case StatusNotReviewed:
					summary.NotReviewed++
				}
			}
		}
		output, _ := json.MarshalIndent(summary, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	totalReqs := 0
	counts := make(map[string]int)
	for _, b := range results.Baselines {
		totalReqs += len(b.Requirements)
		for _, r := range b.Requirements {
			counts[displayStatus(r)]++
		}
	}
	byAmendment := amendmentsByDisplayStatus(amendments.ByEffectiveStatus)

	statuses := summaryBlock{header: "Statuses:"}
	for _, status := range []string{StatusPassed, StatusFailed, StatusError, StatusNotApplicable, StatusNotReviewed} {
		statuses.rows = append(statuses.rows, summaryRow{
			mark: statusToSymbol(status), label: status, count: counts[status],
			note: formatAmendmentBreakdown(byAmendment[status]),
		})
	}
	fmt.Print(summaryLines([]summaryBlock{
		{header: fmt.Sprintf("Baselines:    %d", len(results.Baselines))},
		{header: fmt.Sprintf("Requirements: %d", totalReqs)},
		componentBlock(len(results.Components), componentTypes),
		statuses,
		amendmentBlock(amendments),
		{header: fmt.Sprintf("Compliance:   %s%% (raw %s%%)", hdfutil.FormatFixed(compliance, 2), hdfutil.FormatFixed(amendments.RawCompliance, 2))},
	}))
	return nil
}

// summaryBlock is one category of a summary: a header line, then its rows.
type summaryBlock struct {
	header string
	rows   []summaryRow
}

// summaryRow is one indented count; mark is an optional glyph before the label,
// and a non-empty note follows the count in parentheses.
type summaryRow struct {
	mark, label string
	count       int
	note        string
}

// summaryLines renders blocks with a blank line between them and their rows'
// counts in one column, wide enough for the longest label in any block.
func summaryLines(blocks []summaryBlock) string {
	label := func(r summaryRow) string {
		if r.mark == "" {
			return r.label
		}
		return r.mark + " " + r.label
	}
	width := 17
	for _, b := range blocks {
		for _, r := range b.rows {
			width = max(width, utf8.RuneCountInString(label(r)))
		}
	}
	var out strings.Builder
	for i, b := range blocks {
		if i > 0 {
			out.WriteString("\n")
		}
		out.WriteString(b.header + "\n")
		for _, r := range b.rows {
			fmt.Fprintf(&out, "  %-*s %d", width, label(r), r.count)
			if r.note != "" {
				out.WriteString("  (" + r.note + ")")
			}
			out.WriteString("\n")
		}
	}
	return out.String()
}

// componentBlock counts components, then each type present, in key order.
func componentBlock(total int, byType map[string]int) summaryBlock {
	b := summaryBlock{header: fmt.Sprintf("Components:   %d", total)}
	for _, kind := range sortedKeys(byType) {
		b.rows = append(b.rows, summaryRow{label: sanitizeOutput(kind), count: byType[kind]})
	}
	return b
}

// amendmentsByDisplayStatus keys the per-status amendment counts by display status.
func amendmentsByDisplayStatus(byStatus map[string]hdfengine.AmendmentStatusCounts) map[string]map[string]int {
	out := make(map[string]map[string]int, len(byStatus))
	for status, bucket := range byStatus {
		// Unrecognized statuses all display as not_reviewed, so their counts add up.
		display := SchemaStatusToDisplay(hdf.ResultStatus(status))
		if out[display] == nil {
			out[display] = map[string]int{}
		}
		for kind, n := range bucket.ByType {
			out[display][kind] += n
		}
	}
	return out
}

// amendmentBlock counts applied amendments, then each type present, then the
// lapsed and expiring counts, which show even at zero.
func amendmentBlock(a hdfengine.AmendmentCounts) summaryBlock {
	b := summaryBlock{header: fmt.Sprintf("Amendments:   %d applied", a.Applied)}
	for _, kind := range sortedKeys(a.ByType) {
		b.rows = append(b.rows, summaryRow{label: kind, count: a.ByType[kind]})
	}
	b.rows = append(b.rows,
		summaryRow{label: "expired", count: a.Expired},
		summaryRow{label: fmt.Sprintf("expiring ≤%dd", a.ExpiringWithin.Days), count: a.ExpiringWithin.Count})
	return b
}

// formatAmendmentBreakdown renders "1 by attestation, 2 by inherited" in type
// order, or "" when no amendment reached the status.
func formatAmendmentBreakdown(byType map[string]int) string {
	parts := make([]string, 0, len(byType))
	for _, kind := range sortedKeys(byType) {
		parts = append(parts, fmt.Sprintf("%d by %s", byType[kind], kind))
	}
	return strings.Join(parts, ", ")
}

type controlInfo struct {
	ID      string  `json:"id"`
	Title   string  `json:"title,omitempty"`
	Status  string  `json:"status"`
	Impact  float64 `json:"impact"`
	Profile string  `json:"baseline"`
}

func listControls(results hdf.HDFResults) error {
	controls := buildControlList(results)

	if jsonOutput {
		return printControlsJSON(controls)
	}

	fmt.Printf("Requirements: %d\n\n", len(controls))

	if statusFilter == "" && !showAll {
		printControlsSummary(controls)
	} else {
		printControlsFlat(controls)
	}

	return nil
}

func buildControlList(results hdf.HDFResults) []controlInfo {
	var controls []controlInfo

	for _, baseline := range results.Baselines {
		for _, c := range baseline.Requirements {
			status := determineControlStatus(c)

			if !StatusFilterMatches(statusFilter, status) {
				continue
			}

			title := ""
			if c.Title != nil {
				title = *c.Title
			}

			controls = append(controls, controlInfo{
				ID:    c.ID,
				Title: title,
				// Status is already post-adjudication (determineControlStatus runs
				// the override ladder), so the impact beside it is too. A zero
				// reference means now, as everywhere else on this surface.
				Status:  status,
				Impact:  hdfengine.EffectiveImpactOf(c, time.Time{}),
				Profile: baseline.Name,
			})
		}
	}

	return controls
}

func printControlsJSON(controls []controlInfo) error {
	output, _ := json.MarshalIndent(controls, "", "  ")
	fmt.Println(string(output))
	return nil
}

func printControlsSummary(controls []controlInfo) {
	byStatus := make(map[string][]controlInfo)
	for _, c := range controls {
		byStatus[c.Status] = append(byStatus[c.Status], c)
	}

	for _, status := range []string{StatusFailed, StatusError, StatusPassed, StatusNotApplicable, StatusNotReviewed} {
		if len(byStatus[status]) == 0 {
			continue
		}
		fmt.Printf("%s (%d):\n", strings.ToUpper(status), len(byStatus[status]))
		for _, c := range byStatus[status] {
			title := truncateTitle(c.Title, 50)
			fmt.Printf("  %-15s %s\n", sanitizeOutput(c.ID), title)
		}
		fmt.Println()
	}
}

func printControlsFlat(controls []controlInfo) {
	tbl := NewTable(
		Column{Header: "ID"},
		Column{Header: "Status"},
		Column{Header: "Title"},
	)
	for _, c := range controls {
		tbl.AddRow(sanitizeOutput(c.ID), c.Status, truncateTitle(c.Title, 60))
	}
	tbl.Render()
}

func truncateTitle(title string, maxLen int) string {
	title = sanitizeOutput(title)
	if len(title) > maxLen {
		title = title[:maxLen-3] + "..."
	}
	if title == "" {
		title = noTitlePlaceholder
	}
	return title
}

func listProfiles(results hdf.HDFResults) error {
	type baselineInfo struct {
		Name             string `json:"name"`
		Title            string `json:"title,omitempty"`
		Version          string `json:"version,omitempty"`
		RequirementCount int    `json:"requirement_count"`
		Status           string `json:"status,omitempty"`
	}

	var baselines []baselineInfo

	for _, b := range results.Baselines {
		info := baselineInfo{
			Name:             b.Name,
			RequirementCount: len(b.Requirements),
		}
		if b.Title != nil {
			info.Title = *b.Title
		}
		if b.Version != nil {
			info.Version = *b.Version
		}
		if b.Status != nil {
			info.Status = *b.Status
		}
		baselines = append(baselines, info)
	}

	if jsonOutput {
		output, _ := json.MarshalIndent(baselines, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	fmt.Printf("Baselines: %d\n\n", len(baselines))
	for _, b := range baselines {
		name := sanitizeOutput(b.Name)
		if b.Title != "" && b.Title != b.Name {
			name = fmt.Sprintf("%s (%s)", sanitizeOutput(b.Title), sanitizeOutput(b.Name))
		}
		version := ""
		if b.Version != "" {
			version = fmt.Sprintf(" v%s", sanitizeOutput(b.Version))
		}
		fmt.Printf("  %s%s: %d requirements\n", name, version, b.RequirementCount)
	}

	return nil
}

func listComponents(results hdf.HDFResults) error {
	if len(results.Components) == 0 {
		if jsonOutput {
			fmt.Println("[]")
		} else {
			fmt.Println("No components defined in this HDF file.")
		}
		return nil
	}

	type componentInfo struct {
		Name string `json:"name"`
		Type string `json:"type"`
		FQDN string `json:"fqdn,omitempty"`
		IP   string `json:"ip_address,omitempty"`
	}

	var components []componentInfo

	for _, t := range results.Components {
		info := componentInfo{
			Name: t.Name,
			Type: string(t.Type),
		}
		if t.FQDN != nil {
			info.FQDN = *t.FQDN
		}
		if t.IPAddress != nil {
			info.IP = *t.IPAddress
		}
		components = append(components, info)
	}

	if jsonOutput {
		output, _ := json.MarshalIndent(components, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	if !noHeaders {
		fmt.Printf("Components: %d\n\n", len(components))
	}
	tbl := NewTable(
		Column{Header: "Type"},
		Column{Header: "Name"},
		Column{Header: "FQDN / IP"},
	)
	for _, c := range components {
		addr := ""
		if c.FQDN != "" {
			addr = sanitizeOutput(c.FQDN)
		} else if c.IP != "" {
			addr = sanitizeOutput(c.IP)
		}
		tbl.AddRow(c.Type, sanitizeOutput(c.Name), addr)
	}
	tbl.Render()

	return nil
}

// runListBulk dispatches to single-file or multi-file mode.
func runListBulk(cmd *cobra.Command, args []string, detail string) error {
	files, err := expandGlobs(args)
	if err != nil {
		return err
	}

	if len(files) == 1 {
		return runList(cmd, files[0], detail)
	}

	return runBulk(files, "list", "listed", func(file string) error {
		return runList(cmd, file, detail)
	})
}

// listAppliedAmendments shows statusOverrides from within a results file.
func listAppliedAmendments(results hdf.HDFResults) error {
	type appliedAmendment struct {
		RequirementID string `json:"requirementId"`
		Baseline      string `json:"baseline"`
		Type          string `json:"type"`
		Status        string `json:"status"`
		Reason        string `json:"reason"`
		ExpiresAt     string `json:"expiresAt,omitempty"`
	}

	var amendments []appliedAmendment
	for _, baseline := range results.Baselines {
		for _, req := range baseline.Requirements {
			for _, ov := range req.StatusOverrides {
				amendments = append(amendments, appliedAmendment{
					RequirementID: req.ID,
					Baseline:      baseline.Name,
					Type:          string(ov.Type),
					Status:        derefStatusString(ov.Status),
					Reason:        ov.Reason,
					ExpiresAt:     ov.ExpiresAt.Format("2006-01-02"),
				})
			}
		}
	}

	if jsonOutput {
		output, _ := json.MarshalIndent(amendments, "", "  ")
		fmt.Println(string(output))
		return nil
	}

	if len(amendments) == 0 {
		fmt.Println("No amendments applied to this results file.")
		return nil
	}

	if !noHeaders {
		fmt.Printf("Applied Amendments (%d):\n\n", len(amendments))
	}
	tbl := NewTable(
		Column{Header: "Requirement"},
		Column{Header: "Baseline"},
		Column{Header: "Type"},
		Column{Header: "Status"},
		Column{Header: "Expires"},
		Column{Header: "Reason"},
	)
	for _, am := range amendments {
		expires := ""
		if am.ExpiresAt != "" && len(am.ExpiresAt) >= 10 { //nolint:mnd // date prefix length
			expires = am.ExpiresAt[:10]
		}
		tbl.AddRow(am.RequirementID, am.Baseline, am.Type, am.Status, expires, am.Reason)
	}
	tbl.Render()
	return nil
}

func derefStatusString(s *hdf.ResultStatus) string {
	if s == nil {
		return ""
	}
	return string(*s)
}

const noTitlePlaceholder = "(no title)"

func statusToSymbol(status string) string {
	switch status {
	case StatusPassed:
		return "✓"
	case StatusFailed:
		return "✗"
	case StatusError:
		return "!"
	case StatusNotApplicable:
		return "○"
	case StatusNotReviewed:
		return "?"
	case StatusSkipped:
		return "-"
	default:
		return " "
	}
}
