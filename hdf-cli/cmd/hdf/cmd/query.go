package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	hdfengine "github.com/mitre/hdf-libs/hdf-engine/go/v3"
	"github.com/spf13/cobra"
)

// Global flag variables for query command (used by runQuery).
var (
	queryStatus        []string
	querySeverity      []string
	queryImpact        string
	queryRawImpact     string
	queryCvss          string
	queryEpss          string
	queryKev           string
	queryCwe           []string
	queryCCI           []string
	queryNIST          []string
	querySTIGID        string
	queryTag           []string
	queryPoamType      []string
	queryDisposition   []string
	queryPoams         string
	querySearch        string
	queryProfile       string
	queryBaselineLabel []string
	queryCount         bool
	queryLimit         int
)

// NewQueryCmd creates a new query command with fresh state.
func NewQueryCmd() *cobra.Command {
	// Local flag variables for this command instance
	var (
		localQueryStatus        []string
		localQuerySeverity      []string
		localQueryImpact        string
		localQueryRawImpact     string
		localQueryCvss          string
		localQueryEpss          string
		localQueryKev           string
		localQueryCwe           []string
		localQueryCCI           []string
		localQueryNIST          []string
		localQuerySTIGID        string
		localQueryTag           []string
		localQueryDisposition   []string
		localQueryPoams         string
		localQuerySearch        string
		localQueryProfile       string
		localQueryBaselineLabel []string
		localQueryPoamType      []string
		localQueryCount         bool
		localQueryLimit         int
	)

	cmd := &cobra.Command{
		Use:   "query <file>",
		Short: "Search and filter requirements in an HDF document",
		Long: `Search and filter requirements based on status, severity, tags, and text.

Different flags are combined with AND logic. Repeating the same flag
uses OR logic within that filter.

--status reports EFFECTIVE status, so a requirement with a governing waiver is
already off "failed" before the filter sees it. --disposition names what governs
it — the most recently applied override OR POA&M in force, whichever it is,
where a governing plan reports "poam" — and --poams reports whether a plan is still
in force; "none-valid" covers no POA&M, an empty list, and only lapsed or revoked
ones alike, because a plan that has expired or been ended is not a plan.

Examples:
  hdf query results.json --status failed
  hdf query results.json --status failed --status not_reviewed
  hdf query results.json --status failed --severity high
  hdf query results.json --severity high --severity critical
  hdf query results.json --cci CCI-000366 --cci CCI-000172
  hdf query results.json --nist "AC-2" --nist "CM-6*"
  hdf query results.json --id V-230221
  hdf query results.json --tag "severity:high" --tag "severity:critical"
  hdf query results.json --search "password"
  hdf query results.json --impact ">0.5" --status failed
  hdf query results.json --baseline "RHEL9-STIG"
  hdf query results.json --disposition waiver --severity critical
  hdf query results.json --status failed --poams none-valid
  hdf query results.json --status failed --count`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Sync local flags to global variables for runQuery
			queryStatus = localQueryStatus
			querySeverity = localQuerySeverity
			queryImpact = localQueryImpact
			queryRawImpact = localQueryRawImpact
			queryCvss = localQueryCvss
			queryEpss = localQueryEpss
			queryKev = localQueryKev
			queryCwe = localQueryCwe
			queryCCI = localQueryCCI
			queryNIST = localQueryNIST
			querySTIGID = localQuerySTIGID
			queryTag = localQueryTag
			queryDisposition = localQueryDisposition
			queryPoams = localQueryPoams
			// An unrecognized value would match nothing and report a clean run,
			// which is the false green this vocabulary exists to avoid. Reject it
			// before any document is read.
			if queryPoams != "" && !hdfengine.ValidPoamFilter(queryPoams) {
				return fmt.Errorf("unknown --poams value %q (expected %q or %q)",
					queryPoams, hdfengine.PoamValid, hdfengine.PoamNoneValid)
			}
			for _, status := range queryStatus {
				if err := ValidateStatusFilter(status); err != nil {
					return err
				}
			}
			for _, value := range localQueryPoamType {
				if !hdfengine.ValidPoamType(value) {
					return fmt.Errorf("unknown --poam-type value %q (expected one of: %s)",
						value, strings.Join(hdfengine.PoamTypeValues, ", "))
				}
			}
			for _, value := range queryTag {
				if !hdfengine.ValidTag(value) {
					return fmt.Errorf("unknown --tag value %q (expected a key:value expression, e.g. nist:AC-2)", value)
				}
			}
			for _, value := range localQueryBaselineLabel {
				if !hdfengine.ValidBaselineLabel(value) {
					return fmt.Errorf("unknown --baseline-label value %q (expected a key:value expression, e.g. environment:production)", value)
				}
			}
			for _, severity := range querySeverity {
				if !hdfengine.ValidSeverity(severity) {
					return fmt.Errorf("unknown --severity value %q (expected one of: %s)",
						severity, strings.Join(hdfengine.SeverityValues, ", "))
				}
			}
			for _, disposition := range queryDisposition {
				if !hdfengine.ValidDisposition(disposition) {
					return fmt.Errorf("unknown --disposition value %q (expected one of: %s)",
						disposition, strings.Join(hdfengine.DispositionValues, ", "))
				}
			}
			// Here with its siblings rather than inside runQuery: a malformed
			// comparison is a property of the command line, so it must be
			// refused once, before any document is read, not once per file.
			if queryKev != "" && !hdfengine.ValidKevFilter(queryKev) {
				return fmt.Errorf("unknown --kev value %q (expected true or false)", queryKev)
			}
			for _, c := range []struct{ flag, comparison string }{
				{"--impact", queryImpact},
				{"--raw-impact", queryRawImpact},
				{"--cvss", queryCvss},
				{"--epss", queryEpss},
			} {
				if c.comparison != "" && !hdfengine.ValidImpactFilter(c.comparison) {
					return fmt.Errorf("invalid %s filter %q: use a comparison like >0.5, >=0.7, <0.5, or =0",
						c.flag, c.comparison)
				}
			}
			querySearch = localQuerySearch
			queryProfile = localQueryProfile
			queryBaselineLabel = localQueryBaselineLabel
			queryPoamType = localQueryPoamType
			queryCount = localQueryCount
			queryLimit = localQueryLimit
			files, err := expandGlobs(args)
			if err != nil {
				return err
			}
			if len(files) > 1 {
				return runQueryBulk(cmd, files)
			}
			return runQuery(cmd, args)
		},
	}

	cmd.Flags().StringArrayVarP(&localQueryStatus, "status", "s", nil,
		"Filter by status (repeatable, OR logic): "+FilterHelpVocabulary("status"))
	cmd.Flags().StringArrayVar(&localQuerySeverity, "severity", nil,
		"Filter by severity (repeatable, OR logic): "+FilterHelpVocabulary("severity"))
	cmd.Flags().StringVar(&localQueryImpact, "impact", "", "Filter by effective impact — after any governing impact override (e.g., \">0.5\", \">=0.7\", \"0.5\")")
	cmd.Flags().StringVar(&localQueryRawImpact, "raw-impact", "", "Filter by the requirement's own impact, ignoring overrides (same comparison grammar as --impact)")
	cmd.Flags().StringVar(&localQueryCvss, "cvss", "", "Filter by CVSS score — computedScore when a consumer recomputed one, else baseScore; highest entry wins (e.g. \">=7\")")
	cmd.Flags().StringVar(&localQueryEpss, "epss", "", "Filter by EPSS exploit probability, NOT the percentile rank (e.g. \">=0.5\")")
	cmd.Flags().StringVar(&localQueryKev, "kev", "", "Filter by CISA Known Exploited Vulnerabilities membership: true or false (false includes findings with no KEV data)")
	cmd.Flags().StringArrayVar(&localQueryCwe, "cwe", nil, "Filter by CWE id (repeatable, OR logic; CWE-79, \"CWE 79\" and cwe79 are one value). Reads cwe[] only — SARIF-derived documents record CWEs in tags and will not match")
	cmd.Flags().StringArrayVar(&localQueryCCI, "cci", nil, "Filter by CCI identifier (repeatable, OR logic)")
	cmd.Flags().StringArrayVar(&localQueryNIST, "nist", nil, "Filter by NIST control (repeatable, OR logic). Exact by default, so AC-2 reaches neither AC-2 (1) nor CM-6 b; a * or ? wildcard globs — --nist 'AC-2*' for a control's enhancements and sub-parts, --nist 'AC-*' for the family")
	cmd.Flags().StringVar(&localQuerySTIGID, "id", "", "Filter by requirement ID, STIG ID, GID, or group title. Exact by default; a * or ? wildcard globs (case-insensitive), which is how a CVE reaches a converter's prefixed id — --id '*CVE-2022-27943'")
	cmd.Flags().StringArrayVarP(&localQueryTag, "tag", "t", nil, "Filter by tag key:value (repeatable, OR logic)")
	cmd.Flags().StringArrayVar(&localQueryDisposition, "disposition", nil,
		"Filter by what governs the requirement — the most recently applied non-expired override or POA&M (repeatable, OR logic): "+FilterHelpVocabulary("disposition"))
	cmd.Flags().StringVar(&localQueryPoams, "poams", "",
		"Filter by remediation-plan validity: valid (a POA&M still in force) or none-valid (none, empty, or only lapsed or revoked)")
	cmd.Flags().StringVar(&localQuerySearch, "search", "", "Search requirement id, title, and description (case-insensitive substring)")
	cmd.Flags().StringVarP(&localQueryProfile, "baseline", "p", "", "Filter by profile name")
	cmd.Flags().StringArrayVar(&localQueryPoamType, "poam-type", nil,
		"Filter by the KIND of the governing POA&M (repeatable, OR logic): "+strings.Join(hdfengine.PoamTypeValues, ", ")+
			". disposition reports every governing plan as \"poam\"; this names which kind it is")
	cmd.Flags().StringArrayVar(&localQueryBaselineLabel, "baseline-label", nil,
		"Filter by the baseline's labels as key:value (repeatable, OR logic; glob allowed on the value, e.g. environment:prod*)")
	cmd.Flags().BoolVarP(&localQueryCount, "count", "c", false, "Show only the count of matching requirements")
	cmd.Flags().IntVarP(&localQueryLimit, "limit", "l", 0, "Limit number of results (0 = unlimited)")

	return cmd
}

func runQuery(_ *cobra.Command, args []string) error {
	var filename string
	if len(args) == 0 || args[0] == "-" {
		filename = "-"
	} else {
		filename = args[0]
	}

	data, err := readInputFile(filename)
	if err != nil {
		return err
	}

	if _, typeErr := requireDocumentType(data, []string{"results"}, "hdf query"); typeErr != nil {
		return typeErr
	}

	results, err := parseHDFResults(data)
	if err != nil {
		return fmt.Errorf("failed to parse HDF file: %w", err)
	}

	// Filtering is delegated to the shared hdf-engine library; the CLI supplies
	// its display-status resolver so the engine stays convention-agnostic.
	matches := hdfengine.Filter(context.Background(), results, hdfengine.Options{
		Status:        hdfengine.In(queryStatus...),
		Severity:      hdfengine.In(querySeverity...),
		Impact:        queryImpact,
		RawImpact:     queryRawImpact,
		Cvss:          queryCvss,
		Epss:          queryEpss,
		Kev:           queryKev,
		Cwe:           hdfengine.In(queryCwe...),
		CCI:           hdfengine.In(queryCCI...),
		NIST:          hdfengine.In(queryNIST...),
		ID:            querySTIGID,
		Tag:           hdfengine.In(queryTag...),
		Disposition:   hdfengine.In(queryDisposition...),
		Poams:         queryPoams,
		PoamType:      hdfengine.In(queryPoamType...),
		Search:        querySearch,
		Baseline:      queryProfile,
		BaselineLabel: hdfengine.In(queryBaselineLabel...),
		Limit:         queryLimit,
		Count:         queryCount,
		StatusOf:      determineControlStatus,
	})

	return outputQueryResults(matches)
}

// outputQueryResults formats and prints query results.
func outputQueryResults(matches []hdfengine.Match) error {
	if queryCount {
		if jsonOutput {
			output, _ := json.Marshal(map[string]int{"count": len(matches)})
			fmt.Println(string(output))
		} else {
			fmt.Println(len(matches))
		}
		return nil
	}

	if jsonOutput {
		output, _ := json.MarshalIndent(matches, "", "  ")
		fmt.Println(string(output))
		if len(matches) == 0 {
			return &exitCodeError{code: 1, message: "no matching requirements"}
		}
		return nil
	}

	// Human-readable output
	if len(matches) == 0 {
		fmt.Println("No matching requirements found.")
		return &exitCodeError{code: 1, message: "no matching requirements"}
	}

	if !noHeaders {
		fmt.Printf("Found %d matching requirement(s):\n\n", len(matches))
	}

	tbl := NewTable(
		Column{Header: "ID"},
		Column{Header: "Status"},
		Column{Header: "Severity"},
		Column{Header: "Title"},
	)
	for _, m := range matches {
		title := sanitizeOutput(m.Title)
		if len(title) > 55 { //nolint:mnd // truncate long titles for table display
			title = title[:52] + "..."
		}
		if title == "" {
			title = "(no title)"
		}
		tbl.AddRow(sanitizeOutput(m.ID), m.Status, severityToLabel(m.Severity), title)
	}
	tbl.Render()

	return nil
}

// Severity constants aligned with CVSS 3.x bands normalized to 0-1.
// Bands: 0.9-1.0=critical, 0.7-0.8=high, 0.4-0.6=medium, 0.1-0.3=low,
// 0.0=informational. The vocabulary is the schema's severity enum, so a filter
// value matches what DeriveSeverity produces.
const (
	SeverityCritical      = "critical"
	SeverityHigh          = "high"
	SeverityMedium        = "medium"
	SeverityLow           = "low"
	SeverityInformational = "informational"
	// SeverityNoneLegacy is the name informational replaced in 3.7.0, still
	// accepted as a filter value so an existing command line keeps working.
	SeverityNoneLegacy = "none"
)

func severityToLabel(severity string) string {
	switch severity {
	case SeverityCritical:
		return "CRIT"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MED "
	case SeverityLow:
		return "LOW "
	case SeverityInformational:
		return "INFO"
	default:
		return "INFO"
	}
}

func runQueryBulk(cmd *cobra.Command, files []string) error {
	return runBulk(files, "query", "queried", func(file string) error {
		return runQuery(cmd, []string{file})
	})
}
