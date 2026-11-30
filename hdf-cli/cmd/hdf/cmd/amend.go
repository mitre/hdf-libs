package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/spf13/cobra"
)

// NewAmendCmd creates the amend command group with apply, list, and verify subcommands.
func NewAmendCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "amend",
		Short: "Apply, list, or verify HDF amendments",
		Long: `Manage HDF amendments (waivers, attestations, POA&Ms).

Amendments are standalone documents that modify requirement compliance status
in HDF results. Use subcommands to apply, list, or verify amendments.

Examples:
  hdf amend apply --results results.json --amendments waivers.json -o merged.json
  hdf amend list waivers.json
  hdf amend verify waivers.json`,
	}

	cmd.AddCommand(newAmendCreateCmd())
	cmd.AddCommand(newAmendDraftCmd())
	cmd.AddCommand(newAmendApplyCmd())
	cmd.AddCommand(newAmendListCmd())
	cmd.AddCommand(newAmendVerifyCmd())
	cmd.AddCommand(newAmendSetCmd())

	return cmd
}

func newAmendDraftCmd() *cobra.Command {
	var (
		fromPath     string
		amendType    string
		statusFilter string
		selectStr    string
		expires      string
		outputPath   string
	)

	cmd := &cobra.Command{
		Use:   "draft --from <results-file> --type <override-type> [-o output]",
		Short: "Scaffold an incomplete amendments draft from a results file",
		Long: `Enumerate requirements from an HDF results file and emit one override
stub per match, so you don't hand-type requirement IDs.

The output is a DRAFT: each stub is pre-filled with requirementId, type,
appliedAt, and (if --expires is given) expiresAt, but leaves the
type-appropriate substantive fields (reason, status/impact, appliedBy) blank
for you — or an enrichment script — to complete. The document is marked
"_draft": true and is REFUSED by 'hdf amend apply' until you complete the
stubs and remove the marker. Complete drafts in bulk programmatically, or load
one into 'hdf amend create' to finish interactively.

A draft carries no previousChecksum chain, and nothing adds one when you
complete it: a chain written over stubs that are meant to be edited would be
stale the moment you filled them in. A completed draft therefore verifies as
"Chain: not established" -- valid, and appliable, but with no tamper evidence.
Author through 'hdf amend create --from <spec>' instead if you want the
finished document chained.

The draft deliberately does NOT copy scan-specific data (such as a finding's
base CVSS) into the stubs — amendments are reusable org context, merged with
base data at apply time.

--select filters findings by a case-insensitive substring of their id or title;
--status filters by computed status (e.g. failed).

Examples:
  hdf amend draft --from results.json --type waiver --status failed -o draft.json
  hdf amend draft --from results.json --type attestation --select "access control" --expires 1y`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := ValidateStatusFilter(statusFilter); err != nil {
				return err
			}
			return runAmendDraft(fromPath, amendType, statusFilter, selectStr, expires, outputPath)
		},
	}

	cmd.Flags().StringVar(&fromPath, "from", "", "HDF results file to enumerate requirements from (required)")
	cmd.Flags().StringVar(&amendType, "type", "",
		"Override type for the stubs ("+OverrideTypeHelpVocabulary()+") (required)")
	cmd.Flags().StringVar(&statusFilter, "status", "",
		"Only stub requirements with this computed status: "+FilterHelpVocabulary("status"))
	cmd.Flags().StringVar(&selectStr, "select", "", "Only stub requirements whose id or title contains this substring")
	cmd.Flags().StringVar(&expires, "expires", "", "Expiration for the stubs (30d, 6m, 1y, YYYY-MM-DD, or RFC3339)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output file (default: stdout)")
	_ = cmd.MarkFlagRequired("from")
	_ = cmd.MarkFlagRequired("type")

	return cmd
}

func newAmendApplyCmd() *cobra.Command {
	var (
		requireMatch   bool
		resultsPath    string
		amendmentsPath string
		outputPath     string
	)

	var asOf string
	cmd := &cobra.Command{
		Use:   "apply --results <file> --amendments <file> [-o output]",
		Short: "Apply amendments to an HDF results file",
		Long: `Merge amendments into an HDF results file.

For each override in the amendments, the matching requirement's effectiveStatus
is updated and the override is appended to statusOverrides[]. A previousChecksum
is recorded for chain verification.

Output goes to stdout by default, or to a file with -o/--output.

Examples:
  hdf amend apply --results results.json --amendments waivers.json
  hdf amend apply --results results.json --amendments waivers.json -o merged.json
  hdf amend apply --results results.json --amendments waivers.json --as-of 2026-06-01T00:00:00Z`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAmendApply(cmd, resultsPath, amendmentsPath, outputPath, requireMatch, asOf)
		},
	}

	cmd.Flags().StringVar(&resultsPath, "results", "", "HDF results file to amend (required)")
	cmd.Flags().StringVar(&amendmentsPath, "amendments", "", "Amendments file to apply (required)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Write merged output to file instead of stdout")
	cmd.Flags().BoolVar(&requireMatch, "require-match", false,
		"Fail when no override matched; by default a register carried across documents may legitimately match nothing")
	cmd.Flags().StringVar(&asOf, "as-of", "",
		"Instant to judge override expiry against (RFC3339); required when the results file carries no timestamp of its own, and ignored when it has one")
	_ = cmd.MarkFlagRequired("results")
	_ = cmd.MarkFlagRequired("amendments")

	return cmd
}

func newAmendListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list <amendments-file>",
		Short: "List amendments in an amendments file",
		Long: `Parse an amendments file and display a table of amendments.

Shows requirement IDs, amendment types, statuses, expiration dates, and reasons.

Examples:
  hdf amend list waivers.json
  hdf amend list waivers.json --json`,
		Args: cobra.ExactArgs(1),
		RunE: runAmendList,
	}
}

func newAmendVerifyCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verify <amendments-file> [results-file]",
		Short: "Verify amendment structure, expiration, and chain integrity",
		Long: `Check an amendments file three ways and exit non-zero if any check fails:

- Structure: the document validates against the hdf-amendments schema
- Expiration: no amendment has passed its expiresAt date
- Chain: each amendment's previousChecksum still matches the amendment before it

An expired amendment is a failure, not a warning, and there is no flag to make
one pass. An amendment that has outlived its review date is a suppression with
no end date; the remedy is to review the finding and issue a new amendment.

Each amendment's checksum is recorded by the NEXT amendment, so the chain check
detects an amendment edited in place -- provided a later amendment is chained to
it. It is not tamper-proof. Outside what it can detect: the LAST amendment (no
successor records it), the document envelope (name, approvedBy, systemRef),
trailing amendments that were deleted, and a chain that was stripped or
recomputed wholesale. A document with one amendment, or with no previousChecksum
at all, is reported as "not established" and gets no protection. Signatures, not
the chain, are what make an amendment non-repudiable.

If a results file is also provided, one further check runs:
- Every requirementId references a requirement that exists in those results

Verify reports nothing about a results hash stored on the amendments document.
One amendments document may be applied to many results files, so it cannot
carry a single results hash; the application chain is recorded on the RESULTS
document instead, as the root preAmendmentChecksum that "hdf amend apply"
writes.

Examples:
  hdf amend verify waivers.json                      # Structure, expiry, chain
  hdf amend verify waivers.json results.json         # Also check against results
  hdf amend verify waivers.json results.json --json`,
		Args: cobra.RangeArgs(1, 2),
		RunE: runAmendVerify,
	}
}

func runAmendApply(_ *cobra.Command, resultsPath, amendmentsPath, outputPath string, requireMatch bool, asOf string) error {
	resultsData, err := readInputFile(resultsPath)
	if err != nil {
		return fmt.Errorf("failed to read results file: %w", err)
	}

	amendmentsData, err := readInputFile(amendmentsPath)
	if err != nil {
		return fmt.Errorf("failed to read amendments file: %w", err)
	}

	// Gate the results input at the boundary: it must be a recognized HDF results
	// document (a legacy v2/InSpec doc is directed to convert first; anything else
	// is rejected) AND schema-valid — so a "close enough" document can never reach
	// the amend engine to silently no-op or emit an invalid artifact.
	if _, typeErr := requireDocumentType(resultsData, []string{"results"}, "hdf amend apply"); typeErr != nil {
		return typeErr
	}
	if result := validators.ValidateResults(resultsData); !result.Valid {
		return fmt.Errorf("results document is not schema-valid HDF: %s", firstValidationError(result))
	}

	if _, typeErr := requireDocumentType(amendmentsData, []string{"amendments"}, "hdf amend apply"); typeErr != nil {
		return typeErr
	}

	// The refusal embeds requirementIds and schema-error text taken from the
	// document, so it goes through the same sanitizer as every other path that
	// prints untrusted content.
	// One instant for both the refusal gate and the merge. The merge prefers
	// the document's own timestamp, so the gate has to resolve the same way:
	// resolving them separately let --as-of admit an override the merge then
	// discarded, while apply still reported success.
	reference := time.Now()
	if asOf != "" {
		reference = hdfutil.ParseTimestamp(asOf)
		if reference.IsZero() {
			return fmt.Errorf("--as-of is not a timestamp I can parse: %s", sanitizeOutput(asOf))
		}
	} else if !amend.HasReferenceInstant(resultsData) {
		// Whether an override has expired needs an instant to judge against,
		// and this document carries none. Letting the wall clock decide would
		// make the verdict depend on when the command ran, with nothing in the
		// output saying so, and timestamp cannot be filled in here: it records
		// when the assessment was executed, which this command does not know.
		return errors.New("the results file carries no timestamp, so there is nothing to judge override expiry against: " +
			"pass --as-of <RFC3339> to supply the instant, or amend a results file that records when its assessment ran")
	}

	gateInstant := amend.ReferenceInstant(resultsData, reference)
	if refuseErr := amend.RefuseUnverifiedAt(amendmentsData, gateInstant); refuseErr != nil {
		return errors.New(sanitizeOutput(refuseErr.Error()))
	}

	res, err := amend.MergeAmendmentsAt(resultsData, amendmentsData, gateInstant)
	if err != nil {
		return fmt.Errorf("merge failed: %w", err)
	}

	// Never emit a non-schema-valid results file.
	if valErr := validateHDFDocument(res.Output); valErr != nil {
		return fmt.Errorf("merged output failed schema validation: %w", valErr)
	}

	// Report how many overrides applied. applied < total is legitimate (a fleet
	// amendments file need not match every host on which it is applied), so this
	// is a summary rather than an error — but the command is never silent.
	fmt.Fprintf(os.Stderr, "Applied %d of %d override(s)\n", res.Applied, res.Total)
	// Zero matches is an intended state for a register applied to every new
	// results file whether or not it carries the finding; the caller whose
	// register was written for THIS document opts into the failure, and the
	// ids come from the document so they go through the sanitizer.
	if requireMatch && res.Applied == 0 && res.Total > 0 {
		return errors.New(sanitizeOutput(fmt.Sprintf(
			"no override matched: this document carries none of %s; drop --require-match if the register is meant to be carried across documents",
			strings.Join(res.Unmatched, ", "))))
	}

	merged := res.Output
	if outputPath != "" {
		// Ensure trailing newline.
		if len(merged) > 0 && merged[len(merged)-1] != '\n' {
			merged = append(merged, '\n')
		}
		if writeErr := atomicfile.WriteFile(outputPath, merged, 0o600); writeErr != nil {
			return fmt.Errorf("failed to write output file: %w", writeErr)
		}
		fmt.Fprintf(os.Stderr, "Merged output written to %s\n", outputPath)
		return nil
	}

	fmt.Println(string(merged))
	return nil
}

func runAmendList(_ *cobra.Command, args []string) error {
	filePath := args[0]

	data, err := readInputFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read amendments file: %w", err)
	}

	if _, typeErr := requireDocumentType(data, []string{"amendments"}, "hdf amend list"); typeErr != nil {
		return typeErr
	}

	name, systemRef, overrides, err := amend.ListOverrides(data)
	if err != nil {
		return err
	}

	if jsonOutput {
		output, marshalErr := json.MarshalIndent(overrides, "", "  ")
		if marshalErr != nil {
			return fmt.Errorf("failed to serialize overrides: %w", marshalErr)
		}
		fmt.Println(string(output))
		return nil
	}

	if !noHeaders {
		fmt.Printf("Amendments: %s\n", sanitizeOutput(name))
		if systemRef != "" {
			fmt.Printf("System: %s\n", sanitizeOutput(systemRef))
		}
		fmt.Println()
	}

	if len(overrides) == 0 {
		if !noHeaders {
			fmt.Println("No amendments found.")
		}
		return nil
	}

	if !noHeaders {
		fmt.Printf("Amendments (%d):\n", len(overrides))
	}
	tbl := NewTable(
		Column{Header: "Requirement"},
		Column{Header: "Type"},
		Column{Header: "Status"},
		Column{Header: "Impact"},
		Column{Header: "Expires"},
		Column{Header: "Reason"},
	)
	for _, ov := range overrides {
		expires := ""
		if ov.ExpiresAt != nil {
			expires = truncateToDate(*ov.ExpiresAt)
		}
		impactStr := ""
		if ov.Impact != nil {
			impactStr = fmt.Sprintf("%.1f", *ov.Impact)
		}
		tbl.AddRow(ov.RequirementID, ov.Type, ov.Status, impactStr, expires, ov.Reason)
	}
	tbl.Render()

	return nil
}

func runAmendVerify(_ *cobra.Command, args []string) error {
	amendPath := args[0]

	amendData, err := readInputFile(amendPath)
	if err != nil {
		return fmt.Errorf("failed to read amendments file: %w", err)
	}

	if _, typeErr := requireDocumentType(amendData, []string{"amendments"}, "hdf amend verify"); typeErr != nil {
		return typeErr
	}

	// If results file provided, do full chain verification
	if len(args) == 2 {
		return runAmendVerifyChain(amendData, args[1])
	}

	// Otherwise: structure, expiry and chain, all scoped to the document itself.
	result, err := amend.VerifyAmendments(amendData)
	if err != nil {
		return err
	}

	// The verdict is the exit code on BOTH paths. Returning early here because
	// the body carries the counts would hand a CI author piping to jq the same
	// false green this command was fixed to stop emitting.
	if jsonOutput {
		output, marshalErr := json.MarshalIndent(result, "", "  ")
		if marshalErr != nil {
			return fmt.Errorf("failed to serialize verification result: %w", marshalErr)
		}
		fmt.Println(string(output))
	} else {
		printVerifySummary(result)
	}

	if result.HasErrors {
		return fmt.Errorf("verification failed: %s", sanitizeOutput(result.FailureSummary()))
	}

	if !jsonOutput {
		fmt.Println("\nAll amendments are valid.")
	}
	return nil
}

// printVerifySummary renders the counts and the chain verdict. Expired and
// invalid stay separate lines because they have different remedies: renew the
// review, versus fix the document.
func printVerifySummary(result *amend.VerifyResult) {
	fmt.Printf("Total amendments: %d\n", result.TotalOverrides)
	fmt.Printf("Valid:            %d\n", result.ValidOverrides)
	fmt.Printf("Expired:          %d\n", result.ExpiredCount)
	fmt.Printf("Invalid:          %d\n", result.InvalidCount)

	switch {
	case !result.Chain.Established:
		fmt.Printf("Chain:            not established\n")
	case result.Chain.Valid:
		fmt.Printf("Chain:            \u2713 verified\n")
	default:
		fmt.Printf("Chain:            \u2717 broken\n")
	}

	for _, brk := range result.Chain.Breaks {
		fmt.Printf("  %s\n", sanitizeOutput(brk))
	}
	// A schema error's field path can carry document-controlled text: labels is
	// an open key space, so a bad label KEY lands in the path verbatim.
	for _, schemaErr := range result.SchemaErrors {
		fmt.Printf("  %s\n", sanitizeOutput(schemaErr))
	}
}

func runAmendVerifyChain(amendData []byte, resultsPath string) error {
	resultsData, err := readInputFile(resultsPath)
	if err != nil {
		return fmt.Errorf("failed to read results file: %w", err)
	}

	result, err := amend.VerifyChain(resultsData, amendData)
	if err != nil {
		return err
	}

	exp := result.ExpirationResult

	if jsonOutput {
		output, marshalErr := json.MarshalIndent(result, "", "  ")
		if marshalErr != nil {
			return fmt.Errorf("failed to serialize chain verification: %w", marshalErr)
		}
		fmt.Println(string(output))
		return chainVerdict(result)
	}

	printVerifySummary(exp)

	if len(result.MissingReqIDs) > 0 {
		fmt.Printf("Missing requirements: %s\n", sanitizeOutput(strings.Join(result.MissingReqIDs, ", ")))
	}

	if err := chainVerdict(result); err != nil {
		return err
	}

	fmt.Println("\nAll checks passed.")
	return nil
}

// chainVerdict turns a full verification result into the command's exit status,
// naming every failing dimension.
func chainVerdict(result *amend.ChainVerifyResult) error {
	exp := result.ExpirationResult
	if !exp.HasErrors && len(result.MissingReqIDs) == 0 {
		return nil
	}
	reasons := exp.FailureSummary()
	if len(result.MissingReqIDs) > 0 {
		reasons = joinReason(reasons, fmt.Sprintf("%d requirementId(s) missing from the results", len(result.MissingReqIDs)))
	}
	return fmt.Errorf("verification failed: %s", sanitizeOutput(reasons))
}

// truncateToDate extracts the date portion from an RFC3339 timestamp string.
// Falls back to the original string if parsing fails.

func truncateToDate(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}

// joinReason appends a reason to a possibly-empty comma-separated list.
func joinReason(existing, reason string) string {
	if existing == "" {
		return reason
	}
	return existing + ", " + reason
}
