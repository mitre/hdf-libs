package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/spf13/cobra"
)

func newAmendExtractCmd() *cobra.Command {
	var (
		fromPath     string
		outputPath   string
		strippedPath string
		draft        bool
	)

	cmd := &cobra.Command{
		Use:   "extract --from <results-file> [-o output] [--stripped-results file] [--draft]",
		Short: "Move the inline overrides of an HDF results file into an amendments document",
		Long: `Write the statusOverrides[] carried inside an HDF results file as a standalone
hdf-amendments document, so the scan and the decisions about it can be kept,
reviewed and applied separately.

Each inline override in force at the results document's own timestamp becomes
one amendment, in document order, carrying every field unchanged plus
requirementId (the requirement's id) and baselineRef (its baseline's name).
An override a later decision ended (revokedAt at or before that timestamp) is
history: it is left out and counted on stderr. An override whose own expiresAt
has passed without being revoked is a lapse to review, so extraction refuses,
names each one and writes nothing, as 'hdf amend apply' refuses an expired
amendment.
disposition, effectiveStatus and effectiveImpact are never copied: they are
derived, and 'hdf amend apply' recomputes them. A results file with no
override in force is an error, since an amendments document needs at least
one. An override that cannot form a valid amendment is reported, not repaired.

The document is chained with previousChecksum, the same tamper evidence
'hdf amend create' writes, so 'hdf amend verify' reports "Chain: verified".
Overrides that already carry previousChecksum links, as 'hdf amend apply'
writes them, keep their chain unchanged when it verifies over the overrides
extracted; a broken or missing link, including one a left-out revoked override
breaks, is refused, naming the first. An override carrying a signature is
refused, since a chain would invalidate it. With --draft the document is
instead marked "_draft": true and left unchained, carrying either unchanged,
which 'hdf amend apply' refuses until a reviewer removes the marker: use it when the
results came from a source you do not trust to attribute its overrides, such
as a report file anyone could have edited.

--stripped-results also writes the results with statusOverrides, disposition,
effectiveStatus, effectiveImpact and effectiveChecksum removed from every
requirement and preAmendmentChecksum removed from the root. Applying
the extracted amendments to that file gives back the original effective
posture.

Examples:
  hdf amend extract --from results.json -o amendments.json
  hdf amend extract --from results.json -o amendments.json --stripped-results scan.json
  hdf amend apply --results scan.json --amendments amendments.json -o merged.json
  hdf amend extract --from report-hdf.json --draft -o draft.json`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runAmendExtract(fromPath, outputPath, strippedPath, draft)
		},
	}

	cmd.Flags().StringVar(&fromPath, "from", "", "HDF results file to extract inline overrides from (required)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Amendments output file (default: stdout)")
	cmd.Flags().StringVar(&strippedPath, "stripped-results", "",
		"Also write the results with every override and derived field removed to this file")
	cmd.Flags().BoolVar(&draft, "draft", false,
		"Mark the document _draft and leave it unchained, for overrides from an untrusted source")
	_ = cmd.MarkFlagRequired("from")

	return cmd
}

func runAmendExtract(fromPath, outputPath, strippedPath string, draft bool) error {
	data, err := readInputFile(fromPath)
	if err != nil {
		return fmt.Errorf("failed to read results file: %w", err)
	}
	if _, typeErr := requireDocumentType(data, []string{"results"}, "hdf amend extract"); typeErr != nil {
		return typeErr
	}
	if result := validators.ValidateResults(data); !result.Valid {
		return fmt.Errorf("results document is not schema-valid HDF: %s", firstValidationError(result))
	}

	res, err := amend.ExtractOverrides(data, amend.ExtractOptions{Draft: draft})
	if err != nil {
		return errors.New(sanitizeOutput(err.Error()))
	}
	if strippedPath != "" {
		if err := writeStrippedResults(data, strippedPath); err != nil {
			return err
		}
	}
	if err := writeExtractedAmendments(res.Output, outputPath); err != nil {
		return err
	}

	kind := "a chained amendments document"
	switch {
	case draft:
		kind = "a draft (refused by 'hdf amend apply' until the \"_draft\" marker is removed)"
	case res.KeptChain:
		kind = "an amendments document that kept the existing verified chain"
	}
	fmt.Fprintf(os.Stderr, "Extracted %d in-force override(s) as %s; %d revoked by %s left out\n",
		res.Extracted, kind, res.Revoked, res.Reference)
	return nil
}

// writeStrippedResults writes the results without their amendment fields, schema-checked.
func writeStrippedResults(data []byte, path string) error {
	stripped, err := amend.StripOverrides(data)
	if err != nil {
		return err
	}
	if err := validateHDFDocument(stripped); err != nil {
		return fmt.Errorf("stripped results failed schema validation: %w", err)
	}
	if err := atomicfile.WriteFile(path, append(stripped, '\n'), 0o600); err != nil {
		return fmt.Errorf("failed to write stripped results: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Stripped results written to %s\n", path)
	return nil
}

// writeExtractedAmendments writes an amendments document to path, or to stdout.
func writeExtractedAmendments(data []byte, path string) error {
	if path == "" {
		fmt.Println(string(data))
		return nil
	}
	if err := atomicfile.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("failed to write amendments: %w", err)
	}
	fmt.Fprintf(os.Stderr, "Amendments written to %s\n", path)
	return nil
}
