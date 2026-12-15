package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	"github.com/spf13/cobra"
)

// NewLabelCmd creates the label command with set, show, and remove subcommands.
func NewLabelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "label",
		Short: "Manage labels and external IDs on HDF file targets",
		Long: `Add, remove, or display labels and external IDs on targets in an HDF file.

Labels are key=value pairs stored on each target in the HDF document, used for
grouping and selection. External IDs are scheme=value foreign keys into other
systems (a CMDB asset ID, an eMASS system ID, a cloud resource ID), stored in
each target's externalIds and never used as a selector.

Examples:
  hdf label show results.json
  hdf label set results.json system=Portal environment=production
  hdf label remove results.json system environment
  hdf label set results.json env=prod -o labeled.json
  hdf label set results.json --external-id cmdb=CI0012345`,
	}

	cmd.AddCommand(newLabelShowCmd())
	cmd.AddCommand(newLabelSetCmd())
	cmd.AddCommand(newLabelRemoveCmd())

	return cmd
}

func newLabelShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show <file>",
		Short: "Display labels and external IDs on all targets",
		Long: `Display the labels and external IDs currently set on all targets in an HDF file.

Examples:
  hdf label show results.json
  hdf label show results.json --json`,
		Args: cobra.ExactArgs(1),
		RunE: runLabelShow,
	}
}

func newLabelSetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set <file> [<key>=<value>...]",
		Short: "Set labels and external IDs on all targets",
		Long: `Set one or more labels on all targets in an HDF file.

Labels are specified as key=value pairs. Existing labels with the same key
are overwritten. The file is modified in-place unless --output is specified.

--external-id scheme=value writes a foreign key into each target's externalIds.
Repeat the flag for several schemes. A scheme already present is overwritten;
other schemes are left as they are. The value is carried verbatim, so it may be
any non-empty string. By default every target gets the identifier; pass
--component-name to write it on one target only. The command fails, and writes
nothing, when the document has no target to carry the identifier, or when
--component-name matches no target or more than one. The systemUUID and
uuidIssuer schemes are refused: --system-id and --uuid-issuer record them.

--system-id or --uuid-issuer derives each component's componentId as a v5 UUID
from that seed and the component's identity fields, and records the seed in its
externalIds, refusing a component that records a different one;
--generate-component-id derives it without a seed. --component-id is stored
verbatim on a document with one component; with several, it salts each one's
v5 id instead. An existing componentId is never replaced, and a
component with no identity field gets none. Each fails, writing nothing, on a
document with no component.

Examples:
  hdf label set results.json system=Portal
  hdf label set results.json env=prod team=security
  hdf label set results.json env=prod -o labeled.json
  hdf label set results.json --component-id 9b2f6c3e-1a4d-4e8b-9c7f-2d5e8a1b3c4d
  hdf label set results.json --system-id 919108f7-52d1-4320-9bac-f847db4148a8
  hdf label set results.json --generate-component-id
  hdf label set results.json --external-id cmdb=CI0012345 --external-id emass=1234
  hdf label set results.json --external-id cmdb=CI0012345 --component-name web-server-01`,
		Args: cobra.MinimumNArgs(1),
		RunE: runLabelSet,
	}

	cmd.Flags().StringP("output", "o", "", "Write to a different file instead of modifying in-place")
	cmd.Flags().String("component-id", "",
		"componentId (a UUID) for a document's one component; with several, salts each one's v5 id")
	cmd.Flags().Bool("generate-component-id", false,
		"Derive a v5 componentId for each component from its identity fields, without a --system-id or --uuid-issuer seed")
	cmd.Flags().String("system-id", "",
		"System UUID, any RFC 9562 version; seeds each component's v5 componentId and is recorded in externalIds")
	addSeedFlags(cmd)
	cmd.Flags().StringArray("external-id", nil, "Set an external ID as scheme=value (repeatable, e.g. --external-id cmdb=CI0012345); surrounding whitespace is trimmed from the scheme, the value is carried verbatim")
	cmd.Flags().String("component-name", "", "Apply --external-id only to the component with this name")

	return cmd
}

func newLabelRemoveCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remove <file> [<key>...]",
		Short: "Remove labels and external IDs from all targets",
		Long: `Remove one or more label keys from all targets in an HDF file.

Missing keys are silently ignored. The file is modified in-place unless
--output is specified.

--external-id scheme removes that scheme from each target's externalIds.
Repeat the flag for several schemes; pass --component-name to remove it from
one target only. The name must match exactly one component: a name is not
identity, so a document may carry two components with the same one, and an
ambiguous name is rejected before anything is written. The systemUUID and
uuidIssuer schemes are refused, since componentIds were derived from them.

Examples:
  hdf label remove results.json system
  hdf label remove results.json system environment
  hdf label remove results.json system -o cleaned.json
  hdf label remove results.json --external-id cmdb`,
		Args: cobra.MinimumNArgs(1),
		RunE: runLabelRemove,
	}

	cmd.Flags().StringP("output", "o", "", "Write to a different file instead of modifying in-place")
	cmd.Flags().StringArray("external-id", nil, "Remove an external ID scheme (repeatable, e.g. --external-id cmdb); surrounding whitespace is trimmed from the scheme")
	cmd.Flags().String("component-name", "", "Remove --external-id only from the component with this name")

	return cmd
}

// gateLabelInput enforces the label commands' input contract at the boundary:
// the document must be a schema-valid HDF results or system document (labels
// live on components[], which both carry). A legacy v2 / non-HDF / schema-invalid
// document is rejected before any render (show) or mutation (set/remove), rather
// than silently no-opping or rewriting a non-HDF file in place.
func gateLabelInput(data []byte) error {
	if _, typeErr := requireDocumentType(data, []string{"results", "system"}, "hdf label"); typeErr != nil {
		return typeErr
	}
	if valErr := validateHDFDocument(data); valErr != nil {
		return fmt.Errorf("input failed schema validation: %w", valErr)
	}
	return nil
}

func runLabelShow(_ *cobra.Command, args []string) error {
	filePath := args[0]

	data, err := readInputFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	if gateErr := gateLabelInput(data); gateErr != nil {
		return gateErr
	}

	infos, err := extractComponentLabels(data)
	if err != nil {
		return err
	}

	if jsonOutput {
		output, err := json.MarshalIndent(infos, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to serialize labels: %w", err)
		}
		fmt.Println(string(output))
		return nil
	}

	if len(infos) == 0 {
		fmt.Println("No components found.")
		return nil
	}

	for i, info := range infos {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("Component: %s [%s]\n", info.Name, info.Type)
		if len(info.Labels) == 0 {
			fmt.Println("  (no labels)")
		}
		printSortedPairs("  ", info.Labels)
		if len(info.ExternalIDs) > 0 {
			fmt.Println("  External IDs:")
			printSortedPairs("    ", info.ExternalIDs)
		}
	}

	return nil
}

// printSortedPairs prints "key = value" lines in key order.
func printSortedPairs(indent string, pairs map[string]string) {
	keys := make([]string, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%s%s = %s\n", indent, k, pairs[k])
	}
}

// externalIDFlag reads the repeatable --external-id flag. pflag reports a lone
// empty value as no values at all, which would turn `--external-id ""` into a
// silent no-op, so a flag that was set but came back empty is restored.
func externalIDFlag(cmd *cobra.Command) []string {
	values, _ := cmd.Flags().GetStringArray("external-id")
	if len(values) == 0 && cmd.Flags().Changed("external-id") {
		return []string{""}
	}
	return values
}

// labelSetRequest is everything `label set` was asked to write, parsed and
// validated before the file is read so a bad argument can never leave a partial
// write behind.
type labelSetRequest struct {
	labels        map[string]string
	ids           hdfdoc.IDOptions
	externalIDs   map[string]string
	componentName string
}

func parseLabelSetRequest(cmd *cobra.Command, labelPairs []string) (labelSetRequest, error) {
	var req labelSetRequest
	var err error
	if req.ids, err = idOptionsFrom(cmd); err != nil {
		return req, err
	}
	if v4Err := checkRandomV4(cmd, req.ids); v4Err != nil {
		return req, v4Err
	}
	req.componentName, _ = cmd.Flags().GetString("component-name")
	externalIDPairs := externalIDFlag(cmd)

	if len(labelPairs) == 0 && !req.ids.Requested() && len(externalIDPairs) == 0 && req.componentName == "" {
		return req, fmt.Errorf("no labels, component-id or external-id flags provided; nothing to set\n" +
			"Usage: hdf label set <file> key=value [key=value...]\n" +
			"  or:  hdf label set <file> --component-id <uuid>\n" +
			"  or:  hdf label set <file> --generate-component-id\n" +
			"  or:  hdf label set <file> --external-id <scheme>=<value>")
	}

	if req.labels, err = parseLabelsFlag(labelPairs); err != nil {
		return req, err
	}
	if req.externalIDs, err = parseExternalIDsFlag(externalIDPairs); err != nil {
		return req, err
	}
	if req.componentName != "" {
		if len(req.externalIDs) == 0 {
			return req, fmt.Errorf("--component-name selects the component for --external-id; pass at least one --external-id")
		}
		if len(req.labels) > 0 || req.ids.Requested() {
			return req, fmt.Errorf("--component-name applies to --external-id only; labels and component-id flags are written to every component, so set them in a separate invocation")
		}
	}
	return req, nil
}

func runLabelSet(cmd *cobra.Command, args []string) error {
	filePath := args[0]

	req, err := parseLabelSetRequest(cmd, args[1:])
	if err != nil {
		return err
	}

	data, err := readInputFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	if gateErr := gateLabelInput(data); gateErr != nil {
		return gateErr
	}

	result, err := hdfdoc.ApplyLabels(data, req.labels)
	if err != nil {
		return err
	}

	result, warnings, err := hdfdoc.AssignDocumentComponentIDs(result, req.ids)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}

	result, err = hdfdoc.ApplyExternalIDs(result, req.externalIDs, req.componentName)
	if err != nil {
		return err
	}

	outputPath, _ := cmd.Flags().GetString("output")
	return writeLabelOutput(result, filePath, outputPath)
}

func runLabelRemove(cmd *cobra.Command, args []string) error {
	filePath := args[0]
	keys := args[1:]

	componentName, _ := cmd.Flags().GetString("component-name")
	schemes, err := parseExternalIDSchemes(externalIDFlag(cmd))
	if err != nil {
		return err
	}

	if len(keys) == 0 && len(schemes) == 0 && componentName == "" {
		return fmt.Errorf("no label keys or --external-id schemes provided; nothing to remove\n" +
			"Usage: hdf label remove <file> key [key...]\n" +
			"  or:  hdf label remove <file> --external-id <scheme>")
	}
	if componentName != "" {
		if len(schemes) == 0 {
			return fmt.Errorf("--component-name selects the component for --external-id; pass at least one --external-id")
		}
		if len(keys) > 0 {
			return fmt.Errorf("--component-name applies to --external-id only; label keys are removed from every component, so remove them in a separate invocation")
		}
	}

	data, err := readInputFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	if gateErr := gateLabelInput(data); gateErr != nil {
		return gateErr
	}

	result, err := removeLabels(data, keys)
	if err != nil {
		return err
	}

	result, err = hdfdoc.RemoveExternalIDs(result, schemes, componentName)
	if err != nil {
		return err
	}

	outputPath, _ := cmd.Flags().GetString("output")
	return writeLabelOutput(result, filePath, outputPath)
}

// writeLabelOutput writes the result to the output path, or the original file
// if no output path is specified.
func writeLabelOutput(data []byte, originalPath, outputPath string) error {
	if err := requireOutputForStdin(originalPath, outputPath, "document"); err != nil {
		return err
	}
	target := originalPath
	if outputPath != "" {
		target = outputPath
	}

	if err := validateHDFDocument(data); err != nil {
		return fmt.Errorf("document failed validation before write: %w", err)
	}

	// Ensure trailing newline for well-formed JSON files
	if len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}

	if err := atomicfile.WriteFile(target, data, 0o600); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	if outputPath != "" {
		fmt.Fprintf(os.Stderr, "Labels written to %s\n", target)
	} else {
		fmt.Fprintf(os.Stderr, "Labels updated in %s\n", target)
	}

	return nil
}

// formatLabelPairs formats a label map as a sorted, comma-separated string
// of key=value pairs for display purposes.
func formatLabelPairs(labels map[string]string) string {
	if len(labels) == 0 {
		return "(none)"
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, fmt.Sprintf("%s=%s", k, labels[k]))
	}
	return strings.Join(pairs, ", ")
}
