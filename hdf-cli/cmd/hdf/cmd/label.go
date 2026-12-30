package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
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

The document root's own labels and external IDs, when it has any, are listed
first under "System (root):". Each component then shows its effective values:
its own, plus the root's for every key it does not set, marked "(inherited)".

--json prints an object: "root" holds the root's labels and externalIds and is
omitted when the root has none; "components" is an array with each component's
effective labels and externalIds, and inheritedLabels / inheritedExternalIds
naming the keys that came from the root.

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
are overwritten, and the command warns of each different value it replaces.
The file is modified in-place unless --output is specified.

--external-id scheme=value writes a foreign key into each target's externalIds.
Repeat the flag for several schemes. A scheme already present is overwritten,
with the same warning when its value differs; other schemes are left as they
are. The value is carried verbatim, so it may be any non-empty string. By
default every target gets the identifier; pass --component-name to write it on
one target only. The command fails, and writes
nothing, when the document has no target to carry the identifier, or when
--component-name matches no target or more than one.

--component-id and --generate-component-id stamp every target, and fail the same
way on a document with no target to stamp.

--system <file> (default $HDF_SYSTEM_FILE) writes an hdf-system file's labels and
externalIds onto an hdf-results document as hdf convert --system does: the
system's root values to the results root, and a matched system component's to
the results component it matches. The key=value pairs and --external-id are
written first and win over the file, and each conflict is warned. --system ""
turns off $HDF_SYSTEM_FILE. On an hdf-system document the file is not applied,
with a warning.

Examples:
  hdf label set results.json system=Portal
  hdf label set results.json env=prod team=security
  hdf label set results.json env=prod -o labeled.json
  hdf label set results.json --component-id aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
  hdf label set results.json --generate-component-id
  hdf label set results.json --external-id cmdb=CI0012345 --external-id emass=1234
  hdf label set results.json --external-id cmdb=CI0012345 --component-name web-server-01
  hdf label set results.json --system system.yml`,
		Args: cobra.MinimumNArgs(1),
		RunE: runLabelSet,
	}

	cmd.Flags().StringP("output", "o", "", "Write to a different file instead of modifying in-place")
	cmd.Flags().String("component-id", "", "Set componentId (a UUID) on all components")
	cmd.Flags().Bool("generate-component-id", false, "Generate a unique componentId for each component")
	cmd.Flags().StringArray("external-id", nil, "Set an external ID as scheme=value (repeatable, e.g. --external-id cmdb=CI0012345); surrounding whitespace is trimmed from the scheme, the value is carried verbatim")
	cmd.Flags().String("component-name", "", "Apply --external-id only to the component with this name")
	addSystemFlag(cmd.Flags(), "hdf-results documents only")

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
ambiguous name is rejected before anything is written.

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

	view, err := extractLabelView(data)
	if err != nil {
		return err
	}

	if jsonOutput {
		return printLabelShowJSON(view)
	}
	printLabelShowText(view)
	return nil
}

func printLabelShowJSON(view labelShowView) error {
	output, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize labels: %w", err)
	}
	fmt.Println(string(output))
	return nil
}

func printLabelShowText(view labelShowView) {
	if view.Root != nil {
		fmt.Println("System (root):")
		printLabelBlock(view.Root.Labels, nil, view.Root.ExternalIDs, nil)
		fmt.Println()
	}

	if len(view.Components) == 0 {
		fmt.Println("No components found.")
		return
	}

	for i, info := range view.Components {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("Component: %s [%s]\n", info.Name, info.Type)
		printLabelBlock(info.Labels, info.InheritedLabels, info.ExternalIDs, info.InheritedExternalIDs)
	}
}

// printLabelBlock prints one level's labels, then its external IDs when it has any.
func printLabelBlock(labels map[string]string, inheritedLabels []string, ids map[string]string, inheritedIDs []string) {
	if len(labels) == 0 {
		fmt.Println("  (no labels)")
	}
	printSortedPairs("  ", labels, inheritedLabels)
	if len(ids) > 0 {
		fmt.Println("  External IDs:")
		printSortedPairs("    ", ids, inheritedIDs)
	}
}

// printSortedPairs prints "key = value" lines in key order, marking each key in
// inherited as having come from the document root.
func printSortedPairs(indent string, pairs map[string]string, inherited []string) {
	keys := make([]string, 0, len(pairs))
	for k := range pairs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		marker := ""
		if slices.Contains(inherited, k) {
			marker = " (inherited)"
		}
		fmt.Printf("%s%s = %s%s\n", indent, k, pairs[k], marker)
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
	componentID   string
	generateCID   bool
	externalIDs   map[string]string
	componentName string
	system        *hdfdoc.System
}

// How label set's own values are named when one wins over the system file's.
const (
	labelPairsSource  = "key=value"
	externalIDsSource = "--external-id"
)

func parseLabelSetRequest(cmd *cobra.Command, labelPairs []string) (labelSetRequest, error) {
	var req labelSetRequest
	req.componentID, _ = cmd.Flags().GetString("component-id")
	req.generateCID, _ = cmd.Flags().GetBool("generate-component-id")
	req.componentName, _ = cmd.Flags().GetString("component-name")
	externalIDPairs := externalIDFlag(cmd)
	var err error
	if req.system, err = loadSystemFile(cmd); err != nil {
		return req, err
	}

	if len(labelPairs) == 0 && req.componentID == "" && !req.generateCID && len(externalIDPairs) == 0 &&
		req.componentName == "" && req.system == nil {
		return req, fmt.Errorf("no labels, component-id, external-id or system flags provided; nothing to set\n" +
			"Usage: hdf label set <file> key=value [key=value...]\n" +
			"  or:  hdf label set <file> --component-id <uuid>\n" +
			"  or:  hdf label set <file> --generate-component-id\n" +
			"  or:  hdf label set <file> --external-id <scheme>=<value>\n" +
			"  or:  hdf label set <file> --system <file>")
	}

	if req.labels, err = parseLabelsFlag(labelPairs); err != nil {
		return req, err
	}
	if idErr := checkComponentIDFlag(req.componentID); idErr != nil {
		return req, idErr
	}
	if req.externalIDs, err = parseExternalIDsFlag(externalIDPairs); err != nil {
		return req, err
	}
	if req.componentName != "" {
		if len(req.externalIDs) == 0 {
			return req, fmt.Errorf("--component-name selects the component for --external-id; pass at least one --external-id")
		}
		if len(req.labels) > 0 || req.componentID != "" || req.generateCID {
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

	result, err := applyLabelSetRequest(data, req)
	if err != nil {
		return err
	}

	outputPath, _ := cmd.Flags().GetString("output")
	return writeLabelOutput(result, filePath, outputPath)
}

// applyLabelSetRequest writes the labels, then the component ids, then the
// external IDs, warning of each different value it replaces, and then the
// system file, so its components are matched against what was just written.
func applyLabelSetRequest(data []byte, req labelSetRequest) ([]byte, error) {
	replaced, err := hdfdoc.ReplacedValues(data, "labels", req.labels, "")
	if err != nil {
		return nil, err
	}
	printWarnings(replaced)
	result, err := hdfdoc.ApplyLabels(data, req.labels)
	if err != nil {
		return nil, err
	}

	if req.componentID != "" || req.generateCID {
		if result, err = hdfdoc.ApplyComponentID(result, req.componentID, req.generateCID); err != nil {
			return nil, err
		}
	}

	if replaced, err = hdfdoc.ReplacedValues(result, "externalIds", req.externalIDs, req.componentName); err != nil {
		return nil, err
	}
	printWarnings(replaced)
	if result, err = hdfdoc.ApplyExternalIDs(result, req.externalIDs, req.componentName); err != nil {
		return nil, err
	}
	return applySystemFile(result, req.system, hdfdoc.Caller{
		Labels: req.labels, LabelsSource: labelPairsSource,
		ExternalIDs: req.externalIDs, ExternalIDsSource: externalIDsSource,
	})
}

// checkComponentIDFlag accepts an unset --component-id; a set one must be a UUID.
func checkComponentIDFlag(componentID string) error {
	if componentID == "" {
		return nil
	}
	if err := hdfdoc.ValidateComponentID(componentID); err != nil {
		return fmt.Errorf("invalid --component-id: %w", err)
	}
	return nil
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
