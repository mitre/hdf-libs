package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func addSeedFlags(cmd *cobra.Command) { addSeedFlagSet(cmd.Flags()) }

func addSeedFlagSet(fs *pflag.FlagSet) {
	fs.String("uuid-issuer", "",
		"Host of the system that issues ids (e.g. emass.usaf.gov); seeds v5 componentIds when --system-id is not given")
	fs.Bool("uuid-v4", false, "Create random v4 ids instead of deterministic v5 ones")
}

// idOptionsFrom reads and validates the identity flags; one cmd does not define
// reads as unset.
func idOptionsFrom(cmd *cobra.Command) (hdfdoc.IDOptions, error) {
	str := func(name string) string { v, _ := cmd.Flags().GetString(name); return v }
	flag := func(name string) bool { v, _ := cmd.Flags().GetBool(name); return v }
	opts, err := hdfdoc.CLIIDNames.Options(hdfdoc.IDInput{
		SystemID:    str("system-id"),
		ComponentID: str("component-id"),
		Issuer:      str("uuid-issuer"),
		Generate:    flag("generate-component-id"),
		RandomV4:    flag("uuid-v4"),
	})
	if err != nil {
		return opts, err
	}
	if opts.SystemID != "" {
		printDebug("--system-id %s is a version %d UUID", opts.SystemID, opts.SystemIDVersion)
	}
	if opts.ComponentID != "" {
		printDebug("--component-id %s is a version %d UUID", opts.ComponentID, opts.ComponentIDVersion)
	}
	return opts, nil
}

// checkRandomV4 refuses --uuid-v4 on a command where it can only say how to
// create ids and no other flag asks for any.
func checkRandomV4(cmd *cobra.Command, opts hdfdoc.IDOptions) error {
	var asks []string
	for _, name := range []string{"system-id", "uuid-issuer", "component-id", "generate-component-id"} {
		if cmd.Flags().Lookup(name) != nil {
			asks = append(asks, "--"+name)
		}
	}
	return opts.RefuseLoneRandomV4(asks)
}

func assignComponentIDs(components []map[string]any, opts hdfdoc.IDOptions) error {
	return assignAddedComponentIDs(components, nil, opts)
}

// assignAddedComponentIDs assigns ids to added, checked against the document's
// existing components, and prints the warnings.
func assignAddedComponentIDs(added []map[string]any, existing []interface{}, opts hdfdoc.IDOptions) error {
	others, err := hdfdoc.ComponentMaps(existing)
	if err != nil {
		return err
	}
	warnings, err := hdfdoc.AssignAddedComponentIDs(added, others, opts)
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}
	return err
}

// applyComponentIDs assigns the componentIds opts asks for to an HDF document. A
// document with no component keeps its content: a source that names no target
// legitimately produces none, so only the ids go unassigned.
func applyComponentIDs(output []byte, opts hdfdoc.IDOptions) ([]byte, error) {
	assigned, warnings, err := hdfdoc.AssignDocumentComponentIDs(output, opts)
	switch {
	case errors.Is(err, hdfdoc.ErrNoComponents):
		fmt.Fprintf(os.Stderr, "Warning: no componentId was assigned: %v\n", err)
	case err != nil:
		return nil, err
	default:
		output = assigned
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", w)
	}
	return output, nil
}
