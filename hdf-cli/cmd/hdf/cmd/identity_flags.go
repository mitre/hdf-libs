package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// cliIDNames name the identity flags in refusals.
var cliIDNames = hdfdoc.IDNames{SystemID: "--system-id", ComponentID: "--component-id", Issuer: "--uuid-issuer", RandomV4: "--uuid-v4"}

// idFlags are the identity flags as typed; options() validates and normalizes them.
type idFlags struct {
	systemID    string
	componentID string
	issuer      string
	generate    bool
	randomV4    bool
}

func addSeedFlags(cmd *cobra.Command) { addSeedFlagSet(cmd.Flags()) }

func addSeedFlagSet(fs *pflag.FlagSet) {
	fs.String("uuid-issuer", "",
		"Host of the system that issues ids (e.g. emass.usaf.gov); seeds v5 componentIds when --system-id is not given")
	fs.Bool("uuid-v4", false, "Create random v4 ids instead of deterministic v5 ones")
}

// idFlagsFrom reads the identity flags; one cmd does not define reads as unset.
func idFlagsFrom(cmd *cobra.Command) idFlags {
	str := func(name string) string { v, _ := cmd.Flags().GetString(name); return v }
	flag := func(name string) bool { v, _ := cmd.Flags().GetBool(name); return v }
	return idFlags{
		systemID:    str("system-id"),
		componentID: str("component-id"),
		issuer:      str("uuid-issuer"),
		generate:    flag("generate-component-id"),
		randomV4:    flag("uuid-v4"),
	}
}

func idOptionsFrom(cmd *cobra.Command) (hdfdoc.IDOptions, error) {
	return idFlagsFrom(cmd).options()
}

func (f idFlags) options() (hdfdoc.IDOptions, error) {
	opts := hdfdoc.IDOptions{Generate: f.generate, RandomV4: f.randomV4}
	if f.systemID != "" {
		id, version, err := hdfdoc.ParseIDFlag("--system-id", f.systemID)
		if err != nil {
			return opts, err
		}
		printDebug("--system-id %s is a version %d UUID", id, version)
		opts.SystemID = id
	}
	if f.componentID != "" {
		id, _, err := hdfdoc.ParseIDFlag("--component-id", f.componentID)
		if err != nil {
			return opts, err
		}
		opts.ComponentID = id
	}
	if f.issuer != "" {
		host, err := hdfutil.CanonicalIssuer(f.issuer)
		if err != nil {
			return opts, fmt.Errorf("invalid --uuid-issuer: %w", err)
		}
		opts.Issuer = host
	}
	return opts, nil
}

// checkRandomV4 refuses --uuid-v4 on a command where it can only say how to
// create ids and no other flag asks for any.
func checkRandomV4(cmd *cobra.Command, opts hdfdoc.IDOptions) error {
	if !opts.RandomV4 || opts.Requested() {
		return nil
	}
	var asks []string
	for _, name := range []string{"system-id", "uuid-issuer", "component-id", "generate-component-id"} {
		if cmd.Flags().Lookup(name) != nil {
			asks = append(asks, "--"+name)
		}
	}
	return fmt.Errorf("--uuid-v4 says how to create componentIds; also give one of %s", strings.Join(asks, ", "))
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
