package cmd

import (
	"fmt"
	"os"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/spf13/cobra"
)

// idFlags are the identity flags as typed; options() validates and normalizes them.
type idFlags struct {
	systemID string
	issuer   string
	generate bool
	randomV4 bool
}

func (f *idFlags) addSeedFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.issuer, "uuid-issuer", "",
		"Host of the system that issues ids (e.g. emass.usaf.gov); seeds v5 componentIds when --system-id is not given")
	cmd.Flags().BoolVar(&f.randomV4, "uuid-v4", false, "Create random v4 ids instead of deterministic v5 ones")
}

func (f *idFlags) options() (hdfdoc.IDOptions, error) {
	opts := hdfdoc.IDOptions{Generate: f.generate, RandomV4: f.randomV4}
	if f.systemID != "" {
		id, version, err := hdfdoc.ParseIDFlag("--system-id", f.systemID)
		if err != nil {
			return opts, err
		}
		printDebug("--system-id %s is a version %d UUID", id, version)
		opts.SystemID = id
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
