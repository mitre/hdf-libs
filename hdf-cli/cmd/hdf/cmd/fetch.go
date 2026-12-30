package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	httpguard "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/httpguard"
)

// Valid values for the --format flag on fetch subcommands.
const (
	fetchFormatHDF = "hdf"
	fetchFormatRaw = "raw"
)

// validateFetchFormat checks that format is "hdf" or "raw".
func validateFetchFormat(format string) error {
	switch format {
	case fetchFormatHDF, fetchFormatRaw:
		return nil
	default:
		return fmt.Errorf("invalid --format value %q: must be %q or %q", format, fetchFormatHDF, fetchFormatRaw)
	}
}

// loadFetchSystem loads the system file for a fetch that writes HDF. --system with
// --format raw is a mistake; $HDF_SYSTEM_FILE is not read for raw output.
func loadFetchSystem(cmd *cobra.Command, format string) (*hdfdoc.System, error) {
	if format != fetchFormatRaw {
		return loadSystemFile(cmd)
	}
	if cmd.Flags().Changed(systemFlag) {
		return nil, fmt.Errorf("--%s applies to --format %s only, not --format %s", systemFlag, fetchFormatHDF, fetchFormatRaw)
	}
	return nil, nil
}

// writeFetchedHDF writes fetched HDF, validated, with the system file applied.
func writeFetchedHDF(cmd *cobra.Command, output []byte, system *hdfdoc.System, path string) error {
	output, err := applySystemFile(output, system, hdfdoc.Caller{})
	if err != nil {
		return err
	}
	return writeValidatedHDFOutput(cmd, output, path)
}

// fetchTLSOptions reads TLS flags from the command's persistent flags and
// returns a TLSOptions. Falls back to HDF_CA_CERT and HDF_INSECURE env vars.
func fetchTLSOptions(cmd *cobra.Command) httpguard.TLSOptions {
	caCert, _ := cmd.Flags().GetString("ca-cert")
	insecure, _ := cmd.Flags().GetBool("insecure")

	// Environment variable fallback (12-factor pattern).
	if caCert == "" {
		caCert = os.Getenv("HDF_CA_CERT")
	}
	if !insecure && os.Getenv("HDF_INSECURE") == "true" {
		insecure = true
	}

	return httpguard.TLSOptions{
		CACertPath: caCert,
		Insecure:   insecure,
	}
}

// NewFetchCmd creates the fetch command.
// Each source that requires live API access is a subcommand.
func NewFetchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fetch <source>",
		Short: "Fetch security data from a live API and convert to HDF",
		Long: `Fetch data directly from a security tool's API and convert to HDF in one step.

Unlike 'hdf convert', which reads a pre-exported file, 'hdf fetch' connects to
the tool's API at runtime using the credentials you provide and produces HDF output
without any intermediate file.

Use --format raw to skip conversion and save the native tool output as-is.

TLS options (inherited by all subcommands):
  --ca-cert <path>   PEM CA certificate bundle for custom/corporate CAs
  --insecure         Skip TLS verification (dev/test only, prints warning)

System file (inherited by all subcommands):
  --system <file>    hdf-system file (.json, .yml or .yaml) whose labels and
                     externalIds are written onto the HDF output; not read
                     with --format raw (default: $HDF_SYSTEM_FILE)

Environment variables: HDF_CA_CERT, HDF_INSECURE=true, HDF_SYSTEM_FILE

Available sources:
  aws-config        AWS Config compliance evaluation results
  aws-securityhub   AWS Security Hub ASFF findings (supports --check for credential verification)
  defectdojo        DefectDojo findings (supports --check for credential verification)
  gitlab            GitLab pipeline security scan artifacts
  gitlab-vulnerabilities  GitLab Vulnerability Report with triage state (Ultimate; supports --check)
  sonarqube         SonarQube static analysis issues
  splunk            Splunk HDF evaluation events

Examples:
  hdf fetch aws-config --region us-east-1 output.json
  hdf fetch aws-securityhub --region us-east-1 output.json
  hdf fetch aws-securityhub --region us-east-1 --check       # verify creds only
  hdf fetch defectdojo --url https://defectdojo.example.com output.json
  hdf fetch gitlab --project my-org/my-project --job semgrep-sast output.json
  hdf fetch gitlab-vulnerabilities --project my-org/my-project output.json
  hdf fetch sonarqube --url https://sonarqube.example.com --project-key my-project output.json
  hdf fetch splunk --url https://splunk.example.com --index hdf --guid <guid> output.json

  # Custom CA certificate for internal instances
  hdf fetch sonarqube --ca-cert /path/to/internal-ca.pem --url https://sonar.internal ...

  # Skip TLS verification (dev/test only)
  hdf fetch gitlab --insecure --url https://gitlab.dev.local ...`,
	}

	// TLS flags are persistent so all subcommands inherit them.
	cmd.PersistentFlags().String("ca-cert", "", "Path to PEM CA certificate bundle for custom/corporate CAs")
	cmd.PersistentFlags().Bool("insecure", false, "Skip TLS certificate verification (prints warning)")
	addSystemFlag(cmd.PersistentFlags(), "--format hdf only")

	cmd.AddCommand(newFetchAWSConfigCmd())
	cmd.AddCommand(newFetchAWSSecurityHubCmd())
	cmd.AddCommand(newFetchDefectDojoCmd())
	cmd.AddCommand(newFetchGitlabCmd())
	cmd.AddCommand(newFetchGitlabVulnerabilitiesCmd())
	cmd.AddCommand(newFetchSonarqubeCmd())
	cmd.AddCommand(newFetchSplunkCmd())

	return cmd
}
