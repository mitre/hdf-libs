package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"

	fetchershared "github.com/mitre/hdf-libs/hdf-converters/v3/fetchers/shared/go"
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

// fetchTLSOptions reads TLS flags from the command's persistent flags and
// returns a TLSOptions. Falls back to HDF_CA_CERT and HDF_INSECURE env vars.
func fetchTLSOptions(cmd *cobra.Command) fetchershared.TLSOptions {
	caCert, _ := cmd.Flags().GetString("ca-cert")
	insecure, _ := cmd.Flags().GetBool("insecure")

	// Environment variable fallback (12-factor pattern).
	if caCert == "" {
		caCert = os.Getenv("HDF_CA_CERT")
	}
	if !insecure && os.Getenv("HDF_INSECURE") == "true" {
		insecure = true
	}

	return fetchershared.TLSOptions{
		CACertPath: caCert,
		Insecure:   insecure,
	}
}

// idFlagNames are the identity flags every fetch source inherits.
var idFlagNames = []string{"system-id", "component-id", "uuid-issuer", "uuid-v4"}

// fetchIDOptions reads the identity flags before anything is fetched, so a bad
// UUID or a flag that cannot apply to raw output costs no API call.
func fetchIDOptions(cmd *cobra.Command, format string) (hdfdoc.IDOptions, error) {
	if format == fetchFormatRaw {
		for _, name := range idFlagNames {
			if cmd.Flags().Changed(name) {
				return hdfdoc.IDOptions{}, fmt.Errorf("--%s applies to --format hdf only", name)
			}
		}
	}
	opts, err := idOptionsFrom(cmd)
	if err != nil {
		return opts, err
	}
	return opts, checkRandomV4(cmd, opts)
}

// writeFetchedHDF assigns the requested componentIds to fetched HDF output and
// writes it, schema-validated when validate is set.
func writeFetchedHDF(cmd *cobra.Command, output []byte, path string, ids hdfdoc.IDOptions, validate bool) error {
	output, err := applyComponentIDs(output, ids)
	if err != nil {
		return err
	}
	if !validate {
		return writeConvertOutput(output, path)
	}
	return writeValidatedHDFOutput(cmd, output, path)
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

Component id options (inherited by all subcommands, --format hdf only):
  --system-id <uuid>      Seed each component's v5 componentId from the system's UUID
  --uuid-issuer <host>    Seed them from the issuer's namespace instead
  --component-id <uuid>   The componentId of the one component; salts several
  --uuid-v4               Random v4 ids instead of v5

Environment variables: HDF_CA_CERT, HDF_INSECURE=true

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
	cmd.PersistentFlags().String("system-id", "",
		"System UUID, any RFC 9562 version; seeds each component's v5 componentId and is recorded in externalIds, --format hdf only")
	cmd.PersistentFlags().String("component-id", "",
		"componentId (a UUID) for the one component in the output; with several, or with --group, salts each one's v5 id, --format hdf only")
	addSeedFlagSet(cmd.PersistentFlags())

	cmd.AddCommand(newFetchAWSConfigCmd())
	cmd.AddCommand(newFetchAWSSecurityHubCmd())
	cmd.AddCommand(newFetchDefectDojoCmd())
	cmd.AddCommand(newFetchGitlabCmd())
	cmd.AddCommand(newFetchGitlabVulnerabilitiesCmd())
	cmd.AddCommand(newFetchSonarqubeCmd())
	cmd.AddCommand(newFetchSplunkCmd())

	return cmd
}
