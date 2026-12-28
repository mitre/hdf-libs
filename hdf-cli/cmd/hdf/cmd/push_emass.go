package cmd

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
)

func newPushEmassCmd(opts *pushOptions) *cobra.Command {
	var operatorPath string
	cmd := &cobra.Command{
		Use:   "emass <evidence-package>",
		Short: "Push an evidence package to an eMASS system",
		Long: `Push an HDF evidence package to the eMASS system its hdf-system document names.

The system is the document's identifier, read as an eMASS system id when its
identifierScheme is https://emass.mil. eMASS must already hold the system; a
push never creates one, and an identifier eMASS does not hold fails before
anything is written.

Test results come from the package's results documents, POA&M items from its
amendments, and artifacts from its externalEvidence files.

Environment (emasser's own names):
  EMASSER_HOST_URL         the eMASS instance (required)
  EMASSER_API_KEY          the API key (required)
  EMASSER_USER_UID         the user id eMASS attributes writes to (required to write)
  EMASSER_CERT_FILE_PATH   PEM client certificate, with EMASSER_KEY_FILE_PATH
  EMASSER_KEY_FILE_PATH    its PEM key, unencrypted
  EMASSER_CA_FILE_PATH     PEM CA bundle to verify the instance with

Operator input is what eMASS requires and a package cannot supply. It comes
from the --operator file, from the environment, or both; a value both set must
agree:
  pocOrganization        HDF_EMASS_POC_ORGANIZATION   required for POA&M items
  resources              HDF_EMASS_RESOURCES          required for POA&M items
  testedBy               HDF_EMASS_TESTED_BY          "Last, First", for test results
  assessmentProcedures   (file only)                  requirement id to eMASS procedure

Examples:
  hdf push emass package.json --operator operator.json
  hdf push emass package.json -y -o receipt.json
  hdf push emass package.json -y --json --prior-receipt last-receipt.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			run := *opts
			run.json = jsonOutput
			if err := run.check(); err != nil {
				return err
			}
			job, err := emassJob(args[0], operatorPath)
			if err != nil {
				return err
			}
			return runPush(cmd.Context(), job, run, commandStreams())
		},
	}
	cmd.Flags().StringVar(&operatorPath, "operator", "", "JSON file of the operator input eMASS requires (see above)")
	return cmd
}

// emassJob builds the eMASS adapter over the package. The system id is read
// once, from the package, and is both the id the target is bound to and the id
// runPush reads with, so the two cannot disagree.
func emassJob(pkgPath, operatorPath string) (pushJob, error) {
	pkg, err := loadPushPackage(pkgPath)
	if err != nil {
		return pushJob{}, err
	}
	systemID, err := emass.SystemID(pkg.systemIdentifier, pkg.systemScheme)
	if err != nil {
		return pushJob{}, err
	}

	var file []byte
	if operatorPath != "" {
		if file, err = readFromFile(operatorPath, false); err != nil {
			return pushJob{}, err
		}
	}
	input, err := emass.ReadOperatorInput(file, os.LookupEnv)
	if err != nil {
		return pushJob{}, err
	}

	docs := emass.Documents{Evidence: pkg.evidence}
	for _, d := range pkg.results {
		docs.Results = append(docs.Results, emass.Document{URI: d.uri, Items: d.items})
	}
	for _, d := range pkg.amendments {
		docs.Amendments = append(docs.Amendments, emass.Document{URI: d.uri, Items: d.items})
	}
	prepared, err := emass.Prepare(docs, input)
	if err != nil {
		return pushJob{}, err
	}

	client, err := emass.NewClient(os.LookupEnv)
	if err != nil {
		return pushJob{}, err
	}
	return pushJob{
		target:   emass.New(client, pkg.files).ForSystem(systemID),
		systemID: systemID,
		pkg:      pkg.ref,
		desired:  push.Desired{PreparedAt: pkg.preparedAt, Entities: prepared.Entities, Withheld: prepared.Withheld},
		notices:  prepared.Notices,
		validate: emass.ValidateStep,
	}, nil
}
