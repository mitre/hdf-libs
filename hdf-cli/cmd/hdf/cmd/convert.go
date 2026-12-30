package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/outnames"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/systemfile"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	hdfpassthrough "github.com/mitre/hdf-libs/hdf-converters/v3/converters/hdf-passthrough/go"
	legacyhdf "github.com/mitre/hdf-libs/hdf-converters/v3/converters/legacyhdf-to-hdf/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/registry"
	_ "github.com/mitre/hdf-libs/hdf-converters/v3/registry/all" // register all fingerprints via init()
	convreg "github.com/mitre/hdf-libs/hdf-converters/v3/registry/convert"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/hdfversion"
	"github.com/mitre/hdf-libs/hdf-mappings/go/v3/nist"
	hdfparsers "github.com/mitre/hdf-libs/hdf-parsers/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const convertComponentIDFlag = "component-id"

// systemFlag names the hdf-system file whose labels and externalIds a conversion
// writes onto its results; systemFileEnv names it when the flag is not given.
const (
	systemFlag    = "system"
	systemFileEnv = "HDF_SYSTEM_FILE"
)

// labelsSource names --labels in a precedence warning.
const labelsSource = "--labels"

// convertProjectRootFlag is the flag naming the checkout GitLab paths are relative to.
const convertProjectRootFlag = "project-root"

// NewConvertCmd creates the convert command.
func NewConvertCmd() *cobra.Command {
	var (
		fromFormat string
		toFormat   string
		outputPath string
	)

	cmd := &cobra.Command{
		Use:   "convert <file|dir> [file...] [flags]",
		Short: "Convert between HDF and other security formats",
		Long:  buildConvertLong(),
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			bundle, _ := cmd.Flags().GetBool("bundle")
			if bundle {
				overwrite, _ := cmd.Flags().GetBool("overwrite")
				return runConvertBundle(cmd, args, toFormat, outputPath, overwrite)
			}
			if cmd.Flags().Changed("output-access") {
				return fmt.Errorf("--output-access requires --bundle")
			}
			if cmd.Flags().Changed("overwrite") {
				return fmt.Errorf("--overwrite requires --bundle")
			}
			return dispatchConvert(cmd, args, fromFormat, toFormat, outputPath)
		},
	}

	cmd.Flags().StringVar(&fromFormat, "from", "", "Source format (auto-detected if omitted)")
	cmd.Flags().StringVar(&toFormat, "to", "hdf", "Target format (default: hdf)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output file (default: stdout)")
	cmd.Flags().String("output-access", string(archivePrivate), "Archive access: private (creator only) or inherit (destination permissions); requires --bundle")
	cmd.Flags().Bool("bundle", false, "Deliver one ECS, Splunk or OCSF export with its source in an evidence-package ZIP")
	cmd.Flags().Bool("overwrite", false, "Replace an existing bundle archive; requires --bundle and never overwrites the source")
	cmd.Flags().BoolP("force", "f", false, "Allow overwriting the input file with output")
	cmd.Flags().StringSlice("labels", nil, "Labels to apply to all targets, --to hdf only (key=value pairs, e.g., --labels system=Portal,environment=production)")
	cmd.Flags().String(convertComponentIDFlag, "", "Set componentId (a UUID) on all components in the output, --to hdf only")
	addSystemFlag(cmd.Flags(), "--to hdf only")
	cmd.Flags().Int("nist-rev", 0, "NIST 800-53 revision for emitted control tags (4 or 5; default 5)")
	cmd.Flags().String("report-type", "", "Detail level for --to html: executive, manager or administrator (default administrator)")
	cmd.Flags().String("baseline", "", "Export only the baseline with this name, for targets that write one report per scan such as --to gitlab-sast (default: every baseline)")
	cmd.Flags().Bool("trust-report-overrides", false, "With --from gitlab, keep the overrides (statusOverrides, disposition, effectiveStatus, effectiveImpact) of a requirement carried in details[\"hdf\"], which are otherwise dropped because a report is untrusted; for a pipeline that reads back its own reports")
	cmd.Flags().Bool("gitlab-hdf-details", false, "With --to gitlab-sast, gitlab-dependency-scanning or gitlab-container-scanning, carry each requirement in details[\"hdf\"] on its first finding, so the report converts back to the same HDF; GitLab shows it on the vulnerability page")
	cmd.Flags().String(convertProjectRootFlag, "", "With --to gitlab-sast or gitlab-codequality, the checkout an absolute path or file URI is written relative to, since GitLab links only repository paths; one outside it is written without its leading / or drive and named in a warning (default: $CI_PROJECT_DIR when set)")
	cmd.Flags().Bool("nist-strict", false, "Fail if input references rules mapped only at a different NIST revision")
	addNoValidateFlag(cmd)

	// Converter-specific flags
	AddOSCALFlags(cmd)

	return cmd
}

// dispatchConvert routes the arguments to the single, bulk or combined path.
func dispatchConvert(cmd *cobra.Command, args []string, fromFormat, toFormat, outputPath string) error {
	if err := checkHDFOnlyFlags(cmd, toFormat); err != nil {
		return err
	}
	componentID, _ := cmd.Flags().GetString(convertComponentIDFlag)
	if err := checkComponentIDFlag(componentID); err != nil {
		return err
	}
	files, err := expandGlobs(args)
	if err != nil {
		return err
	}
	// A target that can combine documents (the HTML report) turns several
	// inputs, or a directory of them, into ONE output when -o names a file.
	// With -o <dir>/ each input still gets its own output, as for any target.
	if multi, converter, ok := aggregatingConverter(toFormat); ok {
		expanded, hadDirectory, expandErr := expandResultDirectories(files)
		if expandErr != nil {
			return expandErr
		}
		files = expanded
		if (len(files) > 1 || hadDirectory) && !isDirectoryOutput(outputPath) {
			return runConvertAggregate(cmd, multi, converter, files, fromFormat, toFormat, outputPath)
		}
	}
	// A gate writes every scan into one directory with a single
	// command, and whether that matched one file or twelve is an
	// accident of how many scanners ran — so -o <dir> routes through
	// the same directory logic at either arity.
	if len(files) > 1 || isDirectoryOutput(outputPath) {
		return runConvertBulk(cmd, files, fromFormat, toFormat, outputPath)
	}
	return runConvert(cmd, files, fromFormat, toFormat, outputPath)
}

// checkHDFOnlyFlags refuses the flags that post-process an HDF document when the
// target is something else. They are applied to the converted bytes, so for a
// non-HDF target they can only be dropped (the combined path) or fail on bytes
// that are not JSON (the single path) — a mistake either way, and one the user
// should hear about before an input is read. Same rule as applyReportType, the
// other way round.
func checkHDFOnlyFlags(cmd *cobra.Command, toFormat string) error {
	format, _ := parseFormatVersion(toFormat)
	if strings.EqualFold(format, "hdf") {
		return nil
	}
	for _, name := range []string{"labels", convertComponentIDFlag, systemFlag} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s applies to --to hdf only, not --to %s", name, format)
		}
	}
	return nil
}

// applyReportType hands --report-type to a converter that offers report types.
// It is always called for such a converter, flag or no flag, because the
// registry holds one instance: an earlier conversion's choice must not carry
// over. For any other target the flag is a mistake, not a no-op.
func applyReportType(cmd *cobra.Command, converter Converter, toFormat string) error {
	reportType, _ := cmd.Flags().GetString("report-type")
	setter, ok := converter.(ReportTypeSetter)
	if !ok {
		if reportType != "" {
			return fmt.Errorf("--report-type applies to --to html only, not --to %s", toFormat)
		}
		return nil
	}
	if err := setter.SetReportType(reportType); err != nil {
		return fmt.Errorf("invalid --report-type: %w", err)
	}
	return nil
}

// applyBaseline hands --baseline to a converter that can export one baseline. As
// with applyReportType it is always called for such a converter, so an earlier
// conversion's choice does not carry over, and for any other target the flag is
// a mistake rather than a no-op.
func applyBaseline(cmd *cobra.Command, converter Converter, toFormat string) error {
	name, _ := cmd.Flags().GetString("baseline")
	setter, ok := converter.(BaselineSetter)
	if !ok {
		if name != "" {
			return fmt.Errorf("--baseline does not apply to --to %s", toFormat)
		}
		return nil
	}
	setter.SetBaseline(name)
	return nil
}

// applyHDFDetails hands --gitlab-hdf-details to a GitLab report exporter, always,
// so an earlier conversion's choice does not carry over; for any other target
// the flag is a mistake rather than a no-op.
func applyHDFDetails(cmd *cobra.Command, converter Converter, toFormat string) error {
	on, _ := cmd.Flags().GetBool("gitlab-hdf-details")
	setter, ok := converter.(HDFDetailsSetter)
	if !ok {
		if on {
			return fmt.Errorf("--gitlab-hdf-details does not apply to --to %s", toFormat)
		}
		return nil
	}
	setter.SetHDFDetails(on)
	return nil
}

// applyProjectRoot hands --project-root, else $CI_PROJECT_DIR, to the GitLab SAST
// and Code Quality exporters, always, so an earlier conversion's root does not
// carry over. Only the flag, not the environment, is a mistake for another target.
func applyProjectRoot(cmd *cobra.Command, converter Converter, toFormat string) error {
	root, _ := cmd.Flags().GetString(convertProjectRootFlag)
	setter, ok := converter.(ProjectRootSetter)
	if !ok {
		if cmd.Flags().Changed(convertProjectRootFlag) {
			return fmt.Errorf("--%s does not apply to --to %s", convertProjectRootFlag, toFormat)
		}
		return nil
	}
	if !cmd.Flags().Changed(convertProjectRootFlag) {
		root = os.Getenv("CI_PROJECT_DIR")
	}
	setter.SetProjectRoot(root)
	return nil
}

// applyTrustReportOverrides hands --trust-report-overrides to the GitLab report
// reader, always, so an earlier conversion's choice does not carry over; for any
// other source the flag is a mistake rather than a no-op.
func applyTrustReportOverrides(cmd *cobra.Command, converter Converter, fromFormat string) error {
	on, _ := cmd.Flags().GetBool("trust-report-overrides")
	setter, ok := converter.(TrustReportOverridesSetter)
	if !ok {
		if on {
			return fmt.Errorf("--trust-report-overrides does not apply to --from %s", fromFormat)
		}
		return nil
	}
	setter.SetTrustReportOverrides(on)
	return nil
}

// parseFormatVersion splits a format@version specifier on the last '@'.
// Returns (format, version). If there is no '@' or only a leading '@', version
// is empty. An empty version string after '@' is treated as no version.
func parseFormatVersion(s string) (format, version string) {
	idx := strings.LastIndex(s, "@")
	if idx <= 0 {
		return s, ""
	}
	return s[:idx], s[idx+1:]
}

// buildConvertLong generates the Long help text from the live converter registry.
func buildConvertLong() string {
	pairs := ListConverters()
	sort.Slice(pairs, func(i, j int) bool {
		si := pairs[i].Source + " to " + pairs[i].Dest
		sj := pairs[j].Source + " to " + pairs[j].Dest
		return si < sj
	})

	var sb strings.Builder
	sb.WriteString("Convert security assessment data between formats.\n\n")
	sb.WriteString("Auto-detects the input format when --from is omitted.\n")
	sb.WriteString("Default output format is HDF.\n\n")
	sb.WriteString("Supported conversions:\n")
	for _, pair := range pairs {
		fmt.Fprintf(&sb, "  %s → %s\n", pair.Source, pair.Dest)
	}
	sb.WriteString(`
Input can be a file path or "-" for stdin.
Output defaults to stdout if not specified.

With --to html, several inputs, or a directory of HDF results documents,
and -o <file> produce ONE combined report. -o <dir>/ writes one report per
input instead. A directory is searched recursively; files in it that are not
HDF results documents are passed over.

Use format@version to specify a format version:
  --to hdf@3          Modern HDF (default)
  --to hdf@2          Legacy Heimdall HDF schema (InSpec exec-json shape; loads in Heimdall2)
  --from hdf@2        Convert from the legacy Heimdall HDF schema
  (hdf@1 is not a distinct schema — raw InSpec; use --from inspec)

GitLab security reports (--to gitlab-sast, --to gitlab-dependency-scanning,
--to gitlab-container-scanning; add @15.0.7, @15.1.4 or @15.2.5 for the schema
version, 15.0.7 by default):
  --to gitlab-dependency-scanning writes only the findings gitlab-to-hdf read from a
  GitLab Dependency Scanning report, because nothing else in HDF names the manifest
  a package came from. Other findings are counted in a warning, not written.
  --to gitlab-container-scanning writes one finding per affected package with a
  version, on the document's containerImage component (with several, the one whose
  baselineRefs names the baseline) and its osName:osVersion. A finding with no
  image or no one image for its baseline, no operating system, no affected package,
  or a package with no version is counted in a warning, not written.
  --to gitlab-sast and --to gitlab-codequality write each location as a path from
  the repository root, which is all GitLab can link: --project-root (default
  $CI_PROJECT_DIR) is the checkout an absolute path or file: URI is made relative to.
  --from gitlab drops the overrides (waivers, false positives and the like) of a
  requirement a report carries in details["hdf"], because anyone can edit a report;
  --trust-report-overrides keeps them, for a pipeline reading back its own reports.

--system <file> (default $HDF_SYSTEM_FILE) writes an hdf-system file's labels and
externalIds onto the results: the system's root values to the results root, and a
matched system component's to the results component it matches by componentId,
targetSelector labels.<key> pairs or as the system's only component. --labels wins
over the document's own value (the scanner's), which wins over the file's, and each
conflict is warned.
--labels, --component-id and --system apply before the --to hdf@2 version step.

Examples:
  hdf convert scan.nessus                              # Auto-detect, convert to HDF
  hdf convert scan.nessus -o results.json              # Write to file
  hdf convert --from nessus --to hdf scan.nessus       # Explicit formats
  hdf convert --from hdf@2 legacy.json                 # Explicit input version
  hdf convert scan.json --nist-rev 5                   # Emit NIST 800-53 Rev 5 control tags
  hdf convert --from semgrep semgrep.json --system system.yml -o results.json
  hdf convert results.json --to html -o report.html    # Self-contained HTML report
  hdf convert results.json --to html --report-type manager -o report.html
  hdf convert scan1.json scan2.json --to html -o report.html   # One combined report
  hdf convert scans/ --to html -o report.html          # Every results document under scans/
  hdf convert scan1.nessus scan2.xml -o output-dir/    # Bulk convert to directory
  hdf convert *.sarif -o converted/                     # Bulk, continues past failures
  hdf convert *.sarif -o converted/ -F                 # Bulk, abort on first failure
  cat scan.json | hdf convert -                        # Read from stdin`)

	return sb.String()
}

// loadConvertInput reads one input and brings it to the form the converter for
// toFormat consumes: source format resolved (auto-detected when --from is not
// given), a legacy SAF supplement absorbed, and legacy HDF upgraded to the
// current schema for an export target. It returns the possibly rewritten data
// with the source format and version to resolve the converter by.
func loadConvertInput(cmd *cobra.Command, inputPath, fromFormat, fromVersion, toFormat string) ([]byte, string, string, error) {
	// Read input. Empty input is allowed through the read boundary so the convert
	// path can honor converters that treat "no bytes" as a valid zero-findings
	// signal (e.g. exit-code-first scanners that emit no report on a clean run).
	// The empty-input policy is enforced below, once the resolved converter is
	// known — every other read boundary still rejects empty via readInputFile.
	printDebug("Reading input from %s", inputPath)
	data, err := readInputFileAllowEmpty(inputPath)
	if err != nil {
		return nil, "", "", err
	}
	printDebug("Read %d bytes", len(data))

	// Empty input carries no bytes to fingerprint, so it is only meaningful with
	// an explicit --from whose converter opts into empty input. Without --from,
	// keep the standard "no input provided" error rather than a confusing
	// auto-detect failure.
	if len(data) == 0 && fromFormat == "" {
		return nil, "", "", fmt.Errorf("no input provided")
	}

	fromFormat, fromVersion, err = detectConvertSource(cmd, data, inputPath, fromFormat, fromVersion)
	if err != nil {
		return nil, "", "", err
	}
	data, fromFormat, fromVersion, err = absorbSAFSupplement(data, fromFormat, fromVersion)
	if err != nil {
		return nil, "", "", err
	}

	// Legacy HDF v1 (InSpec exec-json shape) carries no `baselines`, which every
	// HDF-export converter requires. The hdf→hdf path upgrades it implicitly;
	// mirror that for all other export targets so legacy input converts in one
	// step instead of failing on the missing field. (SAF-supplemented legacy input
	// was already upgraded above, so this is a no-op for it.)
	return normalizeLegacyHDFInput(data, fromFormat, fromVersion, toFormat)
}

// detectConvertSource resolves the source format, auto-detecting it when
// --from was not given; an explicit --from is returned unchanged.
func detectConvertSource(cmd *cobra.Command, data []byte, inputPath, fromFormat, fromVersion string) (format, version string, err error) {
	if fromFormat != "" {
		return fromFormat, fromVersion, nil
	}
	detected, detectedVersion, err := autoDetectFormat(data, inputPath)
	if err != nil {
		return "", "", err
	}
	if fromVersion == "" {
		fromVersion = detectedVersion
	}

	// Native HDF input fingerprints as the passthrough id, which matches no
	// converter (exports are registered under the "hdf" source). When the
	// user asked for a specific export target, normalize so hdf→<target>
	// resolves. When they didn't, there is nothing to convert to — guide
	// them to --to instead of attempting an hdf→hdf no-op or dumping the
	// converter registry.
	if detected == hdfpassthrough.FingerprintID {
		if !cmd.Flags().Changed("to") {
			return "", "", buildAlreadyHDFError()
		}
		detected = "hdf"
	}
	return detected, fromVersion, nil
}

// absorbSAFSupplement absorbs a legacy SAF-supplement shape (top-level
// target/passthrough, which SAF writes onto HDF documents) into v3-native
// carriers so attribution survives the
// convert path — the motivating #234 case — not only the parse path. These keys
// ride v2's additionalProperties, so they are present on the raw bytes even
// though the legacy struct has no field for them. For legacy (v2) input we
// capture them, upgrade to v3 (which would otherwise drop target), re-attach, and
// normalize on the v3 doc so the rewrite lands where it survives; the version
// transform below then carries the result (including a down-pin to hdf@2).
//
// This runs BEFORE normalizeLegacyHDFInput: for a non-hdf export target that
// helper upgrades legacy→v3 itself, dropping the top-level target before we could
// capture it. Doing the capture/upgrade/normalize here (which sets fromFormat=hdf
// for legacy input) leaves normalizeLegacyHDFInput a no-op on the now-v3 data.
// Gated to HDF/legacy/InSpec input so a scanner format that happens to carry a top-level
// "target" key is untouched.
func absorbSAFSupplement(data []byte, fromFormat, fromVersion string) (out []byte, format, version string, err error) {
	if !isLegacyCapableSource(fromFormat) || !hasSAFSupplement(data) {
		return data, fromFormat, fromVersion, nil
	}
	var opts []hdfparsers.SAFSupplementOption
	if legacyhdf.IsLegacyHDF(data) {
		supp := captureSAFSupplement(data)
		upgraded, _, upErr := hdfversion.TransformHDF(data, hdfversion.LegacyVersion, hdfversion.ModernVersion)
		if upErr != nil {
			return nil, "", "", fmt.Errorf("failed to upgrade legacy HDF (v2) input for SAF-supplement absorption: %w", upErr)
		}
		if data, err = reattachSAFSupplement(upgraded, supp); err != nil {
			return nil, "", "", err
		}
		fromFormat = "hdf"
		fromVersion = ""
		// Only when the upgrade had no carried components to restore did it build
		// the lone component from `platform`, which is the one a target may take.
		if !carriesRestoredComponents(supp["passthrough"]) {
			opts = append(opts, hdfparsers.MergePlatformComponent())
		}
	}
	var safWarnings []string
	data, safWarnings = hdfparsers.NormalizeSAFSupplement(data, opts...)
	for _, w := range safWarnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", sanitizeOutput(w))
	}
	return data, fromFormat, fromVersion, nil
}

// runConvert executes the convert command.
func runConvert(cmd *cobra.Command, args []string, fromFormat, toFormat, outputPath string) error {
	inputPath := args[0]

	// Raise the converters' own input-size guard (they pass a literal 0 = the
	// 50 MiB default) to the resolved --max-size, so input the CLI pre-read admits
	// is not then rejected by the converter — the "use --max-size to increase"
	// advice now works end to end. Same resolver as the pre-read; scoped to this
	// convert invocation (the process exits after).
	hdfutil.SetDefaultMaxInputSize(maxInputSizeBytes())

	// Parse version specifiers from format flags (e.g. "hdf@2" → "hdf", "2")
	fromFormat, fromVersion := parseFormatVersion(fromFormat)
	toFormat, toVersion := parseFormatVersion(toFormat)

	// There is no distinct HDF v1 schema (v1 = raw InSpec, same shape as the v2
	// legacy Heimdall schema). Map hdf@1 → v2 with a warning; hdf@2/@3 pass
	// through silently. Guarded on the hdf format so a "1" version on another
	// format (e.g. sarif@1) is left untouched.
	fromVersion = normalizeHDFVersion(fromFormat, fromVersion)
	toVersion = normalizeHDFVersion(toFormat, toVersion)

	// Select the NIST revision converters emit control tags for, restoring the
	// defaults afterward so one invocation can't leak into the next.
	if reset, err := applyNistOptions(cmd); err != nil {
		return err
	} else if reset != nil {
		defer reset()
	}

	if err := checkConvertOverwrite(cmd, inputPath, outputPath); err != nil {
		return err
	}

	apply, err := convertApplier(cmd, toFormat)
	if err != nil {
		return err
	}

	data, fromFormat, fromVersion, err := loadConvertInput(cmd, inputPath, fromFormat, fromVersion, toFormat)
	if err != nil {
		return err
	}

	// Sync the CLI --catalog flag into the lifted registry so the oscal-profile
	// converter can read it (the registry owns the catalog path now, not cmd).
	convreg.SetOSCALCatalogPath(oscalCatalogFlag)

	// Get converter
	converter, err := GetConverter(fromFormat, toFormat)
	if err != nil {
		return buildConverterNotFoundError(fromFormat, toFormat)
	}
	printDebug("Using converter: %s", converter.Name())

	if err := applyReportType(cmd, converter, toFormat); err != nil {
		return err
	}
	if err := applyBaseline(cmd, converter, toFormat); err != nil {
		return err
	}
	if err := applyHDFDetails(cmd, converter, toFormat); err != nil {
		return err
	}
	if err := applyProjectRoot(cmd, converter, toFormat); err != nil {
		return err
	}
	if err := applyTrustReportOverrides(cmd, converter, fromFormat); err != nil {
		return err
	}

	if err := checkEmptyInput(converter, data); err != nil {
		return err
	}

	// Run conversion with version handling
	output, err := runVersionedConvert(converter, data, fromVersion, toVersion, inputPath, apply)
	if err != nil {
		return err
	}

	// Write output (with schema validation if target is HDF and --no-validate not set)
	if strings.EqualFold(toFormat, "hdf") {
		output, err = stampConvertOutput(output)
		if err != nil {
			return err
		}
		if w := outputSizeWarning(len(output)); w != "" {
			fmt.Fprintln(os.Stderr, "Warning: "+w)
		}
		return writeValidatedHDFOutput(cmd, output, outputPath)
	}
	return writeConvertOutput(output, outputPath)
}

// normalizeHDFVersion maps an hdf@ version onto the schema that exists for it,
// warning on stderr when it had to; any other format's version is left alone.
func normalizeHDFVersion(format, version string) string {
	if !strings.EqualFold(format, "hdf") {
		return version
	}
	normalized, warn := hdfversion.NormalizeVersion(version)
	if warn != "" {
		fmt.Fprintln(os.Stderr, warn)
	}
	return normalized
}

// checkConvertOverwrite refuses an output path that is the input file, unless --force.
func checkConvertOverwrite(cmd *cobra.Command, inputPath, outputPath string) error {
	if outputPath == "" || outputPath == "-" || inputPath == "-" {
		return nil
	}
	if force, _ := cmd.Flags().GetBool("force"); force {
		return nil
	}
	return checkOutputOverwritesInput(inputPath, outputPath)
}

// checkEmptyInput enforces the empty-input policy once the converter is known:
// empty input is only valid for converters that explicitly accept it
// (EmptyInputAccepting, e.g. exit-code-first scanners). Everything else keeps
// the standard error.
func checkEmptyInput(converter Converter, data []byte) error {
	if len(data) != 0 {
		return nil
	}
	if e, ok := converter.(EmptyInputAccepting); !ok || !e.AcceptsEmptyInput() {
		return fmt.Errorf("no input provided")
	}
	printDebug("Empty input accepted by %s converter as zero findings", converter.Name())
	return nil
}

// convertApplier returns the step that writes --labels, --component-id and the
// system file onto the converted document, or nil when there is nothing to write,
// so a conversion without them runs exactly as it did before they existed.
func convertApplier(cmd *cobra.Command, toFormat string) (func([]byte) ([]byte, error), error) {
	if format, _ := parseFormatVersion(toFormat); !strings.EqualFold(format, "hdf") {
		return nil, nil
	}
	var labels map[string]string
	if pairs, _ := cmd.Flags().GetStringSlice("labels"); len(pairs) > 0 {
		parsed, err := parseLabelsFlag(pairs)
		if err != nil {
			return nil, fmt.Errorf("invalid --labels flag: %w", err)
		}
		labels = parsed
	}
	componentID, _ := cmd.Flags().GetString(convertComponentIDFlag)
	system, err := loadSystemFile(cmd)
	if err != nil {
		return nil, err
	}
	if len(labels) == 0 && componentID == "" && system == nil {
		return nil, nil
	}
	return func(output []byte) ([]byte, error) {
		return applyConvertValues(output, labels, componentID, system)
	}, nil
}

// applyConvertValues applies --labels, then --component-id, then the system file,
// so the system's components are matched against the labels and id the flags set.
func applyConvertValues(output []byte, labels map[string]string, componentID string, system *hdfdoc.System) ([]byte, error) {
	if len(labels) > 0 {
		conflicts, err := hdfdoc.LabelConflicts(output, labels, labelsSource)
		if err != nil {
			return nil, fmt.Errorf("failed to apply labels: %w", err)
		}
		printWarnings(conflicts)
		if output, err = hdfdoc.ApplyLabels(output, labels); err != nil {
			return nil, fmt.Errorf("failed to apply labels: %w", err)
		}
		printDebug("Applied %d labels to output", len(labels))
	}

	if componentID != "" {
		stamped, err := hdfdoc.ApplyComponentID(output, componentID, false)
		switch {
		// A converter whose source names no target legitimately produces no
		// component, so the conversion stands and only the flag goes unapplied.
		case errors.Is(err, hdfdoc.ErrNoComponents):
			fmt.Fprintf(os.Stderr, "Warning: --component-id was not applied: %v\n", err)
		case err != nil:
			return nil, fmt.Errorf("failed to apply component-id: %w", err)
		default:
			output = stamped
			printDebug("Applied componentId %s to output", componentID)
		}
	}
	return applySystemFile(output, system, hdfdoc.Caller{Labels: labels, LabelsSource: labelsSource})
}

// addSystemFlag adds --system; scope says which outputs it applies to.
func addSystemFlag(flags *pflag.FlagSet, scope string) {
	flags.String(systemFlag, "", "hdf-system file (.json, .yml or .yaml) whose labels and externalIds "+
		"are written onto the results, "+scope+" (default: $"+systemFileEnv+" when set)")
}

// loadSystemFile loads --system, else $HDF_SYSTEM_FILE, and returns nil when
// neither names a file. As with --project-root, a given flag wins even when
// empty, so --system "" turns off a system file the environment names.
func loadSystemFile(cmd *cobra.Command) (*hdfdoc.System, error) {
	path, source := os.Getenv(systemFileEnv), "$"+systemFileEnv
	if cmd.Flags().Changed(systemFlag) {
		path, _ = cmd.Flags().GetString(systemFlag)
		source = "--" + systemFlag
	}
	if path == "" {
		return nil, nil
	}
	doc, err := systemfile.Load(path, getMaxFileSize())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	system, err := hdfdoc.ParseSystem(doc.JSON)
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", source, path, err)
	}
	printDebug("Loaded system file %s", path)
	return system, nil
}

// applySystemFile writes the system's values onto a results document, by naming
// what the caller applied first, and prints its warnings. A document of another
// type is left as it is, with a warning: $HDF_SYSTEM_FILE may be set for every
// job, including those writing baselines.
func applySystemFile(output []byte, system *hdfdoc.System, by hdfdoc.Caller) ([]byte, error) {
	applied, warnings, err := hdfdoc.ApplySystem(output, system, by)
	if errors.Is(err, hdfdoc.ErrNotResults) {
		fmt.Fprintf(os.Stderr, "Warning: the system file was not applied: %v\n", err)
		return output, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to apply the system file: %w", err)
	}
	printWarnings(warnings)
	return applied, nil
}

func printWarnings(warnings []string) {
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "Warning: %s\n", sanitizeOutput(w))
	}
}

// outputSizeWarning returns a warning (or "") when converted HDF output is larger
// than the default input read limit, so the user knows downstream commands (hdf
// validate, label, amend) will need --max-size to read it at the default — the
// convert-emits-what-validate-rejects trap from issue #334. It reports downstream
// need regardless of this invocation's --max-size, since the next command starts
// from the default again.
func outputSizeWarning(outputLen int) string {
	if outputLen <= hdfutil.DefaultMaxInputSize {
		return ""
	}
	needMB := (outputLen + bytesPerMB - 1) / bytesPerMB
	return fmt.Sprintf(
		"output is %d bytes, larger than the %d MB default read limit; downstream commands will need --max-size %d to read it.",
		outputLen, hdfutil.DefaultMaxInputSize/bytesPerMB, needMB)
}

// applyNistOptions reads the --nist-rev and --nist-strict flags and sets the
// matching process-global NIST options the mapping/converter packages consult.
// It returns a reset func to restore the defaults (nil when neither flag was
// set), or an error for an unsupported revision.
func applyNistOptions(cmd *cobra.Command) (reset func(), err error) {
	rev, _ := cmd.Flags().GetInt("nist-rev")
	strict, _ := cmd.Flags().GetBool("nist-strict")
	if rev == 0 && !strict {
		return nil, nil
	}
	if rev != 0 {
		if err := nist.SetRevision(rev); err != nil {
			return nil, err
		}
		printDebug("Emitting NIST 800-53 Rev %d control tags", rev)
	}
	if strict {
		nist.SetStrict(true)
		printDebug("Strict NIST revision alignment enabled")
	}
	return func() {
		nist.ResetRevision()
		nist.SetStrict(false)
	}, nil
}

// hasSAFSupplement reports whether the bytes carry a top-level SAF-supplement key
// (target or passthrough) — the non-schema attribution SAF writes onto HDF
// documents. A cheap presence check; NormalizeSAFSupplement owns the rewrite.
func hasSAFSupplement(data []byte) bool {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return false
	}
	_, hasTarget := doc["target"]
	_, hasPassthrough := doc["passthrough"]
	return hasTarget || hasPassthrough
}

// carriesRestoredComponents reports whether a legacy passthrough holds the
// components[] carrier a downgrade writes, which the upgrade restores verbatim.
func carriesRestoredComponents(passthrough json.RawMessage) bool {
	if len(passthrough) == 0 {
		return false
	}
	var bag map[string]json.RawMessage
	if err := json.Unmarshal(passthrough, &bag); err != nil {
		return false
	}
	var comps []json.RawMessage
	if err := json.Unmarshal(bag[legacyhdf.HDFComponentsKey], &comps); err != nil {
		return false
	}
	return len(comps) > 0
}

// captureSAFSupplement extracts the top-level target/passthrough keys so they can
// be re-attached after a legacy→v3 upgrade drops them (the legacy struct has no
// field for target, so a plain unmarshal/marshal loses it).
func captureSAFSupplement(data []byte) map[string]json.RawMessage {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil
	}
	out := map[string]json.RawMessage{}
	for _, k := range []string{"target", "passthrough"} {
		if v, ok := doc[k]; ok {
			out[k] = v
		}
	}
	return out
}

// reattachSAFSupplement puts captured SAF-supplement keys back onto an upgraded v3
// document so NormalizeSAFSupplement can absorb them into components[]/extensions.
// The up-pin already consumed the down-pin's carriers, so they are not put back.
func reattachSAFSupplement(data []byte, supp map[string]json.RawMessage) ([]byte, error) {
	if len(supp) == 0 {
		return data, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to re-attach SAF supplement: %w", err)
	}
	for k, v := range supp {
		if k == "passthrough" {
			kept, keep, err := withoutCarriers(v)
			if err != nil {
				return nil, fmt.Errorf("failed to re-attach SAF supplement: %w", err)
			}
			if !keep {
				continue
			}
			v = kept
		}
		doc[k] = v
	}
	return json.Marshal(doc)
}

// withoutCarriers returns a v2 passthrough minus the down-pin's carrier keys, and
// keep=false when nothing else was in it. One with no carrier is returned as is.
func withoutCarriers(passthrough json.RawMessage) (out json.RawMessage, keep bool, err error) {
	var bag map[string]json.RawMessage
	if err := json.Unmarshal(passthrough, &bag); err != nil {
		return nil, false, err
	}
	stripped := false
	for k := range bag {
		if legacyhdf.IsCarrierKey(k) {
			delete(bag, k)
			stripped = true
		}
	}
	if !stripped {
		return passthrough, true, nil
	}
	if len(bag) == 0 {
		return nil, false, nil
	}
	out, err = json.Marshal(bag)
	return out, err == nil, err
}

// isLegacyCapableSource reports whether a --from format (or auto-detected
// fingerprint) names HDF input that may be the legacy v2 exec-json shape:
// explicit hdf (with or without an @version), the legacyhdf fingerprint, or
// inspec, which is registered to the same legacy converter. Both legacy gates
// in the convert path consult this so an input route never works only when the
// document happens to carry a SAF supplement.
func isLegacyCapableSource(fromFormat string) bool {
	return strings.EqualFold(fromFormat, "hdf") || strings.EqualFold(fromFormat, "legacyhdf") ||
		strings.EqualFold(fromFormat, "inspec")
}

// normalizeLegacyHDFInput upgrades legacy HDF (v2, the InSpec exec-json
// profiles/platform shape, which has no `baselines`) to modern HDF (v3) before a
// non-hdf export converter consumes it. Conversions to hdf are left untouched —
// the hdf→hdf converter handles version transforms itself. Returns the
// (possibly upgraded) data along with the source format/version to use
// downstream; on upgrade the source becomes plain modern hdf.
func normalizeLegacyHDFInput(data []byte, fromFormat, fromVersion, toFormat string) ([]byte, string, string, error) {
	if strings.EqualFold(toFormat, "hdf") {
		return data, fromFormat, fromVersion, nil
	}
	// Only HDF-source conversions are candidates. Whether the bytes are actually
	// legacy is decided by content below, not by the format name or version.
	if !isLegacyCapableSource(fromFormat) {
		return data, fromFormat, fromVersion, nil
	}
	// Skip when there is no hdf→target export converter to feed — let the normal
	// "no converter found" error report against the original source format.
	if _, err := GetConverter("hdf", toFormat); err != nil {
		return data, fromFormat, fromVersion, nil //nolint:nilerr // absence of a converter is not an error here; fall through to the standard not-found path
	}
	// Detect the legacy shape by content so `--from hdf`, `--from hdf@2`, and
	// auto-detected legacyhdf input are all handled; modern HDF is left untouched.
	if !legacyhdf.IsLegacyHDF(data) {
		return data, fromFormat, fromVersion, nil
	}
	upgraded, _, err := hdfversion.TransformHDF(data, hdfversion.LegacyVersion, hdfversion.ModernVersion)
	if err != nil {
		return nil, "", "", fmt.Errorf("failed to upgrade legacy HDF (v2) input for %s conversion: %w", toFormat, err)
	}
	printDebug("Upgraded legacy HDF (v2) input to modern HDF for %s conversion", toFormat)
	return upgraded, "hdf", "", nil
}

// runVersionedConvert passes version specifiers to the converter and runs
// the conversion with optional post-processing for output version downgrades.
//
// apply, when not nil, runs on the current-version document before a version
// downgrade, because a v2 document keeps its components where it cannot reach.
func runVersionedConvert(converter Converter, data []byte, fromVersion, toVersion, inputPath string, apply func([]byte) ([]byte, error)) ([]byte, error) {
	// Pass input version to versioned converters
	if fromVersion != "" {
		if vc, ok := converter.(VersionedConverter); ok {
			vc.SetInputVersion(fromVersion)
		}
	}

	downgrade := toVersion != "" && toVersion != hdfversion.ModernVersion
	// Pass the output version to converters that offer versions, empty
	// included, so an earlier conversion's choice does not carry over.
	internal := convreg.HandlesOutputVersionInternally(converter)
	pinAfterApply := downgrade && (apply != nil || !internal)
	if ovs, ok := converter.(OutputVersionSetter); ok {
		if pinAfterApply {
			ovs.SetOutputVersion(hdfversion.ModernVersion)
		} else {
			ovs.SetOutputVersion(toVersion)
		}
	}

	// Convert
	output, err := converter.Convert(data)
	if err != nil {
		return nil, fmt.Errorf("conversion failed: %w", err)
	}
	printDebug("Conversion produced %d bytes", len(output))

	// Count fidelity: a converter that declares how many requirements its input
	// must yield is held to it on the document it produced, before a version
	// downgrade or anything else reshapes it.
	if err := checkConversionFidelity(converter, data, output, inputPath); err != nil {
		return nil, err
	}

	if apply != nil {
		if output, err = apply(output); err != nil {
			return nil, err
		}
	}

	// Post-process: downgrade HDF version if --to hdf@N was specified. The hdf→hdf
	// converter does it itself unless apply had to run first.
	if pinAfterApply {
		printDebug("Post-processing output to HDF version %s", toVersion)
		return convreg.PostProcessToVersion(output, toVersion)
	}
	return output, nil
}

// autoDetectFormat runs fingerprint detection on the input and returns the
// detected format name and version. Prints the detection result to stderr.
func autoDetectFormat(data []byte, inputPath string) (format, version string, err error) {
	result := registry.DetectConverter(data)
	if result == nil {
		return "", "", fmt.Errorf("could not auto-detect input format for %s (confidence too low or ambiguous)\n"+
			"Specify the format explicitly with --from <format>\n"+
			"Run 'hdf convert --help' to see supported formats", inputPath)
	}
	format = registry.SourceNameFor(result.Fingerprint)
	version = result.Version
	printDebug("Auto-detected format: %s (confidence: %.0f%%)", format, result.Confidence*100)
	if result.Version != "" {
		fmt.Fprintf(os.Stderr, "Detected: %s %s (confidence: %.0f%%)\n", result.Fingerprint.Label, result.Version, result.Confidence*100)
	} else {
		fmt.Fprintf(os.Stderr, "Detected: %s (confidence: %.0f%%)\n", result.Fingerprint.Label, result.Confidence*100)
	}
	return format, version, nil
}

// buildAlreadyHDFError reports that the input is already HDF and lists the
// export targets the "hdf" source can convert to. Used when native-HDF input
// is auto-detected and no --to was given, so the user gets actionable guidance
// instead of an hdf→hdf no-op or a registry dump.
func buildAlreadyHDFError() error {
	var targets []string
	for _, pair := range ListConverters() {
		if strings.EqualFold(pair.Source, "hdf") && !strings.EqualFold(pair.Dest, "hdf") {
			targets = append(targets, pair.Dest)
		}
	}
	sort.Strings(targets)

	if len(targets) == 0 {
		return fmt.Errorf("input is already HDF; specify --to <format> to export it")
	}
	return fmt.Errorf("input is already HDF; specify --to <format> to export it (e.g. %s)",
		strings.Join(targets, ", "))
}

// buildConverterNotFoundError creates a helpful error message when a converter is not found.
func buildConverterNotFoundError(source, dest string) error {
	allPairs := ListConverters()

	var sourceDestinations []string
	for _, pair := range allPairs {
		if strings.EqualFold(pair.Source, source) {
			sourceDestinations = append(sourceDestinations, pair.Dest)
		}
	}

	var destSources []string
	for _, pair := range allPairs {
		if strings.EqualFold(pair.Dest, dest) {
			destSources = append(destSources, pair.Source)
		}
	}

	var msg strings.Builder
	fmt.Fprintf(&msg, "no converter found for: %s → %s", source, dest)

	switch {
	case len(sourceDestinations) > 0:
		fmt.Fprintf(&msg, "\n\nThe '%s' format can convert to: %s", source, strings.Join(sourceDestinations, ", "))
	case len(destSources) > 0:
		fmt.Fprintf(&msg, "\n\nUnrecognized source format: '%s'", source)
		fmt.Fprintf(&msg, "\nFormats that can convert to '%s': %s", dest, strings.Join(destSources, ", "))
	default:
		fmt.Fprintf(&msg, "\n\nUnrecognized format(s): '%s', '%s'", source, dest)
	}

	msg.WriteString("\n\nRun 'hdf convert --help' to see all available conversions")

	return fmt.Errorf("%s", msg.String())
}

// checkOutputOverwritesInput returns an error if the resolved output path
// is the same file as the input path.
func checkOutputOverwritesInput(inputPath, outputPath string) error {
	inputAbs, err := filepath.Abs(inputPath)
	if err != nil {
		return nil //nolint:nilerr // If we can't resolve, allow the operation
	}
	outputAbs, err := filepath.Abs(outputPath)
	if err != nil {
		return nil //nolint:nilerr // If we can't resolve, allow the operation
	}
	if inputAbs == outputAbs {
		return fmt.Errorf("output path %q would overwrite input file; use a different output path or --force to override", outputPath)
	}
	return nil
}

// writeConvertOutput writes conversion output to a file or stdout.
func writeConvertOutput(data []byte, path string) error {
	if path == "" || path == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}

	return atomicfile.WriteFile(path, data, 0o600)
}

// runConvertBulk converts multiple files, writing output to a directory.
// Each output file is named <stem>.hdf.json (or .hdf.<ext> for non-HDF targets).
func runConvertBulk(cmd *cobra.Command, files []string, fromFormat, toFormat, outputDir string) error {
	// -o is required for bulk convert (stdout doesn't work for multiple files).
	if outputDir == "" {
		return fmt.Errorf("bulk convert requires -o <output-directory> for multiple files")
	}

	// Name every output before anything is created, so a name that collides is
	// numbered rather than one conversion silently overwriting another partway
	// through.
	slashed := make([]string, len(files))
	for i, f := range files {
		slashed[i] = filepath.ToSlash(f)
	}
	names, err := outnames.Names(slashed, toFormat)
	if err != nil {
		return fmt.Errorf("cannot name the bulk outputs: %w", err)
	}
	outPath := make(map[string]string, len(files))
	for i, f := range files {
		outPath[f] = filepath.Join(outputDir, names[i])
	}
	reportNumberedOutputs(files, slashed, names, toFormat)

	// Ensure output directory exists.
	if err := os.MkdirAll(outputDir, 0o750); err != nil { // #nosec G301 -- CLI creates user-requested directory
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	return runBulk(files, "conversion", "converted", func(file string) error {
		return runConvert(cmd, []string{file}, fromFormat, toFormat, outPath[file])
	})
}

// reportNumberedOutputs prints the input→output mapping for the outputs that
// had to be numbered. A number is positional, so without this a caller cannot
// tell which of two same-named scans produced which file; the per-input result
// line names only the input. Printed before the first conversion so the mapping
// survives a later failure, and to stderr so --json output stays parseable.
func reportNumberedOutputs(files, slashed, names []string, toFormat string) {
	var numbered []int
	for i, name := range names {
		if name != outnames.Plain(slashed[i], toFormat) {
			numbered = append(numbered, i)
		}
	}
	if len(numbered) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, "Inputs share an output name; numbering them in argument order:")
	for _, i := range numbered {
		fmt.Fprintf(os.Stderr, "  %s -> %s\n", sanitizeOutput(files[i]), names[i])
	}
}
