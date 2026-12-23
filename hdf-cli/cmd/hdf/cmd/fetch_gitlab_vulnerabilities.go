package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	gitlabvulnconv "github.com/mitre/hdf-libs/hdf-converters/v3/converters/gitlab-vulnerabilities-to-hdf/go"
	gitlabvuln "github.com/mitre/hdf-libs/hdf-converters/v3/fetchers/gitlab-vulnerabilities/go"
	"github.com/mitre/hdf-libs/hdf-diff/go/v3/amend"
)

// GitLab's VulnerabilityState and VulnerabilityReportType enums, validated
// here so a typo fails before any request rather than as a GraphQL error.
var (
	gitlabVulnerabilityStates = []string{"DETECTED", "CONFIRMED", "DISMISSED", "RESOLVED"}
	gitlabReportTypes         = []string{
		"SAST", "DEPENDENCY_SCANNING", "CONTAINER_SCANNING", "CONTAINER_SCANNING_FOR_REGISTRY",
		"DAST", "SECRET_DETECTION", "COVERAGE_FUZZING", "API_FUZZING", "CLUSTER_IMAGE_SCANNING", "GENERIC",
	}
)

func newFetchGitlabVulnerabilitiesCmd() *cobra.Command {
	var (
		serverURL        string
		project          string
		group            string
		includeSubgroups bool
		states           string
		reportTypes      string
		format           string
		outputPath       string
		outDir           string
		amendmentsPath   string
		amendmentsDir    string
		pageSize         int
		maxPages         int
		maxResponseSize  int64
		check            bool
	)

	cmd := &cobra.Command{
		Use:   "gitlab-vulnerabilities [output]",
		Short: "Fetch a GitLab Vulnerability Report (triage state included) and convert to HDF",
		Long: `Fetch a project's GitLab Vulnerability Report over GraphQL and convert to HDF.

Unlike 'hdf fetch gitlab', which downloads the raw report one CI job wrote,
this reads the deduplicated, persisted, triaged view GitLab maintains from
every scan ingested on the default branch: each finding's state, dismissal
reason and statement, who decided and when, and the full state history.
Dismissals become attributed, expiring HDF overrides; the scanner's raw
result is never rewritten.

The Vulnerability Report is a GitLab Ultimate feature. On Free or Premium
the API answers with an empty list rather than an error, so the fetcher
checks the ingestion signals and refuses to write a document for a report
that was never populated, naming the reason (not Ultimate, scanner job
failed, or no scan has run on the default branch).

The API token is resolved in this order:
  1. GITLAB_TOKEN environment variable
  2. GLAB_TOKEN environment variable
  3. glab CLI config file (~/.config/glab-cli/config.yml)
The token needs read access to the API (read_api, or api) and at least
Developer access to the projects; passing credentials as flags is
intentionally unsupported.

With --group, every non-archived project in the group (subgroups included
by default) is fetched and one HDF file per project is written to --out-dir,
named after the project path with "/" replaced by "__". A project that cannot
be fetched is reported on stderr and the command exits non-zero after the
others are written.

Use --state and --report-type to filter (comma-separated GitLab enum values).
Use --check to run the probe only and print the tier/ingestion diagnosis.
With --group it diagnoses every project in the group, one line each, under a
count of how many have a populated report.
Use --format raw to write the fetched envelope without conversion.

--amendments (with --project) also writes the triage the report carries as a
chained HDF amendments document, through the same extraction as 'hdf amend
extract': each dismissal, resolution and severity change in force at the
results timestamp becomes one attributed, expiring amendment, and a decision
GitLab later reverted is left out as revoked. --amendments-dir (with --group)
writes one per project, named after the project path like the results file,
with the suffix .amendments.json. A project with no override in force gets no
amendments document, and a note on stderr says so. A project carrying an
override whose deadline has passed unrevoked fails, as 'hdf amend extract' does.

Output defaults to stdout when no output path is given.`,
		Example: `  # One project's triaged findings
  hdf fetch gitlab-vulnerabilities --project my-org/my-project out.json

  # Every project in a group, one HDF per repository
  hdf fetch gitlab-vulnerabilities --group my-org --out-dir ./hdf/

  # Only what is still outstanding
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --state DETECTED,CONFIRMED out.json

  # Only the dismissed set, because the justifications are what is under review
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --state DISMISSED out.json

  # The triage as a separate amendments document, beside the results
  hdf fetch gitlab-vulnerabilities --project my-org/my-project -o out.json --amendments out.amendments.json

  # One results file and one amendments document per repository
  hdf fetch gitlab-vulnerabilities --group my-org --out-dir ./hdf/ --amendments-dir ./amendments/

  # Self-hosted instance, credentials check only
  hdf fetch gitlab-vulnerabilities --url https://gitlab.example.com --project my-org/my-project --check

  # Which projects in a group have a populated report, without fetching any
  hdf fetch gitlab-vulnerabilities --url https://gitlab.example.com --group my-org --check`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outputPath == "" && len(args) > 0 {
				outputPath = args[0]
			}
			targets := gitlabVulnTargets{project: project, group: group, outDir: outDir, format: format,
				amendmentsPath: amendmentsPath, amendmentsDir: amendmentsDir, check: check}
			if err := targets.validate(); err != nil {
				return err
			}
			stateList, typeList, err := parseGitlabFilters(states, reportTypes)
			if err != nil {
				return err
			}

			f, err := gitlabvuln.NewGitLabVulnerabilitiesFetcher(gitlabvuln.GitLabVulnerabilitiesParams{
				URL:              serverURL,
				Project:          project,
				Group:            group,
				ExcludeSubgroups: !includeSubgroups,
				States:           stateList,
				ReportTypes:      typeList,
				PageSize:         pageSize,
				MaxPages:         maxPages,
				MaxResponseSize:  maxResponseSize,
			}, fetchTLSOptions(cmd))
			if err != nil {
				return fmt.Errorf("failed to initialize GitLab fetcher: %w", err)
			}

			if check {
				return runGitlabVulnerabilitiesCheck(cmd, f)
			}
			if group != "" {
				return runGitlabVulnerabilitiesGroup(cmd, f, targets)
			}
			printDebug("Fetching GitLab Vulnerability Report for %s from %s", project, serverURL)
			return runGitlabVulnerabilitiesProject(cmd, f, targets, outputPath)
		},
	}

	cmd.Flags().StringVarP(&serverURL, "url", "u", "https://gitlab.com", "GitLab instance URL")
	cmd.Flags().StringVar(&project, "project", "", "Project full path (namespace/project)")
	cmd.Flags().StringVar(&group, "group", "", "Group full path; fetches every non-archived project in it")
	cmd.Flags().BoolVar(&includeSubgroups, "include-subgroups", true, "With --group, include projects of subgroups")
	cmd.Flags().StringVar(&states, "state", "", "Comma-separated vulnerability states to fetch: DETECTED, CONFIRMED, DISMISSED, RESOLVED (default: all)")
	cmd.Flags().StringVar(&reportTypes, "report-type", "", "Comma-separated report types to fetch: SAST, DAST, DEPENDENCY_SCANNING, ... (default: all)")
	cmd.Flags().StringVar(&format, "format", "hdf", "Output format: hdf (convert to HDF) or raw (fetched envelope)")
	cmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output file path with --project (default: stdout)")
	cmd.Flags().StringVar(&outDir, "out-dir", "", "Output directory with --group; one file per project")
	cmd.Flags().StringVar(&amendmentsPath, "amendments", "",
		"With --project, also write the report's triage as an HDF amendments document to this file")
	cmd.Flags().StringVar(&amendmentsDir, "amendments-dir", "",
		"With --group, also write one HDF amendments document per project to this directory")
	cmd.Flags().IntVar(&pageSize, "page-size", 0, "Findings requested per GraphQL page (default: 25, sized to GitLab's query complexity cap)")
	cmd.Flags().IntVar(&maxPages, "max-pages", 0, "Maximum pages per project, group listing or finding history (default: 500)")
	cmd.Flags().Int64Var(&maxResponseSize, "max-response-size", 0, "Maximum response size in bytes per request (default: 25MB, -1 for no limit)")
	cmd.Flags().BoolVar(&check, "check", false, "Run the probe only and print the tier and ingestion diagnosis (every project with --group)")
	addNoValidateFlag(cmd)

	return cmd
}

// gitlabVulnTargets is what a fetch was asked to read and write.
type gitlabVulnTargets struct {
	project, group, outDir, format string
	amendmentsPath, amendmentsDir  string
	check                          bool
}

// validate refuses a combination of targets that cannot all be honoured.
func (g gitlabVulnTargets) validate() error {
	if err := validateFetchFormat(g.format); err != nil {
		return err
	}
	switch {
	case g.project == "" && g.group == "":
		return fmt.Errorf("one of --project or --group is required")
	case g.project != "" && g.group != "":
		return fmt.Errorf("--project and --group are mutually exclusive")
	case g.group != "" && g.outDir == "" && !g.check:
		return fmt.Errorf("--out-dir is required with --group (one HDF file is written per project)")
	case g.project != "" && g.outDir != "":
		return fmt.Errorf("--out-dir applies to --group; use --output or a positional path with --project")
	}
	return g.validateAmendments()
}

// validateAmendments refuses an amendments target the fetch would not write.
func (g gitlabVulnTargets) validateAmendments() error {
	if g.amendmentsPath == "" && g.amendmentsDir == "" {
		return nil
	}
	switch {
	case g.amendmentsPath != "" && g.group != "":
		return fmt.Errorf("--amendments applies to --project; use --amendments-dir with --group")
	case g.amendmentsDir != "" && g.project != "":
		return fmt.Errorf("--amendments-dir applies to --group; use --amendments with --project")
	case g.check:
		return fmt.Errorf("--check writes nothing, so it takes no --amendments or --amendments-dir")
	case g.format == fetchFormatRaw:
		return fmt.Errorf("amendments are extracted from the converted HDF, so --amendments needs --format hdf")
	}
	return nil
}

// parseGitlabFilters validates the --state and --report-type lists.
func parseGitlabFilters(states, reportTypes string) (stateList, typeList []string, err error) {
	stateList, err = parseGitlabEnumList(states, "--state", gitlabVulnerabilityStates)
	if err != nil {
		return nil, nil, err
	}
	typeList, err = parseGitlabEnumList(reportTypes, "--report-type", gitlabReportTypes)
	if err != nil {
		return nil, nil, err
	}
	return stateList, typeList, nil
}

// runGitlabVulnerabilitiesCheck prints the tier and ingestion diagnosis only.
func runGitlabVulnerabilitiesCheck(cmd *cobra.Command, f *gitlabvuln.GitLabVulnerabilitiesFetcher) error {
	diagnosis, err := f.Verify(cmd.Context())
	if err != nil {
		return fmt.Errorf("GitLab check failed: %w", err)
	}
	fmt.Fprintln(cmd.OutOrStdout(), diagnosis.String())
	return nil
}

// runGitlabVulnerabilitiesProject fetches one project and writes what it was asked to.
func runGitlabVulnerabilitiesProject(cmd *cobra.Command, f *gitlabvuln.GitLabVulnerabilitiesFetcher,
	targets gitlabVulnTargets, outputPath string) error {
	raw, err := f.Fetch(cmd.Context())
	if err != nil {
		return fmt.Errorf("failed to fetch GitLab data: %w", err)
	}
	printDebug("Fetched %d bytes", len(raw))
	output, err := renderGitlabVulnerabilities(raw, targets.format)
	if err != nil {
		return err
	}
	if targets.format == fetchFormatRaw {
		return writeConvertOutput(output, outputPath)
	}
	if err := writeValidatedHDFOutput(cmd, output, outputPath); err != nil {
		return err
	}
	return writeFetchedAmendments(output, targets.amendmentsPath, targets.project)
}

// writeFetchedAmendments extracts the triage in the fetched results into an amendments
// document at path. A project with nothing in force is noted, not failed.
func writeFetchedAmendments(results []byte, path, project string) error {
	if path == "" {
		return nil
	}
	res, err := amend.ExtractOverrides(results, amend.ExtractOptions{})
	if errors.Is(err, amend.ErrNoInForceOverrides) {
		const skipped = "no override in force; no amendments document written"
		fmt.Fprintf(os.Stderr, "%s: %s\n", sanitizeOutput(project), skipped)
		fidelityNote = " (" + skipped + ")" // a group run discards stderr; the note reaches its line
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to extract amendments: %s", sanitizeOutput(err.Error()))
	}
	if err := atomicfile.WriteFile(path, append(res.Output, '\n'), 0o600); err != nil {
		return fmt.Errorf("failed to write amendments: %w", err)
	}
	return nil
}

// parseGitlabEnumList splits a comma list, upper-cases it, and rejects any
// value outside the allowed enum so a typo never reaches the server.
func parseGitlabEnumList(raw, flag string, allowed []string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []string
	for _, v := range strings.Split(raw, ",") {
		v = strings.ToUpper(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		ok := false
		for _, a := range allowed {
			if v == a {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("invalid %s value %q: must be one of %s", flag, v, strings.Join(allowed, ", "))
		}
		out = append(out, v)
	}
	return out, nil
}

// renderGitlabVulnerabilities converts the fetched envelope or passes it
// through untouched for --format raw.
func renderGitlabVulnerabilities(raw []byte, format string) ([]byte, error) {
	if format == fetchFormatRaw {
		return raw, nil
	}
	result, err := gitlabvulnconv.ConvertGitlabVulnerabilitiesToHDF(raw, version)
	if err != nil {
		return nil, fmt.Errorf("gitlab-vulnerabilities conversion failed: %w", err)
	}
	output, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to serialize HDF output: %w", err)
	}
	return output, nil
}

// runGitlabVulnerabilitiesGroup writes one file per project through the shared
// bulk runner, so a group sweep honours --fail-fast and --json and reports
// failures the same way bulk convert does.
// groupOutputTarget names the output file for one project of a group fetch,
// confined to outDir. The path is the server's, so a listing that names `..`
// or a separator the Join would honour is refused rather than written beside
// or above the directory the user chose.
func groupOutputTarget(outDir, fullPath string) (string, error) {
	if fullPath == "" || strings.ContainsAny(fullPath, `\`) {
		return "", fmt.Errorf("project path %q is not a usable file name", fullPath)
	}
	for _, seg := range strings.Split(fullPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("project path %q is not a usable file name", fullPath)
		}
	}
	target := filepath.Join(outDir, strings.ReplaceAll(fullPath, "/", "__"))
	if filepath.Dir(target) != filepath.Clean(outDir) {
		return "", fmt.Errorf("project path %q would write outside %s", fullPath, outDir)
	}
	return target, nil
}

func runGitlabVulnerabilitiesGroup(cmd *cobra.Command, f *gitlabvuln.GitLabVulnerabilitiesFetcher, targets gitlabVulnTargets) error {
	results, err := f.FetchGroup(cmd.Context())
	if err != nil {
		return fmt.Errorf("failed to fetch GitLab group: %w", err)
	}
	for _, dir := range []string{targets.outDir, targets.amendmentsDir} {
		if dir == "" {
			continue
		}
		if err := os.MkdirAll(dir, 0o750); err != nil { // #nosec G301 -- CLI creates the user-requested directory
			return fmt.Errorf("failed to create output directory: %w", err)
		}
	}
	byPath := make(map[string]gitlabvuln.GroupResult, len(results))
	paths := make([]string, 0, len(results))
	for _, r := range results {
		byPath[r.FullPath] = r
		paths = append(paths, r.FullPath)
	}
	return runBulk(paths, "group fetch", "fetched", func(fullPath string) error {
		return writeGroupProject(cmd, byPath[fullPath], targets)
	})
}

// writeGroupProject writes one project of a group fetch: its results, and its
// amendments document when --amendments-dir asked for one.
func writeGroupProject(cmd *cobra.Command, r gitlabvuln.GroupResult, targets gitlabVulnTargets) error {
	if r.Err != nil {
		return r.Err
	}
	output, err := renderGitlabVulnerabilities(r.Envelope, targets.format)
	if err != nil {
		return err
	}
	target, err := groupOutputTarget(targets.outDir, r.FullPath)
	if err != nil {
		return err
	}
	if targets.format == fetchFormatRaw {
		return writeConvertOutput(output, target+".json")
	}
	if err := writeValidatedHDFOutput(cmd, output, target+".hdf.json"); err != nil {
		return err
	}
	if targets.amendmentsDir == "" {
		return nil
	}
	amendmentsTarget, err := groupOutputTarget(targets.amendmentsDir, r.FullPath)
	if err != nil {
		return err
	}
	return writeFetchedAmendments(output, amendmentsTarget+".amendments.json", r.FullPath)
}
