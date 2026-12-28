package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/atomicfile"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/evidenceref"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// pushOptions are the flags every push target shares.
type pushOptions struct {
	yes          bool
	noPartial    bool
	output       string
	priorReceipt string
	onConflict   string
	// json is the global --json, copied in when the command runs.
	json bool
}

// NewPushCmd creates the push command. Each target is a subcommand that builds
// its adapter and hands it to runPush; everything else is shared.
func NewPushCmd() *cobra.Command {
	var opts pushOptions
	cmd := &cobra.Command{
		Use:   "push <target>",
		Short: "Push an evidence package to a GRC system of record",
		Long: `Push an HDF evidence package to a GRC system of record.

A push reads what the target already holds, diffs the package against it, and
prints the plan. It writes nothing until that plan is confirmed: at the prompt,
or with -y. Without a terminal and without -y it refuses.

Credentials and the target's address come from the environment, never from
flags; each target names its own variables.

Every push that reaches a plan produces a receipt recording what was created,
updated, skipped or failed. -o writes it to a file whatever the outcome, and
--json prints it to stdout. Pass a kept receipt back with --prior-receipt to
detect records edited on the target since that push.

Exit codes:
  0  every planned write succeeded
  1  the push failed, wrote nothing, or was declined or refused
  2  usage error
  3  partial: some writes succeeded and some failed
  4  nothing to do: the target already holds the package

Available targets:
  emass   eMASS, through its REST API`,
	}

	cmd.PersistentFlags().BoolVarP(&opts.yes, "yes", "y", false, "Push without asking for confirmation")
	cmd.PersistentFlags().BoolVar(&opts.noPartial, "no-partial", false,
		"Write nothing unless every check that can run before a write passes, and stop at the first failed write")
	cmd.PersistentFlags().StringVarP(&opts.output, "output", "o", "", "Write the receipt to this file (default: none; --json prints it)")
	cmd.PersistentFlags().StringVar(&opts.priorReceipt, "prior-receipt", "", "The receipt of the last push to this system, for conflict detection")
	cmd.PersistentFlags().StringVar(&opts.onConflict, "on-conflict", string(push.ConflictSkip),
		"When the target's record changed since the package was prepared: skip, overwrite or fail")

	cmd.AddCommand(newPushEmassCmd(&opts))
	return cmd
}

// check rejects a flag value before anything is read, as a usage error.
func (o pushOptions) check() error {
	if o.onConflict == "" {
		return nil // push.Policy's zero value, skip
	}
	if _, err := push.ParseConflictPolicy(o.onConflict); err != nil {
		return &exitCodeError{code: push.ExitUsage, report: true, message: "--on-conflict: " + err.Error()}
	}
	return nil
}

// pushJob is what a target subcommand hands to runPush: its adapter and the
// package's desired state, derived in the target's own terms.
type pushJob struct {
	target   push.Target
	systemID string
	pkg      push.PackageRef
	desired  push.Desired
	// notices are things the push writes imperfectly, shown with the plan.
	notices []string
	// validate is the target's own check of a write body, run by --no-partial.
	// It may be nil.
	validate func(push.Step) error
}

// pushStreams are where a push talks. interactive reports whether in is a
// terminal a person can answer the prompt from.
type pushStreams struct {
	out, errOut io.Writer
	in          io.Reader
	interactive bool
}

// commandStreams are the process's own, the way every other command writes.
func commandStreams() pushStreams {
	return pushStreams{out: os.Stdout, errOut: os.Stderr, in: os.Stdin, interactive: stdinIsTerminal()}
}

// stdinIsTerminal asks the terminal driver, not the file mode: the null device
// is a character device too, and nobody is there to answer.
func stdinIsTerminal() bool {
	fd := os.Stdin.Fd()
	if fd > math.MaxInt {
		return false
	}
	return term.IsTerminal(int(fd))
}

// runPush reconciles, shows the plan, confirms, writes and records. The policy
// is the push layer's; this only sequences it and decides what to print.
func runPush(ctx context.Context, job pushJob, opts pushOptions, streams pushStreams) error {
	if err := opts.check(); err != nil {
		return err
	}
	policy := push.ConflictPolicy(opts.onConflict)

	if opts.priorReceipt != "" {
		data, err := readFromFile(opts.priorReceipt, false)
		if err != nil {
			return err
		}
		if job.desired.Prior, err = push.ReadReceipt(data, job.target.Name(), job.systemID); err != nil {
			return fmt.Errorf("--prior-receipt %s: %w", opts.priorReceipt, err)
		}
	}

	remote, err := job.target.Read(ctx, job.systemID)
	if err != nil {
		return err
	}
	plan, err := push.Reconcile(job.desired, remote, push.Policy{OnConflict: policy})
	if err != nil {
		return err
	}

	// Under --json, stdout carries the receipt alone, so what a person reads
	// moves to stderr.
	human := streams.out
	if opts.json {
		human = streams.errOut
	}
	printPlan(human, job, plan)

	planned := push.NewReceipt(job.pkg, job.target.Name(), job.systemID, plan)
	abort := func(message string) error {
		if err := emitReceipt(streams.out, planned, opts); err != nil {
			return err
		}
		return &exitCodeError{code: push.ExitFailure, report: true, message: message}
	}

	if plan.NothingToDo() {
		if err := emitReceipt(streams.out, planned, opts); err != nil {
			return err
		}
		return exitFor(planned, nil)
	}

	if opts.noPartial {
		if problems := push.Preflight(plan, job.validate); len(problems) > 0 {
			_, _ = fmt.Fprintf(human, "\n--no-partial: %d %s would fail:\n", len(problems), countNoun(len(problems), "entity", "entities"))
			for _, p := range problems {
				_, _ = fmt.Fprintf(human, "  %s %s: %s\n", p.Kind, p.Key, p.Reason)
			}
			return abort("--no-partial: nothing was written, because not every entity would succeed")
		}
	}

	if !opts.yes {
		if !streams.interactive {
			return abort("refusing to push without confirmation: stdin is not a terminal; pass -y to push non-interactively")
		}
		writes := len(plan.Writes())
		_, _ = fmt.Fprintf(streams.errOut, "\nPush %d %s to %s system %s? [y/N] ",
			writes, countNoun(writes, "change", "changes"), job.target.Name(), job.systemID)
		if !confirmed(streams.in) {
			return abort("push declined; nothing was written")
		}
	}

	// The planned receipt goes to -o first: an unwritable path then stops the
	// push before anything changes, and an interrupted one leaves a record.
	if opts.output != "" {
		if err := emitReceipt(io.Discard, planned, pushOptions{output: opts.output}); err != nil {
			return &exitCodeError{code: push.ExitFailure, report: true, message: err.Error() + "; nothing was written"}
		}
	}

	receipt, execErr := push.ExecuteWith(ctx, job.target, job.systemID, job.pkg, plan,
		push.ExecuteOptions{StopAtFirstFailure: opts.noPartial})
	printSummary(human, receipt, opts.output)
	if err := emitReceipt(streams.out, receipt, opts); err != nil {
		return &exitCodeError{code: push.ExitFailure, report: true,
			message: err.Error() + "; the writes above were made, and the file holds the planned receipt"}
	}
	return exitFor(receipt, execErr)
}

// confirmed reads one answer. Only a yes proceeds; an empty line or the end of
// input is a no, as at apt's and dnf's [y/N].
func confirmed(in io.Reader) bool {
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

// exitFor turns the receipt's classification into the command's error.
func exitFor(receipt *push.Receipt, execErr error) error {
	code := push.ExitCode(receipt)
	switch code {
	case push.ExitSuccess:
		return nil
	case push.ExitNothingToDo:
		return &exitCodeError{code: code, message: "nothing to do: the target already holds this package"}
	default:
		message := "the push failed"
		if code == push.ExitPartial {
			message = "the push was partial: some writes succeeded and some failed"
		}
		if execErr != nil {
			message += ": " + execErr.Error()
		}
		return &exitCodeError{code: code, report: true, message: message}
	}
}

// emitReceipt writes the receipt to -o and, under --json, to stdout.
func emitReceipt(out io.Writer, r *push.Receipt, opts pushOptions) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the receipt: %w", err)
	}
	data = append(data, '\n')
	if opts.output != "" {
		if err := atomicfile.WriteFile(opts.output, data, 0o600); err != nil {
			return fmt.Errorf("writing the receipt to %s: %w", opts.output, err)
		}
	}
	if opts.json {
		if _, err := out.Write(data); err != nil {
			return err
		}
	}
	return nil
}

func printPlan(w io.Writer, job pushJob, plan push.Plan) {
	_, _ = fmt.Fprintf(w, "Plan for %s system %s, package %q:\n", job.target.Name(), job.systemID, job.pkg.Name)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, step := range plan.Steps {
		line := fmt.Sprintf("  %s\t%s\t%s\t%s", step.Action, step.Entity.Kind, step.Entity.Key, step.Reason)
		if step.Ambiguous {
			line += " (ambiguous: no conflict layer could decide)"
		}
		_, _ = fmt.Fprintln(tw, line)
	}
	for _, held := range plan.Withheld {
		_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", held.Outcome, held.Kind, held.Key, held.Reason)
	}
	_ = tw.Flush()

	if len(plan.Unmatchable) > 0 {
		_, _ = fmt.Fprintln(w, "\nHeld by the target and left alone, because nothing in this package can be matched to them:")
		for _, u := range plan.Unmatchable {
			_, _ = fmt.Fprintf(w, "  %s %s: %s\n", u.Kind, u.RemoteID, u.Reason)
		}
	}
	if len(job.notices) > 0 {
		_, _ = fmt.Fprintln(w, "\nNotices:")
		for _, n := range job.notices {
			_, _ = fmt.Fprintf(w, "  %s\n", n)
		}
	}
	_, _ = fmt.Fprintf(w, "\n%d to write, %d to skip, %d not written.\n",
		len(plan.Writes()), len(plan.Steps)-len(plan.Writes()), len(plan.Withheld))
}

func printSummary(w io.Writer, r *push.Receipt, receiptPath string) {
	counts := map[push.Outcome]int{}
	for _, e := range r.Entries {
		counts[e.Outcome]++
	}
	order := []push.Outcome{
		push.OutcomeCreated, push.OutcomeUpdated, push.OutcomeFailed, push.OutcomePlanned,
		push.OutcomeSkippedUnchanged, push.OutcomeSkippedConflicted, push.OutcomeSkippedUnverifiable,
	}
	parts := make([]string, 0, len(order))
	for _, o := range order {
		if counts[o] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[o], o))
		}
	}
	_, _ = fmt.Fprintf(w, "\nPushed to %s system %s: %s.\n", r.Target, r.SystemID, strings.Join(parts, ", "))
	for _, e := range r.Entries {
		if e.Outcome == push.OutcomeFailed {
			_, _ = fmt.Fprintf(w, "  failed %s %s: %s\n", e.Kind, e.Key, e.Error)
		}
	}
	if receiptPath != "" {
		_, _ = fmt.Fprintf(w, "Receipt: %s\n", receiptPath)
	}
}

// countNoun is plural for a noun whose plural is not one more s.
func countNoun(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// pushPackage is an evidence package read for a push: its identity, the HDF
// documents it carries, and the files its external evidence names. Every file is
// read through the same confined, size-gated path `hdf evidence verify` uses.
type pushPackage struct {
	ref        push.PackageRef
	preparedAt time.Time
	// systemIdentifier and systemScheme come from the one hdf-system document.
	systemIdentifier string
	systemScheme     string
	results          []pushDocument
	amendments       []pushDocument
	evidence         []map[string]any
	files            packageFiles
}

// pushDocument is one HDF document of the package and the items a derivation
// reads from it.
type pushDocument struct {
	uri   string
	items []map[string]any
}

func loadPushPackage(path string) (*pushPackage, error) {
	data, _, err := readInputFileAndRaw(path)
	if err != nil {
		return nil, err
	}
	if v := validators.ValidateEvidencePackage(data); !v.Valid {
		return nil, fmt.Errorf("invalid evidence package: %s", v.Error())
	}
	var doc struct {
		Name       string     `json:"name"`
		PreparedAt *time.Time `json:"preparedAt"`
		Integrity  *struct {
			Algorithm string `json:"algorithm"`
			Checksum  string `json:"checksum"`
		} `json:"integrity"`
		SystemRef string `json:"systemRef"`
		Contents  []struct {
			Type string `json:"type"`
			URI  string `json:"uri"`
		} `json:"contents"`
		ExternalEvidence []map[string]any `json:"externalEvidence"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse evidence package: %w", err)
	}
	// Conflict detection compares the target's creation times against this, so
	// without it every record on the target would read as newer than the package.
	if doc.PreparedAt == nil {
		return nil, fmt.Errorf("the evidence package records no preparedAt; a push needs it to tell a record created on the target after the package from one the package already knew")
	}

	pkg := &pushPackage{
		ref:        push.PackageRef{Name: doc.Name},
		preparedAt: *doc.PreparedAt,
		evidence:   doc.ExternalEvidence,
		files:      packageFiles{},
	}
	if doc.Integrity != nil && doc.Integrity.Checksum != "" {
		pkg.ref.Integrity = doc.Integrity.Algorithm + ":" + doc.Integrity.Checksum
	}
	dir := filepath.Dir(path)

	systems := map[string]bool{}
	if doc.SystemRef != "" {
		systems[doc.SystemRef] = true
	}
	for _, c := range doc.Contents {
		switch c.Type {
		case string(hdf.HdfSystem):
			systems[c.URI] = true
		case string(hdf.HdfResults):
			parsed, err := readPackageDocument(dir, c.URI, validators.ValidateResults)
			if err != nil {
				return nil, err
			}
			pkg.results = append(pkg.results, pushDocument{uri: c.URI, items: pushRequirementsOf(parsed)})
		case string(hdf.HdfAmendments):
			parsed, err := readPackageDocument(dir, c.URI, validators.ValidateAmendments)
			if err != nil {
				return nil, err
			}
			pkg.amendments = append(pkg.amendments, pushDocument{uri: c.URI, items: objectsOf(parsed["overrides"])})
		}
	}
	if err := pkg.readSystem(dir, systems); err != nil {
		return nil, err
	}

	for i, e := range doc.ExternalEvidence {
		uri, _ := e["uri"].(string)
		confined, err := evidenceref.PathFromRecorded(dir, uri)
		if err != nil {
			return nil, fmt.Errorf("externalEvidence[%d] %q is not a file inside the package, so it cannot be uploaded: %w", i, uri, err)
		}
		pkg.files[pathpkg.Base(uri)] = confined
	}
	return pkg, nil
}

// readSystem reads the package's one system document. systemRef and a
// contents entry may name it both; two different ones leave no single system
// to push to.
func (p *pushPackage) readSystem(dir string, uris map[string]bool) error {
	paths := map[string]string{}
	for uri := range uris {
		confined, err := evidenceref.PathFromRecorded(dir, uri)
		if err != nil {
			return fmt.Errorf("system document %q: %w", uri, err)
		}
		paths[confined] = uri
	}
	switch len(paths) {
	case 0:
		return fmt.Errorf("the evidence package names no hdf-system document (systemRef or an hdf-system contents entry), so there is no system to push to")
	case 1:
	default:
		return fmt.Errorf("the evidence package names %d different hdf-system documents; a push goes to one system", len(paths))
	}
	for _, uri := range paths {
		system, err := readPackageDocument(dir, uri, validators.ValidateSystem)
		if err != nil {
			return err
		}
		p.systemIdentifier, _ = system["identifier"].(string)
		p.systemScheme, _ = system["identifierScheme"].(string)
	}
	return nil
}

func readPackageDocument(dir, uri string, validate func([]byte) validators.ValidationResult) (map[string]any, error) {
	path, err := evidenceref.PathFromRecorded(dir, uri)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", uri, err)
	}
	data, err := readFromFile(path, false)
	if err != nil {
		return nil, err
	}
	if v := validate(data); !v.Valid {
		return nil, fmt.Errorf("%s is not a valid document of its type: %s", uri, v.Error())
	}
	var parsed map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, fmt.Errorf("%s: %w", uri, err)
	}
	return parsed, nil
}

// pushRequirementsOf collects a results document's requirements across baselines.
func pushRequirementsOf(results map[string]any) []map[string]any {
	var out []map[string]any
	for _, baseline := range objectsOf(results["baselines"]) {
		out = append(out, objectsOf(baseline["requirements"])...)
	}
	return out
}

func objectsOf(v any) []map[string]any {
	items, _ := v.([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// packageFiles serves an artifact's bytes by the filename eMASS keys it on,
// reading the confined path its externalEvidence entry resolved to.
type packageFiles map[string]string

func (p packageFiles) Open(name string) (fs.File, error) {
	path, ok := p[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return os.Open(filepath.Clean(path))
}

func (p packageFiles) ReadFile(name string) ([]byte, error) {
	path, ok := p[name]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return readFromFile(path, true)
}
