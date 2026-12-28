package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memoryTarget is a push target held in memory, so the command's policy is
// tested without any adapter behind it.
type memoryTarget struct {
	remote  []push.Entity
	written []push.Step
	failKey map[string]error
	// beforeWrite runs ahead of each write, to observe state mid-push.
	beforeWrite func()
}

func (m *memoryTarget) Name() string { return "memory" }

func (m *memoryTarget) Read(context.Context, string) ([]push.Entity, error) { return m.remote, nil }

func (m *memoryTarget) Write(_ context.Context, step push.Step) (push.WriteResult, error) {
	if m.beforeWrite != nil {
		m.beforeWrite()
	}
	if err, bad := m.failKey[step.Entity.Key]; bad {
		return push.WriteResult{}, err
	}
	m.written = append(m.written, step)
	return push.WriteResult{RemoteID: "id-" + step.Entity.Key, RemoteState: step.Entity.Content}, nil
}

var pushPreparedAt = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func memoryJob(target *memoryTarget, keys ...string) pushJob {
	entities := make([]push.Entity, 0, len(keys))
	for _, k := range keys {
		entities = append(entities, push.Entity{
			Kind: push.KindTestResult, Key: k, Source: "results.json#requirements[" + k + "]",
			Content: map[string]any{"complianceStatus": "Compliant"},
		})
	}
	return pushJob{
		target:   target,
		systemID: "36",
		pkg:      push.PackageRef{Name: "test package", Integrity: "sha256:abc"},
		desired:  push.Desired{PreparedAt: pushPreparedAt, Entities: entities},
	}
}

// pushRun captures one runPush call. Stdout and stderr share a buffer in all, so
// a test can assert what was printed before what.
type pushRun struct {
	stdout, stderr, all bytes.Buffer
	err                 error
}

func runMemoryPush(t *testing.T, job pushJob, opts pushOptions, stdin string, interactive bool) *pushRun {
	t.Helper()
	r := &pushRun{}
	r.err = runPush(context.Background(), job, opts, pushStreams{
		out:         teeWriter{&r.stdout, &r.all},
		errOut:      teeWriter{&r.stderr, &r.all},
		in:          strings.NewReader(stdin),
		interactive: interactive,
	})
	return r
}

type teeWriter struct{ a, b *bytes.Buffer }

func (w teeWriter) Write(p []byte) (int, error) {
	w.a.Write(p)
	return w.b.Write(p)
}

func exitOf(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	code, _ := ExitStatus(&runError{err: err})
	return code
}

func readReceiptFile(t *testing.T, path string) push.Receipt {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var r push.Receipt
	require.NoError(t, json.Unmarshal(data, &r))
	return r
}

func TestPush_UnknownTargetExitsTwoAndListsTheKnownOnes(t *testing.T) {
	_, _, err := executeCommand("push", "nonesuch", "pkg.json")
	require.Error(t, err)
	code, report := ExitStatus(err)
	assert.Equal(t, push.ExitUsage, code)
	assert.True(t, report)
	assert.Contains(t, err.Error(), `unknown command "nonesuch" for "hdf push"`)
	for _, target := range NewPushCmd().Commands() {
		assert.Contains(t, err.Error(), target.Name(), "every registered target is named")
	}
}

// A bare group prints its help, as every other group in this CLI does.
func TestPush_BarePrintsHelpNamingTheTargets(t *testing.T) {
	stdout, _, err := executeCommand("push")
	require.NoError(t, err)
	assert.Contains(t, stdout, "emass")
}

// The command classifies with push.Exit*; root's own constants serve the other
// commands and must say the same thing.
func TestPush_ExitCodesCannotDrift(t *testing.T) {
	assert.Equal(t, push.ExitUsage, exitUsage)
	assert.Equal(t, push.ExitPartial, exitPartial)
	assert.Equal(t, push.ExitNothingToDo, exitNothingToDo)
	code, _ := ExitStatus(&runError{err: errors.New("x")})
	assert.Equal(t, push.ExitFailure, code)
}

// Without a terminal and without -y there is nobody to ask, so the push refuses
// rather than hanging on the prompt or taking silence as consent. It still shows
// the plan, and still writes the receipt it was asked for.
func TestPush_RefusesWithoutATerminalOrYes(t *testing.T) {
	target := &memoryTarget{}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")

	r := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{output: receiptPath}, "y\n", false)

	require.Error(t, r.err)
	assert.Equal(t, push.ExitFailure, exitOf(t, r.err), "apt and dnf exit 1 on an abort")
	assert.Contains(t, r.err.Error(), "-y")
	assert.Empty(t, target.written, "a y on a stdin that is not a terminal is not consent")
	assert.Contains(t, r.stdout.String(), "AC-1/AC-1.1", "the plan is still shown")
	assert.Equal(t, push.OutcomePlanned, readReceiptFile(t, receiptPath).Entries[0].Outcome)
}

func TestPush_YesProceedsInOneInvocation(t *testing.T) {
	target := &memoryTarget{}
	r := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{yes: true}, "", false)
	require.NoError(t, r.err)
	assert.Len(t, target.written, 1)
	assert.NotContains(t, r.stderr.String(), "[y/N]", "-y asks nothing")
}

func TestPush_PromptsAfterThePlanAndTakesOnlyAYes(t *testing.T) {
	for answer, proceeds := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "\n": false, "": false, "sure\n": false} {
		t.Run(strings.TrimSpace(answer), func(t *testing.T) {
			target := &memoryTarget{}
			r := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{}, answer, true)

			all := r.all.String()
			planAt, promptAt := strings.Index(all, "AC-1/AC-1.1"), strings.Index(all, "[y/N]")
			require.NotEqual(t, -1, promptAt, "a terminal is asked")
			assert.Less(t, planAt, promptAt, "the plan comes before the question")
			assert.Contains(t, r.stderr.String(), "[y/N]", "the prompt is not data, so it goes to stderr")

			if proceeds {
				require.NoError(t, r.err)
				assert.Len(t, target.written, 1)
				return
			}
			require.Error(t, r.err)
			assert.Equal(t, push.ExitFailure, exitOf(t, r.err))
			assert.Contains(t, r.err.Error(), "declined")
			assert.Empty(t, target.written)
		})
	}
}

// Every failure knowable before a write aborts the whole push, and the receipt
// still records what was planned.
func TestPush_NoPartialRefusesBeforeTheFirstWrite(t *testing.T) {
	target := &memoryTarget{}
	job := memoryJob(target, "good", "bad")
	job.desired.Withheld = []push.Withheld{{Kind: push.KindTestResult, Key: "V-9", Outcome: push.OutcomeFailed,
		Reason: "no assessment procedure is configured"}}
	job.validate = func(s push.Step) error {
		if s.Entity.Key == "bad" {
			return errors.New("complianceStatus is not in the vocabulary")
		}
		return nil
	}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")

	r := runMemoryPush(t, job, pushOptions{yes: true, noPartial: true, output: receiptPath}, "", false)

	require.Error(t, r.err)
	assert.Equal(t, push.ExitFailure, exitOf(t, r.err))
	assert.Empty(t, target.written, "nothing is written when anything would fail")
	assert.Contains(t, r.err.Error(), "--no-partial")
	assert.Contains(t, r.stdout.String()+r.stderr.String(), "vocabulary")
	assert.Contains(t, r.stdout.String()+r.stderr.String(), "no assessment procedure")

	receipt := readReceiptFile(t, receiptPath)
	assert.Len(t, receipt.Entries, 3, "the receipt is written on a refusal too")
}

func TestPush_NoPartialWithNothingWrongPushes(t *testing.T) {
	target := &memoryTarget{}
	r := runMemoryPush(t, memoryJob(target, "good"), pushOptions{yes: true, noPartial: true}, "", false)
	require.NoError(t, r.err)
	assert.Len(t, target.written, 1)
}

func TestPush_PartialExitsThreeAndTheReceiptNamesBoth(t *testing.T) {
	target := &memoryTarget{failKey: map[string]error{"b": errors.New("rejected by the target")}}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")

	r := runMemoryPush(t, memoryJob(target, "a", "b"), pushOptions{yes: true, output: receiptPath}, "", false)

	require.Error(t, r.err)
	assert.Equal(t, push.ExitPartial, exitOf(t, r.err))
	receipt := readReceiptFile(t, receiptPath)
	byKey := map[string]push.Entry{}
	for _, e := range receipt.Entries {
		byKey[e.Key] = e
	}
	assert.Equal(t, push.OutcomeCreated, byKey["a"].Outcome)
	assert.Equal(t, push.OutcomeFailed, byKey["b"].Outcome)
	assert.Contains(t, byKey["b"].Error, "rejected")
	assert.Contains(t, r.stdout.String(), "rejected", "the summary names the failure too")
}

// --json makes stdout the receipt and nothing else; everything a person reads
// moves to stderr so a pipeline can parse the output.
func TestPush_JSONPrintsOnlyTheReceiptOnStdout(t *testing.T) {
	r := runMemoryPush(t, memoryJob(&memoryTarget{}, "a"), pushOptions{yes: true, json: true}, "", false)
	require.NoError(t, r.err)

	var receipt push.Receipt
	require.NoError(t, json.Unmarshal(r.stdout.Bytes(), &receipt), "stdout is exactly one receipt")
	assert.Equal(t, "36", receipt.SystemID)
	assert.Equal(t, push.OutcomeCreated, receipt.Entries[0].Outcome)
	assert.Contains(t, r.stderr.String(), "Plan for memory system 36", "the plan is on stderr")
	assert.Contains(t, r.stderr.String(), "Pushed to memory system 36: 1 created", "and so is the summary")
}

func TestPush_DefaultIsAHumanSummary(t *testing.T) {
	r := runMemoryPush(t, memoryJob(&memoryTarget{}, "a"), pushOptions{yes: true}, "", false)
	require.NoError(t, r.err)
	assert.False(t, json.Valid(r.stdout.Bytes()))
	assert.Contains(t, r.stdout.String(), "1 created")
}

func TestPush_NothingToDoExitsFourWithoutAsking(t *testing.T) {
	target := &memoryTarget{remote: []push.Entity{{
		Kind: push.KindTestResult, Key: "a", Content: map[string]any{"complianceStatus": "Compliant"},
	}}}
	r := runMemoryPush(t, memoryJob(target, "a"), pushOptions{}, "", true)
	require.Error(t, r.err)
	assert.Equal(t, push.ExitNothingToDo, exitOf(t, r.err))
	assert.NotContains(t, r.stderr.String(), "[y/N]")
}

// A POA&M the target holds without our handle cannot be correlated; the plan
// names it so the operator sees it before confirming.
func TestPush_PlanNamesWhatTheTargetHoldsThatCannotBeCorrelated(t *testing.T) {
	target := &memoryTarget{remote: []push.Entity{{Kind: push.KindPOAM, Key: "", ID: "12", Content: map[string]any{}}}}
	r := runMemoryPush(t, memoryJob(target, "a"), pushOptions{}, "n\n", true)
	plan := r.stdout.String()
	assert.Contains(t, plan, "12")
	assert.Contains(t, plan, "no natural key")
	held, prompt := strings.Index(r.all.String(), "12"), strings.Index(r.all.String(), "[y/N]")
	require.NotEqual(t, -1, held)
	require.NotEqual(t, -1, prompt)
	assert.Less(t, held, prompt, "the plan names it before asking")
}

func TestPush_PriorReceiptFeedsConflictDetection(t *testing.T) {
	target := &memoryTarget{remote: []push.Entity{{
		Kind: push.KindTestResult, Key: "a", ID: "9", Content: map[string]any{"complianceStatus": "Non-Compliant"},
		CreatedAt: pushPreparedAt.Add(-time.Hour),
	}}}
	prior, err := json.Marshal(push.Receipt{Version: push.ReceiptVersion, Target: "memory", SystemID: "36",
		Entries: []push.Entry{{Kind: push.KindTestResult, Key: "a", Outcome: push.OutcomeCreated,
			RemoteState: map[string]any{"complianceStatus": "Not Applicable"}}}})
	require.NoError(t, err)
	priorPath := filepath.Join(t.TempDir(), "prior.json")
	require.NoError(t, os.WriteFile(priorPath, prior, 0o600))

	r := runMemoryPush(t, memoryJob(target, "a"), pushOptions{yes: true, priorReceipt: priorPath}, "", false)
	assert.Empty(t, target.written, "edited since the last push, so the remote wins")
	assert.Equal(t, push.ExitNothingToDo, exitOf(t, r.err))

	wrong := filepath.Join(t.TempDir(), "wrong.json")
	other, err := json.Marshal(push.Receipt{Version: push.ReceiptVersion, Target: "memory", SystemID: "37"})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(wrong, other, 0o600))
	r = runMemoryPush(t, memoryJob(&memoryTarget{}, "a"), pushOptions{yes: true, priorReceipt: wrong}, "", false)
	require.Error(t, r.err)
	assert.Contains(t, r.err.Error(), `"37"`)
}

func TestPush_UnknownConflictPolicyIsAUsageError(t *testing.T) {
	r := runMemoryPush(t, memoryJob(&memoryTarget{}, "a"), pushOptions{yes: true, onConflict: "clobber"}, "", false)
	require.Error(t, r.err)
	assert.Equal(t, push.ExitUsage, exitOf(t, r.err))
	assert.Contains(t, r.err.Error(), "clobber")
}

// Credentials and the instance address come from the environment. Every flag a
// push accepts is named here, so one added later has to be added on purpose.
func TestPush_NoFlagCanSupplyACredentialOrAnAddress(t *testing.T) {
	root := NewRootCmd()
	allowed := []string{"yes", "no-partial", "output", "prior-receipt", "on-conflict", "operator", "help"}
	// The root's persistent flags reach every push too, so they are pinned by
	// name as well: one added to the root later has to be reviewed here.
	rootFlags := []string{"debug", "fail-fast", "json", "max-size", "no-follow-symlinks", "no-headers", "schema-dir"}
	var gotRoot []string
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) { gotRoot = append(gotRoot, f.Name) })
	assert.ElementsMatch(t, rootFlags, gotRoot, "a root flag changed; check it cannot carry a credential or an address")
	allowed = append(allowed, rootFlags...)

	pushCmd, _, err := root.Find([]string{"push"})
	require.NoError(t, err)
	var targets []*cobra.Command
	targets = append(targets, pushCmd)
	targets = append(targets, pushCmd.Commands()...)
	for _, c := range targets {
		visit := func(f *pflag.Flag) {
			assert.True(t, slices.Contains(allowed, f.Name), "%s has an unreviewed flag --%s", c.CommandPath(), f.Name)
		}
		c.Flags().VisitAll(visit)
		c.PersistentFlags().VisitAll(visit)
	}
}

// The null device is a character device but no terminal, and a push run with
// stdin from it has nobody to ask, so it must not be treated as interactive.
func TestPush_StdinFromTheNullDeviceIsNotATerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer func() { _ = null.Close() }()
	orig := os.Stdin
	os.Stdin = null
	defer func() { os.Stdin = orig }()

	assert.False(t, commandStreams().interactive)
}

// A receipt file that cannot be written is found before the first write, so a
// push never leaves the target changed with no record of what changed.
func TestPush_AnUnwritableReceiptStopsThePushBeforeAnyWrite(t *testing.T) {
	target := &memoryTarget{}
	output := filepath.Join(t.TempDir(), "no-such-dir", "receipt.json")

	run := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{yes: true, output: output}, "", false)

	require.Error(t, run.err)
	assert.Equal(t, push.ExitFailure, exitOf(t, run.err))
	assert.Contains(t, run.err.Error(), "writing the receipt to "+output)
	assert.Empty(t, target.written, "nothing is written when the receipt cannot be")
}

// The file -o names holds the planned receipt while the writes run, so a push
// interrupted part-way leaves a record of what it set out to do.
func TestPush_TheReceiptFileIsWrittenBeforeTheFirstWrite(t *testing.T) {
	output := filepath.Join(t.TempDir(), "receipt.json")
	target := &memoryTarget{}
	target.beforeWrite = func() {
		r := readReceiptFile(t, output)
		require.Len(t, r.Entries, 1)
		assert.Equal(t, push.OutcomePlanned, r.Entries[0].Outcome)
	}

	run := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{yes: true, output: output}, "", false)

	require.NoError(t, run.err)
	assert.Equal(t, push.OutcomeCreated, readReceiptFile(t, output).Entries[0].Outcome)
}

func TestPush_PrintsTheNoticesAPreparationRaised(t *testing.T) {
	job := memoryJob(&memoryTarget{}, "AC-1/AC-1.1")
	job.notices = []string{"V-1: the comment was truncated to eMASS's 2000-character limit"}

	run := runMemoryPush(t, job, pushOptions{yes: true}, "", false)

	require.NoError(t, run.err)
	assert.Contains(t, run.stdout.String(), "Notices:\n  V-1: the comment was truncated to eMASS's 2000-character limit\n")
}

func TestPush_RefusesAPriorReceiptFromAnotherSystem(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.json")
	other := memoryJob(&memoryTarget{}, "AC-1/AC-1.1")
	other.systemID = "37"
	require.NoError(t, runMemoryPush(t, other, pushOptions{yes: true, output: first}, "", false).err)

	target := &memoryTarget{}
	run := runMemoryPush(t, memoryJob(target, "AC-1/AC-1.1"), pushOptions{yes: true, priorReceipt: first}, "", false)

	require.Error(t, run.err)
	assert.Contains(t, run.err.Error(), "--prior-receipt "+first)
	assert.Empty(t, target.written)
}
