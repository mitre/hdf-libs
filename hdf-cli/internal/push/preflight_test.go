package push_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A package entity the push will not write still belongs in the receipt: an
// audit that lists only what was sent cannot show a requirement went missing.
func TestReceipt_NamesWhatThePackageCarriedButThePushWithheld(t *testing.T) {
	desired := push.Desired{
		PreparedAt: preparedAt,
		Entities:   []push.Entity{entity(push.KindTestResult, "AC-1/AC-1.1", map[string]any{"complianceStatus": "Compliant"})},
		Withheld: []push.Withheld{
			{Kind: push.KindTestResult, Key: "SV-1", Source: "results[0]", Outcome: push.OutcomeSkippedUnverifiable,
				Reason: "notReviewed: the package cannot assert a posture"},
			{Kind: push.KindTestResult, Key: "SV-2", Source: "results[1]", Outcome: push.OutcomeFailed,
				Reason: "no assessment procedure is configured for this requirement"},
		},
	}
	plan, err := push.Reconcile(desired, nil, push.Policy{})
	require.NoError(t, err)
	assert.Equal(t, desired.Withheld, plan.Withheld, "the plan carries them so an operator sees them before confirming")

	receipt := push.NewReceipt(push.PackageRef{Name: "p"}, "t", "36", plan)
	unverifiable := receipt.Lookup(push.KindTestResult, "SV-1")
	require.NotNil(t, unverifiable)
	assert.Equal(t, push.OutcomeSkippedUnverifiable, unverifiable.Outcome)
	assert.Equal(t, "results[0]", unverifiable.Source)
	assert.Contains(t, unverifiable.Reason, "notReviewed")

	unmapped := receipt.Lookup(push.KindTestResult, "SV-2")
	require.NotNil(t, unmapped)
	assert.Equal(t, push.OutcomeFailed, unmapped.Outcome)
	assert.Contains(t, unmapped.Error, "no assessment procedure")
}

// An entity the push could not write is a failure even when nothing else went
// wrong, and with a write beside it the push is partial.
func TestExitCode_CountsAWithheldFailure(t *testing.T) {
	withheld := []push.Withheld{{Kind: push.KindTestResult, Key: "SV-2", Outcome: push.OutcomeFailed, Reason: "unmapped"}}

	alone, err := push.Reconcile(push.Desired{PreparedAt: preparedAt, Withheld: withheld}, nil, push.Policy{})
	require.NoError(t, err)
	assert.Equal(t, push.ExitFailure, push.ExitCode(push.NewReceipt(push.PackageRef{}, "t", "36", alone)))

	beside, err := push.Reconcile(push.Desired{
		PreparedAt: preparedAt,
		Entities:   []push.Entity{entity(push.KindTestResult, "AC-1/AC-1.1", map[string]any{"a": "b"})},
		Withheld:   withheld,
	}, nil, push.Policy{})
	require.NoError(t, err)
	receipt := push.NewReceipt(push.PackageRef{}, "t", "36", beside)
	receipt.Record(push.KindTestResult, "AC-1/AC-1.1", push.OutcomeCreated, "", nil, nil)
	assert.Equal(t, push.ExitPartial, push.ExitCode(receipt))
}

// --no-partial needs every failure that can be known without writing. A skipped
// unverifiable requirement is not one: nothing was going to be written for it.
func TestPreflight_FindsEveryFailureKnowableBeforeAWrite(t *testing.T) {
	desired := push.Desired{
		PreparedAt: preparedAt,
		Entities: []push.Entity{
			entity(push.KindPOAM, "good", map[string]any{"status": "Ongoing"}),
			entity(push.KindPOAM, "bad", map[string]any{"status": "Ongoing"}),
			entity(push.KindPOAM, "theirs", map[string]any{"status": "Ongoing"}),
		},
		Withheld: []push.Withheld{
			{Kind: push.KindTestResult, Key: "SV-1", Outcome: push.OutcomeSkippedUnverifiable, Reason: "notReviewed"},
			{Kind: push.KindTestResult, Key: "SV-2", Outcome: push.OutcomeFailed, Reason: "unmapped"},
		},
	}
	remote := []push.Entity{{
		Kind: push.KindPOAM, Key: "theirs", ID: "9",
		Content: map[string]any{"status": "Completed"}, CreatedAt: preparedAt.Add(1),
	}}
	plan, err := push.Reconcile(desired, remote, push.Policy{})
	require.NoError(t, err)

	validate := func(s push.Step) error {
		if s.Entity.Key == "bad" {
			return errors.New("status is not in the vocabulary")
		}
		return nil
	}
	problems := push.Preflight(plan, validate)

	byKey := map[string]string{}
	for _, p := range problems {
		byKey[p.Key] = p.Reason
	}
	assert.Len(t, problems, 3)
	assert.Contains(t, byKey["SV-2"], "unmapped", "a withheld failure")
	assert.Contains(t, byKey["bad"], "vocabulary", "a body the target would refuse")
	assert.Contains(t, byKey["theirs"], "remote", "a conflict leaves the package's version unwritten")
	assert.NotContains(t, byKey, "SV-1")
	assert.NotContains(t, byKey, "good")
}

func TestPreflight_WithoutAValidatorChecksTheRest(t *testing.T) {
	plan := push.Plan{Withheld: []push.Withheld{{Kind: push.KindPOAM, Key: "k", Outcome: push.OutcomeFailed, Reason: "r"}}}
	assert.Len(t, push.Preflight(plan, nil), 1)
	assert.Empty(t, push.Preflight(push.Plan{}, nil))
}

func TestParseConflictPolicy(t *testing.T) {
	for _, valid := range []string{"skip", "overwrite", "fail"} {
		p, err := push.ParseConflictPolicy(valid)
		require.NoError(t, err)
		assert.Equal(t, push.ConflictPolicy(valid), p)
	}
	_, err := push.ParseConflictPolicy("clobber")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"clobber"`)
	assert.Contains(t, err.Error(), "skip, overwrite or fail")
}

// A prior receipt feeds conflict layer 3, so one from another target, another
// system or another format would compare against records it never described.
func TestReadReceipt_AcceptsOnlyAReceiptForThisPush(t *testing.T) {
	write := func(r push.Receipt) []byte {
		data, err := json.Marshal(r)
		require.NoError(t, err)
		return data
	}
	good := push.Receipt{Version: push.ReceiptVersion, Target: "emass", SystemID: "36", Entries: []push.Entry{
		{Kind: push.KindPOAM, Key: "k", Outcome: push.OutcomeCreated, RemoteState: map[string]any{"status": "Ongoing"}},
	}}

	got, err := push.ReadReceipt(write(good), "emass", "36")
	require.NoError(t, err)
	assert.Equal(t, "Ongoing", got.Entries[0].RemoteState["status"])

	cases := map[string]struct {
		data    []byte
		mention string
	}{
		"another system":  {write(push.Receipt{Version: push.ReceiptVersion, Target: "emass", SystemID: "37"}), `"37"`},
		"another target":  {write(push.Receipt{Version: push.ReceiptVersion, Target: "other", SystemID: "36"}), `"other"`},
		"another version": {write(push.Receipt{Version: push.ReceiptVersion + 1, Target: "emass", SystemID: "36"}), "version 2"},
		"not a receipt":   {[]byte(`[1,2]`), "receipt"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := push.ReadReceipt(tc.data, "emass", "36")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.mention)
		})
	}
}

// --no-partial cannot promise atomicity against a rejection nobody could
// predict, but it stops there: the next kind is left planned, not sent.
func TestExecuteWith_StopAtFirstFailureLeavesLaterKindsUnsent(t *testing.T) {
	target := &batchTarget{
		fakeTarget: fakeTarget{name: "batching"},
		failKey:    map[string]error{"t2": errors.New("rejected by the target")},
	}

	receipt, err := push.ExecuteWith(context.Background(), target, "s", push.PackageRef{Name: "p"}, mixedPlan(),
		push.ExecuteOptions{StopAtFirstFailure: true})
	require.Error(t, err)

	require.Len(t, target.calls, 1, "the POA&M batch must not be sent after the test-result batch failed")
	assert.Equal(t, push.OutcomeFailed, receipt.Lookup(push.KindTestResult, "t2").Outcome)
	assert.Equal(t, push.OutcomePlanned, receipt.Lookup(push.KindPOAM, "p1").Outcome)
	assert.Equal(t, push.ExitPartial, push.ExitCode(receipt), "t1 was written before the failure")

	// Without the option the run continues to the next kind, as before.
	target.calls = nil
	_, err = push.Execute(context.Background(), target, "s", push.PackageRef{Name: "p"}, mixedPlan())
	require.Error(t, err)
	assert.Len(t, target.calls, 2)
}
