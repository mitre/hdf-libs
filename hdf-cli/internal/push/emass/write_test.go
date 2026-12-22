package emass_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The artifact's bytes are not in the entity content — that content is what the
// reconciler compares, and a file's bytes have no business in a diff. The
// adapter reads them at write time from the package's own filesystem.
func packageFS() fstest.MapFS {
	return fstest.MapFS{"scan.json": {Data: []byte(`{"real":"bytes"}`)}}
}

func TestWriteBatch_TestResultsGoAsOneRequestAndMapBackToKeys(t *testing.T) {
	api := &fakeAPI{}
	steps := []push.Step{
		stepFor(push.KindTestResult, emass.TestResultKey("AC-1", "AC-1.1"), validTestResult()),
		stepFor(push.KindTestResult, emass.TestResultKey("AC-2", "AC-2.1"), validTestResult()),
	}
	steps[1].Entity.Content["assessmentProcedure"] = "AC-2.1"

	outcomes, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindTestResult, steps)
	require.NoError(t, err)

	assert.Len(t, api.sentTestResults, 2, "one request carrying both, not one request each")
	require.Len(t, outcomes, 2)
	assert.Equal(t, emass.TestResultKey("AC-1", "AC-1.1"), outcomes[0].Key,
		"the outcome carries the natural key so the receipt can be keyed by it")
	assert.NoError(t, outcomes[0].Err)
}

// A test result has no update operation: eMASS accumulates them, which the
// latestOnly parameter is evidence of. So an update action is another POST that
// appends, and the adapter must not invent a PUT.
func TestWriteBatch_TestResultUpdateIsAnotherPost(t *testing.T) {
	api := &fakeAPI{}
	step := stepFor(push.KindTestResult, "AC-1/AC-1.1", validTestResult())
	step.Action = push.ActionUpdate

	_, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindTestResult, []push.Step{step})
	require.NoError(t, err)
	assert.Len(t, api.sentTestResults, 1, "an update appends a new result")
}

func TestWriteBatch_PoamCreateAndUpdateTakeDifferentOperations(t *testing.T) {
	// The target already holds the one we update, as in a real push: the ids an
	// update needs come from reading it.
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID: 77, DisplayPoamID: 42, ExternalUID: "RHEL-08-010020", Status: "Ongoing",
	}}}
	adapter := emass.New(api, packageFS())
	_, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)

	create := stepFor(push.KindPOAM, "RHEL-08-010010", validPoam())
	updateContent := validPoam()
	updateContent["externalUid"] = "RHEL-08-010020"
	update := stepFor(push.KindPOAM, "RHEL-08-010020", updateContent)
	update.Action = push.ActionUpdate

	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{create})
	require.NoError(t, err)
	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{update})
	require.NoError(t, err)

	assert.Equal(t, int64(77), api.updatedPoams[0].PoamID, "the id came from the read, not the content")
	assert.Equal(t, int64(42), api.updatedPoams[0].DisplayPoamID)

	assert.Len(t, api.sentPoams, 1, "the create went to the add operation")
	assert.Len(t, api.updatedPoams, 1, "and the update to the update operation")
}

// A newly created POA&M's assigned id must reach the receipt, since the next
// push needs it to address the record at all.
func TestWriteBatch_PoamCreateReturnsTheAssignedID(t *testing.T) {
	api := &fakeAPI{}
	step := stepFor(push.KindPOAM, "RHEL-08-010010", validPoam())

	outcomes, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.NoError(t, err)
	require.Len(t, outcomes, 1)
	assert.Equal(t, "900", outcomes[0].Result.RemoteID, "the id eMASS assigned")
	assert.NotEmpty(t, outcomes[0].Result.RemoteState, "and what it now holds, for the next push's layer 3")
}

// Validation is pre-flight: a malformed body must never reach the API, because
// nothing on the eMASS side would reject it.
func TestWriteBatch_RefusesAMalformedBodyWithoutCallingTheAPI(t *testing.T) {
	api := &fakeAPI{}
	content := validTestResult()
	content["cci"] = "CCI-000366" // a field the write body does not carry

	_, err := emass.New(api, packageFS()).WriteBatch(context.Background(),
		push.KindTestResult, []push.Step{stepFor(push.KindTestResult, "k", content)})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cci")
	assert.Empty(t, api.sentTestResults, "nothing may be sent once a body is known bad")
}

// eMASS reports per object, so one rejected entity leaves the others' outcomes
// intact rather than failing the whole batch.
func TestWriteBatch_PerObjectRejectionIsReportedPerEntity(t *testing.T) {
	api := &fakeAPI{rejectIndex: map[int]error{1: errors.New("eMASS rejected this one")}}
	second := validTestResult()
	second["assessmentProcedure"] = "AC-2.1"
	steps := []push.Step{
		stepFor(push.KindTestResult, "AC-1/AC-1.1", validTestResult()),
		stepFor(push.KindTestResult, "AC-2/AC-2.1", second),
	}

	outcomes, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindTestResult, steps)
	require.NoError(t, err, "a per-object rejection is not a request failure")
	require.Len(t, outcomes, 2)
	assert.NoError(t, outcomes[0].Err)
	require.Error(t, outcomes[1].Err)
	assert.Contains(t, outcomes[1].Err.Error(), "rejected")
}

func TestWrite_ArtifactCreateSendsTheFileBytes(t *testing.T) {
	api := &fakeAPI{}
	step := stepFor(push.KindArtifact, "scan.json", validArtifact())

	result, err := emass.New(api, packageFS()).Write(context.Background(), step)
	require.NoError(t, err)

	require.Len(t, api.sentArtifacts, 1)
	assert.Equal(t, "scan.json", api.sentArtifacts[0].Filename)
	require.Len(t, api.artifactBytes, 1)
	assert.Equal(t, `{"real":"bytes"}`, string(api.artifactBytes[0]),
		"the bytes come from the package, not from the comparison content")
	assert.NotEmpty(t, result.RemoteState)
}

// An update changes metadata only; the specification directs a PUT for anything
// other than the file itself.
func TestWrite_ArtifactUpdateSendsNoBytes(t *testing.T) {
	api := &fakeAPI{}
	step := stepFor(push.KindArtifact, "scan.json", validArtifact())
	step.Action = push.ActionUpdate

	_, err := emass.New(api, packageFS()).Write(context.Background(), step)
	require.NoError(t, err)
	assert.Empty(t, api.sentArtifacts, "a metadata update is not an upload")
	assert.Len(t, api.updatedArtifacts, 1)
	assert.Empty(t, api.artifactBytes)
}

// A missing file is the adapter's failure to report, not a silent empty upload.
func TestWrite_ArtifactWithNoFileInThePackageFails(t *testing.T) {
	api := &fakeAPI{}
	content := validArtifact()
	content["filename"] = "absent.json"

	_, err := emass.New(api, fstest.MapFS{}).Write(context.Background(),
		stepFor(push.KindArtifact, "absent.json", content))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "absent.json")
	assert.Empty(t, api.sentArtifacts)
}

// A kind with no single-write operation must say so rather than silently
// skipping: every write in a plan has to be accounted for.
func TestWrite_RejectsAKindThatOnlyGoesInABatch(t *testing.T) {
	_, err := emass.New(&fakeAPI{}, packageFS()).Write(context.Background(),
		stepFor(push.KindTestResult, "k", validTestResult()))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "batch")
}

// eMASS's test-result response carries no key, so outcomes are matched by order.
// A response of the wrong length must refuse to attribute anything rather than
// put one entity's failure against another's name in the audit record.
func TestWriteBatch_ShortTestResultResponseRefusesToAttribute(t *testing.T) {
	api := &fakeAPI{dropOutcomes: 1}
	second := validTestResult()
	second["assessmentProcedure"] = "AC-2.1"
	steps := []push.Step{
		stepFor(push.KindTestResult, "AC-1/AC-1.1", validTestResult()),
		stepFor(push.KindTestResult, "AC-2/AC-2.1", second),
	}

	_, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindTestResult, steps)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 outcomes for 2 test results")
	assert.Contains(t, err.Error(), "no key to match them by")
}

// A POA&M response does echo externalUid, so its outcomes are matched by key and
// one eMASS says nothing about is a visible failure rather than a silent gap.
func TestWriteBatch_PoamWithNoReportedOutcomeIsAFailure(t *testing.T) {
	api := &fakeAPI{dropOutcomes: 1}
	steps := []push.Step{stepFor(push.KindPOAM, "RHEL-08-010010", validPoam())}

	outcomes, err := emass.New(api, packageFS()).WriteBatch(context.Background(), push.KindPOAM, steps)
	require.NoError(t, err, "a missing outcome is per-entity, not a request failure")
	require.Len(t, outcomes, 1)
	require.Error(t, outcomes[0].Err)
	assert.Contains(t, outcomes[0].Err.Error(), "no outcome")
}

// The content map is the only thing that survives between Read and Write, so a
// POA&M has to round-trip through it without losing a field. Anything dropped
// here is written to an authorization package as an absence.
func TestWriteBatch_PoamRoundTripsThroughTheContentMap(t *testing.T) {
	active := true
	original := emass.Poam{
		PoamID: 77, DisplayPoamID: 77, ExternalUID: "RHEL-08-010010",
		Status: "Completed", VulnerabilityDescription: "the finding",
		SourceIdentifyingVulnerability: "nessus", PocOrganization: "Example Org",
		Resources: "staff time", ControlAcronym: "AC-1", Severity: "High",
		RawSeverity: "Moderate", ScheduledCompletionDate: 1764547200,
		CompletionDate: 1767139200, Comments: "closed out",
		Milestones: []emass.Milestone{
			{MilestoneID: 5, Description: "patch the host", ScheduledCompletionDate: 1764547200, IsActive: &active},
		},
	}

	// Read and write through the same adapter, which is the shape of a real
	// push: the reconciler reads, then the executor writes what it planned.
	api := &fakeAPI{poams: []emass.Poam{original}}
	adapter := emass.New(api, packageFS()).ForSystem("36")
	entities, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)
	require.Len(t, entities, 1)

	step := push.Step{Entity: entities[0], Action: push.ActionUpdate}
	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.NoError(t, err)

	require.Len(t, api.updatedPoams, 1)
	sent := api.updatedPoams[0]
	assert.Equal(t, original.ExternalUID, sent.ExternalUID)
	assert.Equal(t, original.Status, sent.Status)
	assert.Equal(t, original.VulnerabilityDescription, sent.VulnerabilityDescription)
	assert.Equal(t, original.SourceIdentifyingVulnerability, sent.SourceIdentifyingVulnerability)
	assert.Equal(t, original.PocOrganization, sent.PocOrganization)
	assert.Equal(t, original.Resources, sent.Resources)
	assert.Equal(t, original.ControlAcronym, sent.ControlAcronym)
	assert.Equal(t, original.Severity, sent.Severity)
	assert.Equal(t, original.RawSeverity, sent.RawSeverity)
	assert.Equal(t, original.ScheduledCompletionDate, sent.ScheduledCompletionDate)
	assert.Equal(t, original.CompletionDate, sent.CompletionDate)
	assert.Equal(t, original.Comments, sent.Comments)

	require.Len(t, sent.Milestones, 1, "the milestones must survive the round trip too")
	assert.Equal(t, "patch the host", sent.Milestones[0].Description)
	assert.Equal(t, int64(1764547200), sent.Milestones[0].ScheduledCompletionDate)
}

// A content map that came back through JSON carries float64 where Go built
// int64, and both have to convert — a push that read its receipt from disk takes
// the float path.
func TestWriteBatch_AcceptsNumbersFromJSONAsWellAsGo(t *testing.T) {
	api := &fakeAPI{}
	content := validTestResult()
	content["testDate"] = float64(1764547200) // as json.Unmarshal would give it

	_, err := emass.New(api, packageFS()).WriteBatch(context.Background(),
		push.KindTestResult, []push.Step{stepFor(push.KindTestResult, "k", content)})
	require.NoError(t, err)
	require.Len(t, api.sentTestResults, 1)
	assert.Equal(t, int64(1764547200), api.sentTestResults[0].TestDate)
}

func TestTarget_NameAndSystemBinding(t *testing.T) {
	adapter := emass.New(&fakeAPI{}, packageFS())
	assert.Equal(t, "emass", adapter.Name(), "the name the receipt and `hdf push <target>` use")

	bound := adapter.ForSystem("36")
	assert.NotSame(t, adapter, bound, "binding a system must not mutate the shared adapter")
}

// A creation time eMASS did not report must stay zero, so conflict layer 2 turns
// itself off rather than treating the epoch as a real timestamp.
func TestEmassTarget_AbsentCreatedDateStaysZero(t *testing.T) {
	entities, err := emass.New(&fakeAPI{poams: []emass.Poam{
		{PoamID: 1, ExternalUID: "k", Status: "Ongoing", CreatedDate: 0},
	}}, packageFS()).Read(context.Background(), "36")
	require.NoError(t, err)
	assert.True(t, entities[0].CreatedAt.IsZero(),
		"the epoch is not a creation time; layer 2 must see that none was reported")
}

// Updating a POA&M the adapter never read must fail loudly: eMASS requires ids
// that only a read can supply, and inventing them would address the wrong record.
func TestWriteBatch_PoamUpdateWithoutAReadIsRefused(t *testing.T) {
	step := stepFor(push.KindPOAM, "never-read", validPoam())
	step.Action = push.ActionUpdate

	_, err := emass.New(&fakeAPI{}, packageFS()).WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading the target first")
}

// The fields only an update needs are filled by the write path after pre-flight
// validation, so the guarantee is asserted on the body that actually goes out.
// MilestonesRequiredPut nests additionalProperties:false inside items, so an
// id among them would be rejected by a conforming validator.
func TestWriteBatch_UpdateBodyCarriesWhatOnlyAnUpdateNeeds(t *testing.T) {
	api := &fakeAPI{poams: []emass.Poam{{
		PoamID: 77, DisplayPoamID: 42, ExternalUID: "RHEL-08-010010",
		Milestones: []emass.Milestone{{MilestoneID: 5, Description: "patch the host"}},
	}}}
	adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")
	_, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)

	content := validPoam()
	content["milestones"] = []any{map[string]any{
		"description":             "patch the host",
		"scheduledCompletionDate": int64(1780272000),
	}}
	step := push.Step{
		Entity:   push.Entity{Kind: push.KindPOAM, Key: "RHEL-08-010010", Content: content},
		Action:   push.ActionUpdate,
		RemoteID: "77",
	}

	_, err = adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{step})
	require.NoError(t, err)
	require.Len(t, api.updatedPoams, 1)

	sent := api.updatedPoams[0]
	assert.Equal(t, int64(77), sent.PoamID, "eMASS requires poamId on an update")
	assert.Equal(t, int64(42), sent.DisplayPoamID, "and displayPoamId")

	require.Len(t, sent.Milestones, 1)
	milestone := sent.Milestones[0]
	require.NotNil(t, milestone.IsActive, "isActive is required inside MilestonesRequiredPut's items")
	assert.True(t, *milestone.IsActive)
	assert.Zero(t, milestone.MilestoneID,
		"the PUT body's milestone items allow only description, scheduledCompletionDate and isActive")
}

// A milestone's own date is type-checked too. It was not, so a hand-edited
// "1764547200" passed pre-flight and would have been written as the epoch.
func TestValidate_AMilestoneDateOfTheWrongTypeIsRefused(t *testing.T) {
	content := validPoam()
	content["milestones"] = []any{map[string]any{
		"description":             "patch the host",
		"scheduledCompletionDate": "1780272000",
	}}

	err := emass.ValidateStep(push.Step{
		Entity: push.Entity{Kind: push.KindPOAM, Key: "k", Content: content},
		Action: push.ActionCreate,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "types it as a number")
}

// Execute prefers a BatchWriter whenever the target implements one, so an
// artifact has to be writable through WriteBatch or it is not writable at all.
// Both artifact tests above call Write directly, which is why this one does not.
func TestExecute_ArtifactsAreWritableThroughTheBatchPath(t *testing.T) {
	api := &fakeAPI{}
	files := fstest.MapFS{"scan.json": &fstest.MapFile{Data: []byte(`{"ok":true}`)}}
	adapter := emass.New(api, files).ForSystem("36")

	plan := push.Plan{Steps: []push.Step{{
		Entity: push.Entity{
			Kind: push.KindArtifact, Key: "scan.json", Source: "externalEvidence[0]",
			Content: map[string]any{"filename": "scan.json", "type": "Scan Result", "category": "Evidence"},
		},
		Action: push.ActionCreate,
	}}}

	receipt, err := push.Execute(context.Background(), adapter, "36",
		push.PackageRef{Name: "pkg"}, plan)
	require.NoError(t, err)

	require.Len(t, api.sentArtifacts, 1, "the file must actually reach the API")
	assert.Equal(t, "scan.json", api.sentArtifacts[0].Filename)

	entry := receipt.Lookup(push.KindArtifact, "scan.json")
	require.NotNil(t, entry)
	assert.Equal(t, push.OutcomeCreated, entry.Outcome)
	assert.Equal(t, push.ExitSuccess, push.ExitCode(receipt))
}

// eMASS takes one file per request, so an artifact batch is N requests and a
// failure partway through leaves earlier uploads in eMASS. The receipt is the
// recovery record (ADR-0026 Decision 8) and a re-push reads it, so it must say
// which artifacts actually landed — not fail the whole batch.
func TestExecute_PartialArtifactBatchRecordsWhatActuallyLanded(t *testing.T) {
	refused := errors.New("eMASS refused this upload")
	api := &fakeAPI{rejectKey: map[string]error{"b.json": refused}}
	files := fstest.MapFS{
		"a.json": &fstest.MapFile{Data: []byte(`{"a":1}`)},
		"b.json": &fstest.MapFile{Data: []byte(`{"b":2}`)},
		"c.json": &fstest.MapFile{Data: []byte(`{"c":3}`)},
	}
	adapter := emass.New(api, files).ForSystem("36")

	plan := push.Plan{}
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		plan.Steps = append(plan.Steps, push.Step{
			Entity: push.Entity{
				Kind: push.KindArtifact, Key: name,
				Content: map[string]any{"filename": name, "type": "Scan Result", "category": "Evidence"},
			},
			Action: push.ActionCreate,
		})
	}

	receipt, err := push.Execute(context.Background(), adapter, "36", push.PackageRef{Name: "pkg"}, plan)
	require.Error(t, err, "the push failed overall")
	require.NotNil(t, receipt)

	require.Len(t, api.sentArtifacts, 1, "only the first upload was accepted")
	assert.Equal(t, "a.json", api.sentArtifacts[0].Filename)

	landed := receipt.Lookup(push.KindArtifact, "a.json")
	require.NotNil(t, landed)
	assert.Equal(t, push.OutcomeCreated, landed.Outcome,
		"a.json IS in eMASS; recording it as failed would send a re-push after a record that exists")

	failed := receipt.Lookup(push.KindArtifact, "b.json")
	require.NotNil(t, failed)
	assert.Equal(t, push.OutcomeFailed, failed.Outcome)
	assert.Contains(t, failed.Error, refused.Error(), "its own error, not the batch's")

	untried := receipt.Lookup(push.KindArtifact, "c.json")
	require.NotNil(t, untried)
	assert.Equal(t, push.OutcomePlanned, untried.Outcome,
		"never attempted, so neither written nor failed")
	assert.Empty(t, untried.Error, "it has no error of its own to report")

	assert.True(t, receipt.Partial())
	assert.Equal(t, push.ExitPartial, push.ExitCode(receipt),
		"Decision 6: a partial push is 3, distinguishable from total failure")
}

// isTemplate is in ArtifactsRequestPutBody.required, and it is guaranteed by the
// struct tag rather than by the comparison content — so the guarantee is
// asserted on the body that actually goes out.
func TestWrite_ArtifactUpdateBodyCarriesIsTemplate(t *testing.T) {
	api := &fakeAPI{}
	adapter := emass.New(api, fstest.MapFS{})

	step := push.Step{
		Entity: push.Entity{
			Kind: push.KindArtifact, Key: "scan.json",
			Content: map[string]any{"filename": "scan.json", "type": "Scan Result", "category": "Evidence"},
		},
		Action: push.ActionUpdate,
	}
	_, err := adapter.Write(context.Background(), step)
	require.NoError(t, err)

	require.Len(t, api.updatedArtifacts, 1)
	raw, err := json.Marshal(api.updatedArtifacts[0])
	require.NoError(t, err)
	assert.Contains(t, string(raw), `"isTemplate"`,
		"eMASS requires it on an update, so it must be present even when false")
}

// When the request itself fails, every entity in it is recorded with THAT error.
// The receipt is what an operator reads to recover, so "the target reported no
// outcome for this entity" would misdescribe a request that never got a reply.
func TestExecute_AWholeRequestFailureRecordsTheRequestsOwnError(t *testing.T) {
	refused := errors.New("eMASS returned 503")
	api := &fakeAPI{writeErr: refused}
	adapter := emass.New(api, fstest.MapFS{}).ForSystem("36")

	plan := push.Plan{Steps: []push.Step{{
		Entity: push.Entity{Kind: push.KindTestResult, Key: "AC-1/AC-1.1", Content: validTestResult()},
		Action: push.ActionCreate,
	}}}

	receipt, err := push.Execute(context.Background(), adapter, "36", push.PackageRef{Name: "pkg"}, plan)
	require.Error(t, err)

	entry := receipt.Lookup(push.KindTestResult, "AC-1/AC-1.1")
	require.NotNil(t, entry)
	assert.Equal(t, push.OutcomeFailed, entry.Outcome)
	assert.Contains(t, entry.Error, "503", "the request's own error")
	assert.NotContains(t, entry.Error, "reported no outcome",
		"that message is for a reply that omitted an entity, not for a failed request")
	assert.Equal(t, push.ExitFailure, push.ExitCode(receipt), "nothing written, so total failure")
}

// A create eMASS accepted stays reported even when the update leg then fails:
// discarding it records a write that happened as a failure, so a re-push would
// duplicate the POA&M and the receipt would say nothing landed.
func TestWriteBatch_PoamCreatesSurviveAnUpdateFailure(t *testing.T) {
	api := &fakeAPI{
		poams:     []emass.Poam{{PoamID: 77, DisplayPoamID: 42, ExternalUID: "RHEL-08-010020", Status: "Ongoing"}},
		updateErr: errors.New("eMASS refused the update request"),
	}
	adapter := emass.New(api, packageFS())
	_, err := adapter.Read(context.Background(), "36")
	require.NoError(t, err)

	create := stepFor(push.KindPOAM, "RHEL-08-010010", validPoam())
	updateContent := validPoam()
	updateContent["externalUid"] = "RHEL-08-010020"
	update := stepFor(push.KindPOAM, "RHEL-08-010020", updateContent)
	update.Action = push.ActionUpdate

	outcomes, err := adapter.WriteBatch(context.Background(), push.KindPOAM, []push.Step{create, update})

	require.Error(t, err)
	byKey := map[string]push.BatchOutcome{}
	for _, o := range outcomes {
		byKey[o.Key] = o
	}
	created, reported := byKey[create.Entity.Key]
	require.True(t, reported, "the accepted create must still be reported, got %#v", outcomes)
	require.NoError(t, created.Err)
	assert.Equal(t, "900", created.Result.RemoteID, "and must carry the id eMASS assigned")

	// The update's request went out and errored, so it is a failure rather than
	// planned: a request that errors may still have applied part of itself.
	failed, reported := byKey[update.Entity.Key]
	require.True(t, reported)
	assert.Error(t, failed.Err)
	assert.False(t, failed.NotAttempted, "it was attempted")
}
