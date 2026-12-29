package gitlabreport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issues(t *testing.T, doc any, opts Options) []map[string]any {
	t.Helper()
	out, err := ExportCodeQuality(marshal(t, doc), testConverter, opts)
	require.NoError(t, err)
	var list []map[string]any
	require.NoError(t, json.Unmarshal(out, &list))
	return list
}

func fingerprintOf(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func failedWith(msgs ...string) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) {
		r.Results = nil
		for _, m := range msgs {
			r.Results = append(r.Results, hdf.RequirementResult{Status: hdf.Failed, CodeDesc: m, Message: ptr(m), StartTime: testhdf.DefaultStartTime})
		}
	}
}

// carriedAt puts one sarif-results location per failed result.
func carriedAt(locs ...map[string]any) testhdf.ReqOption {
	return func(r *hdf.EvaluatedRequirement) {
		tags := make([]any, 0, len(locs))
		for _, l := range locs {
			tags = append(tags, map[string]any{"location": l})
		}
		r.Tags["sarif-results"] = tags
	}
}

func TestCodeQuality_StableFingerprint(t *testing.T) {
	doc := testhdf.Results(failed("R", failedWith("buffer overflow")))
	first, second := issues(t, doc, Options{}), issues(t, doc, Options{})
	require.Len(t, first, 1)
	assert.Equal(t, fingerprintOf("test", "R", "src/app.py", "buffer overflow", "0"), first[0]["fingerprint"])
	assert.Equal(t, first[0]["fingerprint"], second[0]["fingerprint"])

	changed := issues(t, testhdf.Results(failed("R", failedWith("buffer overrun"))), Options{})
	assert.NotEqual(t, first[0]["fingerprint"], changed[0]["fingerprint"], "changing only the message changes the fingerprint")
}

func TestCodeQuality_FieldsFromTheRequirement(t *testing.T) {
	got := issues(t, testhdf.Results(failed("RULE-1", testhdf.Title("Unchecked buffer"), failedWith("strcpy into a fixed buffer"),
		carriedAt(map[string]any{"ref": "src/copy.c", "region": map[string]any{"startLine": 12, "endLine": 14}}))), Options{})
	assert.Equal(t, []map[string]any{{
		"description": "strcpy into a fixed buffer",
		"check_name":  "RULE-1",
		"fingerprint": fingerprintOf("test", "RULE-1", "src/copy.c", "strcpy into a fixed buffer", "0"),
		"severity":    "info",
		"location":    map[string]any{"path": "src/copy.c", "lines": map[string]any{"begin": float64(12), "end": float64(14)}},
	}}, got)
}

func TestCodeQuality_DescriptionFallsBackToTitleThenId(t *testing.T) {
	titled := issues(t, testhdf.Results(failed("R", testhdf.Title("Hard-coded password"))), Options{})
	assert.Equal(t, "Hard-coded password", titled[0]["description"])
	bare := issues(t, testhdf.Results(failed("R")), Options{})
	assert.Equal(t, "R", bare[0]["description"])
	assert.NotContains(t, bare[0]["location"].(map[string]any)["lines"], "end", "no carried endLine, no end")
}

func TestCodeQuality_OneIssuePerPlaceAndMessage(t *testing.T) {
	r := failed("R", failedWith("a", "a", "b", "a"),
		carriedAt(map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 1}},
			map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 1}},
			map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 1}},
			map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 2}}))
	got := issues(t, testhdf.Results(r), Options{})
	var keys []string
	for _, i := range got {
		keys = append(keys, i["description"].(string)+"@"+strings.TrimSuffix(strings.TrimPrefix(
			string(mustJSON(t, i["location"].(map[string]any)["lines"])), `{"begin":`), "}"))
	}
	assert.Equal(t, []string{"a@1", "b@1", "a@2"}, keys, "a repeat of the same fingerprint is written once")
}

// ADR-0027 §8: repeats in one file stay distinct, numbered in document order.
func TestCodeQuality_RepeatsInOneFileStayDistinct(t *testing.T) {
	r := failed("R", failedWith("a", "a"),
		carriedAt(map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 3, "endLine": 4}},
			map[string]any{"ref": "x.go", "region": map[string]any{"startLine": 7}}))
	got := issues(t, testhdf.Results(r), Options{})
	require.Len(t, got, 2)
	assert.Equal(t, fingerprintOf("test", "R", "x.go", "a", "0"), got[0]["fingerprint"])
	assert.Equal(t, fingerprintOf("test", "R", "x.go", "a", "1"), got[1]["fingerprint"])
}

// The line is left out, so moving code does not make an issue look fixed and new.
func TestCodeQuality_MovingCodeKeepsTheFingerprint(t *testing.T) {
	before := issues(t, testhdf.Results(failed("R", failedWith("a"), at("x.go", 5))), Options{})
	after := issues(t, testhdf.Results(failed("R", failedWith("a"), at("x.go", 9))), Options{})
	require.Len(t, before, 1)
	require.Len(t, after, 1)
	assert.Equal(t, before[0]["fingerprint"], after[0]["fingerprint"])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestCodeQuality_OnlyEffectivelyFailed(t *testing.T) {
	waived := failed("WAIVED", func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.OverrideTypeWaiver, Status: ptr(hdf.Passed), Reason: "accepted",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC),
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	})
	notReviewed := testhdf.Req("NR", at("a.py", 1))
	got := issues(t, testhdf.Results(failed("R"), waived, notReviewed), Options{})
	require.Len(t, got, 1)
	assert.Equal(t, "R", got[0]["check_name"])
}

func TestCodeQuality_SkipsNoFileAndNoLineWithOneWarning(t *testing.T) {
	logs := captureLog(t)
	noFile := failed("NOFILE", func(r *hdf.EvaluatedRequirement) { r.SourceLocation = nil })
	noLine := failed("NOLINE", func(r *hdf.EvaluatedRequirement) { r.SourceLocation = &hdf.SourceLocation{Ref: ptr("pom.xml")} })
	got := issues(t, testhdf.Results(failed("R"), noFile, noLine), Options{})
	require.Len(t, got, 1)
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with no file, 1 with no line\n", logs.String())
}

// ADR-0027 §2: Code Quality writes each ref in the shared table exactly as
// SAST does, and its fingerprint hashes the written path.
func TestCodeQuality_RepoPathCases(t *testing.T) {
	for _, c := range repoPathCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			doc := testhdf.Results(failed("R", at(c.Ref, 5)))
			built, err := BuildCodeQuality(marshal(t, doc), testConverter, Options{ProjectRoot: c.Root})
			require.NoError(t, err)
			if c.Reason != "" {
				assert.Empty(t, built.Issues)
				assert.Equal(t, map[string]int{c.Reason: 1}, built.Skipped)
				return
			}
			require.Len(t, built.Issues, 1)
			issue := built.Issues[0].(map[string]interface{})
			assert.Equal(t, c.File, issue["location"].(map[string]interface{})["path"])
			assert.Equal(t, fingerprintOf(doc.Baselines[0].Name, "R", c.File, "R", "0"), issue["fingerprint"])
			assert.Empty(t, built.Skipped)
			assert.Equal(t, map[bool]int{true: 1, false: 0}[c.Moved], built.Rerooted)
		})
	}
}

// HDF admits an empty requirement id; its issues are skipped, not the report.
func TestCodeQuality_EmptyRequirementIDIsSkippedAndCounted(t *testing.T) {
	logs := captureLog(t)
	got := issues(t, testhdf.Results(failed("", at("src/a.go", 1)), failed("KEEP", at("src/b.go", 2))), Options{})
	require.Len(t, got, 1)
	assert.Equal(t, "src/b.go", got[0]["location"].(map[string]any)["path"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 1 failed finding(s) not written: 1 with no requirement id\n", logs.String())
}

func TestCodeQuality_NotAFileIsSkippedAndARerootIsNamed(t *testing.T) {
	logs := captureLog(t)
	doc := testhdf.Results(
		failed("URL", at("https://example.com/login", 1)),
		failed("ARN", at("arn:aws:config:us-east-1:123456789012:config-rule/config-rule-7hytm9", 1)),
		failed("ABS", at("/home/runner/work/x/src/a.py", 2)),
	)
	got := issues(t, doc, Options{})
	require.Len(t, got, 1)
	assert.Equal(t, "home/runner/work/x/src/a.py", got[0]["location"].(map[string]any)["path"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 2 with a location that is not a file\n"+
		"WARNING: hdf-to-gitlab-test: 1 finding(s) not under the project root, written as repo-relative: no project root was given\n", logs.String())
}

func TestCodeQuality_ScoutSuiteLocationsAreNotFiles(t *testing.T) {
	doc := testhdf.Results(failed("TRAIL", at("cloudtrail.regions.id.trails.id", 1)))
	doc.Generator = &hdf.Generator{Name: "scoutsuite-to-hdf", Version: "1.0.0"}
	assert.Empty(t, issuesEmpty(t, doc, Options{}))
}

func TestCodeQuality_NewlineJoinedPathsAreOneIssueEach(t *testing.T) {
	got := issues(t, testhdf.Results(failed("R", at("BlabController.java\nIgnoreCommand.java\nIgnoreCommand.java", 9))), Options{})
	require.Len(t, got, 2)
	assert.Equal(t, "BlabController.java", got[0]["location"].(map[string]any)["path"])
	assert.Equal(t, "IgnoreCommand.java", got[1]["location"].(map[string]any)["path"])
}

func TestCodeQuality_SeverityIsTheADRLadderOneStepDown(t *testing.T) {
	farFuture := time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
	reScored := func(r *hdf.EvaluatedRequirement) {
		r.StatusOverrides = []hdf.StatusOverride{{
			Type: hdf.RiskAdjustment, Impact: &hdf.ImpactOverride{Value: 0.95}, Reason: "re-scored",
			AppliedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: farFuture,
			AppliedBy: hdf.Identity{Type: hdf.Simple, Identifier: "test"},
		}}
	}
	origin := `{"id":"abc","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`
	cases := []struct {
		name string
		opts []testhdf.ReqOption
		want string
	}{
		{"impact override in force wins", []testhdf.ReqOption{testhdf.Impact(0.3), reScored}, "blocker"},
		{"GitLab-origin severity next", []testhdf.ReqOption{testhdf.Impact(0.9), record(origin)}, "minor"},
		{"structured severity next", []testhdf.ReqOption{testhdf.Impact(0.3), testhdf.Severity("high")}, "critical"},
		{"unrated marker is info", []testhdf.ReqOption{testhdf.Impact(0.5), testhdf.Tag("severity_rating", "unrated")}, "info"},
		{"impact 1 is blocker", []testhdf.ReqOption{testhdf.Impact(1)}, "blocker"},
		{"impact 0.9 is blocker", []testhdf.ReqOption{testhdf.Impact(0.9)}, "blocker"},
		{"impact 0.8999 is critical", []testhdf.ReqOption{testhdf.Impact(0.8999)}, "critical"},
		{"impact 0.7 is critical", []testhdf.ReqOption{testhdf.Impact(0.7)}, "critical"},
		{"impact 0.6999 is major", []testhdf.ReqOption{testhdf.Impact(0.6999)}, "major"},
		{"impact 0.4 is major", []testhdf.ReqOption{testhdf.Impact(0.4)}, "major"},
		{"impact 0.3999 is minor", []testhdf.ReqOption{testhdf.Impact(0.3999)}, "minor"},
		{"impact 0.0001 is minor", []testhdf.ReqOption{testhdf.Impact(0.0001)}, "minor"},
		{"impact 0 is info", []testhdf.ReqOption{testhdf.Impact(0)}, "info"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := issues(t, fromGitLab(SAST, failed("R", c.opts...)), Options{})
			require.Len(t, got, 1)
			assert.Equal(t, c.want, got[0]["severity"])
		})
	}
}

func TestCodeQuality_SeverityFromAGitLabOriginRecordOnly(t *testing.T) {
	origin := `{"id":"abc","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"a.py"}}`
	dependency := `{"id":"abc","severity":"Low","identifiers":[{"type":"x","name":"x","value":"x"}],"location":{"file":"go.sum","dependency":{"package":{"name":"p"},"version":"1"}}}`
	cases := []struct {
		name string
		doc  hdf.HDFResults
		want string
	}{
		{"a record from any GitLab security report", fromGitLab(DependencyScanning, failed("R", testhdf.Impact(0.9), record(dependency))), "minor"},
		{"a record with no GitLab scan is not GitLab-origin", testhdf.Results(failed("R", testhdf.Impact(0.9), record(origin))), "blocker"},
		{"the record left in code is not read", fromGitLab(SAST, failed("R", testhdf.Impact(0.9), testhdf.Code(origin))), "blocker"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := issues(t, c.doc, Options{})
			require.Len(t, got, 1)
			assert.Equal(t, c.want, got[0]["severity"])
		})
	}
}

func TestCodeQuality_BaselineOption(t *testing.T) {
	doc := testhdf.Doc(testhdf.Baseline("site-a", failed("A")), testhdf.Baseline("site-b", failed("B")))
	assert.Len(t, issues(t, doc, Options{}), 2)
	one := issues(t, doc, Options{Baseline: "site-b"})
	require.Len(t, one, 1)
	assert.Equal(t, fingerprintOf("site-b", "B", "src/app.py", "B", "0"), one[0]["fingerprint"])

	_, err := ExportCodeQuality(marshal(t, doc), testConverter, Options{Baseline: "site-c"})
	assert.EqualError(t, err, `hdf-to-gitlab-test: no baseline named "site-c"; the document has: site-a, site-b`)
}

func TestCodeQuality_HasNoSchemaVersions(t *testing.T) {
	_, err := ExportCodeQuality(marshal(t, testhdf.Results(failed("R"))), testConverter, Options{Version: "15.0.7"})
	assert.EqualError(t, err, `hdf-to-gitlab-test: GitLab Code Quality has no schema versions; drop "@15.0.7"`)
}

func TestCodeQuality_EmptyReportIsAnEmptyArray(t *testing.T) {
	out, err := ExportCodeQuality(marshal(t, testhdf.Results(testhdf.Req("NR"))), testConverter, Options{})
	require.NoError(t, err)
	assert.Equal(t, "[]\n", string(out))
}

func TestCodeQuality_EncodedAsSortedIndentedJSON(t *testing.T) {
	out, err := ExportCodeQuality(marshal(t, testhdf.Results(failed("R"))), testConverter, Options{})
	require.NoError(t, err)
	assert.Equal(t, `[
  {
    "check_name": "R",
    "description": "R",
    "fingerprint": "`+fingerprintOf("test", "R", "src/app.py", "R", "0")+`",
    "location": {
      "lines": {
        "begin": 1
      },
      "path": "src/app.py"
    },
    "severity": "info"
  }
]
`, string(out))
}

func TestCodeQuality_RejectsInvalidInput(t *testing.T) {
	_, err := ExportCodeQuality([]byte(`{"baselines":"x"}`), testConverter, Options{})
	assert.Error(t, err)
}

func validIssue() map[string]any {
	return map[string]any{
		"description": "d", "check_name": "c", "fingerprint": "f", "severity": "major",
		"location": map[string]any{"path": "a.py", "lines": map[string]any{"begin": float64(3)}},
	}
}

func TestCheckCodeQuality_DocumentedFieldTable(t *testing.T) {
	require.NoError(t, CheckCodeQuality([]any{validIssue()}))
	require.NoError(t, CheckCodeQuality([]any{}))
	withEnd := validIssue()
	withEnd["location"].(map[string]any)["lines"].(map[string]any)["end"] = float64(5)
	require.NoError(t, CheckCodeQuality([]any{withEnd}))

	cases := map[string]func(map[string]any) any{
		"issue 0 is not an object":                                                      func(map[string]any) any { return "x" },
		"issue 0: description must be a non-empty string":                               func(i map[string]any) any { i["description"] = ""; return i },
		"issue 0: check_name must be a non-empty string":                                func(i map[string]any) any { delete(i, "check_name"); return i },
		"issue 0: fingerprint must be a non-empty string":                               func(i map[string]any) any { i["fingerprint"] = float64(1); return i },
		`issue 0: severity "Major" is not one of info, minor, major, critical, blocker`: func(i map[string]any) any { i["severity"] = "Major"; return i },
		"issue 0: location must be an object":                                           func(i map[string]any) any { i["location"] = "a.py"; return i },
		"issue 0: location.path must be a non-empty string": func(i map[string]any) any {
			delete(i["location"].(map[string]any), "path")
			return i
		},
		`issue 0: location.path "./a.py" must not start with ./`: func(i map[string]any) any {
			i["location"].(map[string]any)["path"] = "./a.py"
			return i
		},
		"issue 0: location.lines must be an object": func(i map[string]any) any {
			delete(i["location"].(map[string]any), "lines")
			return i
		},
		"issue 0: location.lines.begin must be an integer": func(i map[string]any) any {
			i["location"].(map[string]any)["lines"] = map[string]any{"begin": 1.5}
			return i
		},
		"issue 0: location.lines.end must be an integer": func(i map[string]any) any {
			i["location"].(map[string]any)["lines"] = map[string]any{"begin": float64(1), "end": "2"}
			return i
		},
	}
	for want, mutate := range cases {
		err := CheckCodeQuality([]any{mutate(validIssue())})
		assert.EqualError(t, err, want)
	}
}

func atLines(start, end any) testhdf.ReqOption {
	region := map[string]any{"startLine": start}
	if end != nil {
		region["endLine"] = end
	}
	return carriedAt(map[string]any{"ref": "a.go", "region": region})
}

// A line is a whole number from 1 to 2^53-1, which Go and JavaScript both hold
// exactly; anything else is no line, so the two languages cannot disagree.
func TestCodeQuality_LineIsAWholeNumberBothLanguagesHold(t *testing.T) {
	for _, start := range []any{1.5, 0, -3, 9007199254740992.0, 1e21, math.Pow(2, 63)} {
		logs := captureLog(t)
		assert.Empty(t, issuesEmpty(t, testhdf.Results(failed("R", atLines(start, nil))), Options{}), start)
		assert.Contains(t, logs.String(), "1 with no line", start)
	}
	got := issues(t, testhdf.Results(failed("R", atLines(9007199254740991.0, nil))), Options{})
	require.Len(t, got, 1)
	assert.Equal(t, map[string]any{"begin": 9007199254740991.0}, got[0]["location"].(map[string]any)["lines"])
}

func TestCodeQuality_EndLineOnlyWhenWhole(t *testing.T) {
	for _, end := range []any{4.5, 0, 9007199254740992.0} {
		got := issues(t, testhdf.Results(failed("R", atLines(3.0, end))), Options{})
		require.Len(t, got, 1, end)
		assert.Equal(t, map[string]any{"begin": 3.0}, got[0]["location"].(map[string]any)["lines"], end)
	}
}

// ADR-0027 Decision 2 with no flags: every override that clears a failure, a
// false positive included, omits it and is counted in the warning.
func TestCodeQuality_ClearedRequirementsAreOmittedAndCounted(t *testing.T) {
	logs := captureLog(t)
	doc := testhdf.Results(
		overridden("FP", hdf.FalsePositive, ptr(hdf.NotApplicable), "the input is a constant"),
		overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted"),
		overridden("POAM", hdf.Poam, ptr(hdf.Failed), "fix scheduled"),
	)
	got := issues(t, doc, Options{})
	require.Len(t, got, 1)
	assert.Equal(t, "POAM", got[0]["check_name"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed finding(s) not written: 1 with a falsePositive in force, 1 with a waiver in force\n", logs.String())
}

// A cleared requirement is counted as SAST counts it: skip reasons first, then
// the override, once per distinct place written.
func TestCodeQuality_ClearedCountedOncePerDistinctPlace(t *testing.T) {
	line := func(n int) map[string]any {
		return map[string]any{"ref": "x.go", "region": map[string]any{"startLine": n}}
	}
	inForce := clearedReason(string(hdf.OverrideTypeWaiver))
	cases := map[string]struct {
		opts []testhdf.ReqOption
		want map[string]int
	}{
		"two distinct places": {[]testhdf.ReqOption{failedWith("a", "a"), carriedAt(line(1), line(2))}, map[string]int{inForce: 2}},
		"an exact repeat":     {[]testhdf.ReqOption{at("x.go\nx.go", 1)}, map[string]int{inForce: 1}},
		"no file": {[]testhdf.ReqOption{func(r *hdf.EvaluatedRequirement) { r.SourceLocation = nil }},
			map[string]int{SkipNoFile: 1}},
	}
	for name, c := range cases {
		r := overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")
		for _, opt := range c.opts {
			opt(&r)
		}
		report, err := BuildCodeQuality(marshal(t, testhdf.Results(r)), testConverter, Options{})
		require.NoError(t, err, name)
		assert.Empty(t, report.Issues, name)
		assert.Equal(t, c.want, report.Skipped, name)
	}
}

func TestCodeQuality_EachResultsOwnSourceLocationIsAnIssue(t *testing.T) {
	r := failed("R", at("src/a.ts", 7), failedWith("m1", "m2", "m3"),
		ownAt(srcAt("src/a.ts", 7), srcAt("src/b.ts", 9), srcAt("src/c.ts", 11)))
	got := issues(t, testhdf.Results(r), Options{})
	require.Len(t, got, 3)
	for i, want := range []string{"src/a.ts", "src/b.ts", "src/c.ts"} {
		assert.Equal(t, want, got[i]["location"].(map[string]any)["path"])
		assert.Equal(t, "m"+string(rune('1'+i)), got[i]["description"])
	}
}

func TestCodeQuality_ResultsWithoutTheirOwnShareTheRequirementsOnce(t *testing.T) {
	logs := captureLog(t)
	got := issues(t, testhdf.Results(failed("R", at("src/a.ts", 7), failedWith("m1", "m2", "m3"))), Options{})
	require.Len(t, got, 1, "not three issues at the first place")
	assert.Equal(t, "m1", got[0]["description"])
	assert.Equal(t, "WARNING: hdf-to-gitlab-test: 2 failed result(s) carry no location of their own"+
		" and were not written again at their requirement's location\n", logs.String())

	waived := overridden("WAIVED", hdf.OverrideTypeWaiver, ptr(hdf.Passed), "accepted")
	failedWith("m1", "m2")(&waived)
	report, err := BuildCodeQuality(marshal(t, testhdf.Results(waived)), testConverter, Options{})
	require.NoError(t, err)
	assert.Zero(t, report.Unlocated, "an omitted requirement's results are not counted twice")

	noID, err := BuildCodeQuality(marshal(t, testhdf.Results(failed("", at("src/a.ts", 7), failedWith("m1", "m2", "m3")))), testConverter, Options{})
	require.NoError(t, err)
	assert.Equal(t, map[string]int{SkipNoID: 1}, noID.Skipped)
	assert.Zero(t, noID.Unlocated, "nothing is written for an empty id, so nothing is written again")
}

// A result with its own file but no line is skipped, never pinned to line 1.
func TestCodeQuality_AResultsOwnLocationWithNoLineIsSkipped(t *testing.T) {
	r := failed("R", at("src/a.ts", 7), failedWith("m1", "m2"),
		ownAt(srcAt("src/a.ts", 7), &hdf.SourceLocation{Ref: ptr("src/b.ts")}))
	report, err := BuildCodeQuality(marshal(t, testhdf.Results(r)), testConverter, Options{})
	require.NoError(t, err)
	assert.Len(t, report.Issues, 1)
	assert.Equal(t, map[string]int{SkipNoLine: 1}, report.Skipped)
	assert.Zero(t, report.Unlocated)
}
