package hdftohtml

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// amended.json is the real merge-grype scan with the threshold smoke amendments
// applied by `hdf amend apply`: schema-confirmed, not real
// (fixtures/provenance.txt). The expected counts are
// the ones `hdf list` and `hdf query --disposition` report for the same document.
func amendedInput(t *testing.T) []byte {
	t.Helper()
	input, err := os.ReadFile(fixturePath("input", "amended.json"))
	require.NoError(t, err)
	return input
}

func renderAmended(t *testing.T, reportType ReportType) string {
	t.Helper()
	out, err := ConvertHDFToHTMLWithOptions(amendedInput(t), Options{ReportType: reportType})
	require.NoError(t, err)
	return string(out)
}

func wantNeutralStat(n, label string) string {
	return `<li class="stat stat-neutral"><span class="num">` + n + `</span><span class="lbl">` + label + "</span></li>"
}

func TestStatusPanel_ShowsAmendmentCard(t *testing.T) {
	for _, reportType := range reportTypes {
		t.Run(string(reportType), func(t *testing.T) {
			out := renderAmended(t, reportType)
			panel := strings.Join([]string{
				`<div class="panel amendments">`,
				`<h3>Amendments</h3>`,
				`<p class="lead">8 of 26 requirements have an amendment in force, each counted below by its most recent one.</p>`,
				`<ul class="stats">`,
				wantNeutralStat("1", "Attestation"),
				wantNeutralStat("2", "False positive"),
				wantNeutralStat("2", "Inherited"),
				wantNeutralStat("2", "POA&amp;M"),
				wantNeutralStat("1", "Waiver"),
				wantNeutralStat("0", "Expired, not applied"),
				wantNeutralStat("0", "Expiring within 30 days"),
				closeList,
				closeDiv,
			}, "\n")
			assert.Contains(t, out, panel)
		})
	}
}

// Each status says how many of its requirements an amendment put there, which is
// what explains a Passed count beside "0 individual checks passed".
func TestStatusPanel_BreaksStatusesDownByAmendment(t *testing.T) {
	out := renderAmended(t, Executive)
	for _, want := range []string{
		`<span class="lbl">Passed</span><span class="sub">0 individual checks passed</span>` +
			`<span class="sub">1 by attestation, 2 by inherited, 1 by waiver</span></li>`,
		`<span class="lbl">Failed</span><span class="sub">0 individual checks passed, 6 failed out of 26 total checks</span>` +
			`<span class="sub">2 by POA&amp;M</span></li>`,
		`<span class="lbl">Not Applicable</span><span class="sub">2 by false positive</span></li>`,
		`<span class="lbl">Not Reviewed</span></li>`,
	} {
		assert.Contains(t, out, want)
	}
}

func TestStatusPanel_ShowsRawCompliance(t *testing.T) {
	out := renderAmended(t, Executive)
	assert.Contains(t, out, `<span class="pct">16.67%</span>`)
	assert.Contains(t, out, `<p class="level">Low compliance</p>`+"\n"+
		`<p class="raw">Raw, without amendments: 0.00%</p>`)
}

// The status table ends at raw compliance; the amendment types get their own table
// below it, so neither is wider than a desktop page.
func TestStatusByBaseline_AmendmentsInTheirOwnTable(t *testing.T) {
	out := renderAmended(t, Executive)
	assert.Contains(t, out, `<th scope="col">Total</th><th scope="col">Compliance</th><th scope="col">Raw compliance</th></tr></thead>`)
	// passed, failed, notReviewed, notApplicable, error, total, compliance, raw
	cells := []string{"4", "6", "14", "2", "0", "26", "16.67%", "0.00%"}
	assert.Contains(t, out, wantSummaryRow("tensorflow/tensorflow:latest", cells...))
	assert.Contains(t, out, wantSummaryRow("All baselines", cells...))

	table := amendmentsByBaselineTable(t, out)
	assert.Contains(t, table, `<thead><tr><th scope="col">Baseline</th><th scope="col">Attestation</th><th scope="col">False positive</th>`+
		`<th scope="col">Inherited</th><th scope="col">POA&amp;M</th><th scope="col">Waiver</th></tr></thead>`)
	types := []string{"1", "2", "2", "2", "1"}
	assert.Contains(t, table, wantSummaryRow("tensorflow/tensorflow:latest", types...))
	assert.Contains(t, table, wantSummaryRow("All baselines", types...))
	assert.Contains(t, out, `<summary><h3>Amendments by baseline</h3><span class="count">1</span></summary>`)
}

// amendmentsByBaselineTable is the Amendments-by-baseline table alone.
func amendmentsByBaselineTable(t *testing.T, html string) string {
	t.Helper()
	const open = `<table class="summary" aria-label="Amendments by baseline">`
	start := strings.Index(html, open)
	require.GreaterOrEqual(t, start, 0, "the report has an Amendments-by-baseline table")
	end := strings.Index(html[start:], "</table>")
	require.Positive(t, end)
	return html[start : start+end]
}

// An amended requirement leads with its effective status and states the raw one
// beside it, so the detail agrees with the summary that counted it.
func TestRequirement_LeadsWithEffectiveStatusAndShowsRaw(t *testing.T) {
	out := renderAmended(t, Manager)
	assert.Contains(t, out, `<summary><span class="state">`+badge("passed", "Passed")+
		`<span class="amended">by waiver · raw: Failed</span></span><span class="req-id">Grype/CVE-2019-1010204</span>`)
	assert.Contains(t, out, `<summary><span class="state">`+badge("not-applicable", "Not Applicable")+
		`<span class="amended">by false positive · raw: Failed</span></span><span class="req-id">Grype/CVE-2024-4032</span>`)
	// The contested requirement: a POA&M applied after its waiver governs it.
	assert.Contains(t, out, `<summary><span class="state">`+badge("failed", "Failed")+
		`<span class="amended">by POA&amp;M · raw: Failed</span></span><span class="req-id">Grype/CVE-2020-13844</span>`)
	// An unamended requirement keeps the plain badge.
	assert.Contains(t, out, "<summary>"+badge("failed", "Failed")+`<span class="req-id">`)
}

func poamOnly(t *testing.T) hdf.EvaluatedRequirement {
	t.Helper()
	req := testhdf.Req("V-2", testhdf.Title("Planned fix"), testhdf.Impact(0.7), testhdf.Status(hdf.Failed))
	req.Poams = []hdf.PoamElement{{
		Type:        hdf.POAMTypeRemediation,
		Explanation: "Upgrade scheduled",
		AppliedBy:   hdf.Identity{Type: hdf.Email, Identifier: "issm@example.gov"},
		AppliedAt:   mustTime(t, "2019-06-01T00:00:00Z"),
		ExpiresAt:   mustTime(t, farFuture),
	}}
	return req
}

// The Disposition row is the one every exporter writes: poams[] are listed apart,
// not named there, and with no overrides the stored field is the only evidence.
// The status credit and the Amended filter still see the POA&M.
func TestRequirement_DispositionFollowsTheExporters(t *testing.T) {
	stale := hdf.FalsePositive
	unbacked := testhdf.Req("V-3", testhdf.Impact(0.5), testhdf.Status(hdf.Failed))
	unbacked.Disposition = &stale
	doc := testhdf.Results(poamOnly(t), unbacked)
	ts := testhdf.DefaultStartTime
	doc.Timestamp = &ts

	out := renderDoc(t, doc, Manager)
	assert.NotContains(t, out, detail("Disposition", "poam"))
	assert.Contains(t, out, detail("Disposition", "falsePositive"))
	assert.Contains(t, out, `<span class="amended">by POA&amp;M · raw: Failed</span>`)
	assert.Equal(t, 1, strings.Count(out, `data-amended="poam"`))
	assert.Equal(t, 1, strings.Count(out, "data-amended="), "the stored field alone amends nothing")
	assert.Contains(t, out, `<p class="lead">1 of 2 requirements have an amendment in force, each counted below by its most recent one.</p>`)
}

// The lifecycle counts are judged at the assessment time, so they are fixed for a
// given document: assessed 2020-01-01, one waiver lapses 2020-01-15 and is
// expiring, another lapsed 2019-12-31 and is not applied.
func TestStatusPanel_CountsExpiringAndExpired(t *testing.T) {
	expiring := waived(t, "2020-01-15T00:00:00Z").Baselines[0].Requirements[0]
	lapsed := waived(t, "2019-12-31T00:00:00Z").Baselines[0].Requirements[0]
	lapsed.ID = "V-9"
	doc := testhdf.Results(expiring, lapsed)
	ts := testhdf.DefaultStartTime
	doc.Timestamp = &ts

	out := renderDoc(t, doc, Executive)
	assert.Contains(t, out, wantNeutralStat("1", "Waiver")+"\n"+wantNeutralStat("1", "Expired, not applied")+"\n"+
		wantNeutralStat("1", "Expiring within 30 days"))
	assert.Contains(t, out, `<p class="lead">1 of 2 requirements have an amendment in force, each counted below by its most recent one.</p>`)
}

func TestStatusPanel_NoAmendments(t *testing.T) {
	out := renderDoc(t, testhdf.Results(testhdf.Req("V-1", testhdf.Impact(0.5), testhdf.Status(hdf.Failed))), Executive)
	assert.Contains(t, out, `<h3>Amendments</h3>`+"\n"+`<p class="empty">No requirement has an amendment in force.</p>`+"\n"+
		`<ul class="stats">`+"\n"+wantNeutralStat("0", "Expired, not applied")+"\n"+wantNeutralStat("0", "Expiring within 30 days"))
	assert.NotContains(t, out, `<span class="amended">`)
	assert.Contains(t, out, `<th scope="col">Total</th><th scope="col">Compliance</th><th scope="col">Raw compliance</th></tr></thead>`)
	assert.NotContains(t, out, "Amendments by baseline", "nothing to break down, so no table")
}

// Each source is judged at its own assessment time: the same waiver is in force
// for the document assessed in 2020 and lapsed for the one assessed in 2021.
func TestAggregated_AmendmentsJudgedPerSource(t *testing.T) {
	inForce := waived(t, "2020-06-01T00:00:00Z")
	lapsed := waived(t, "2020-06-01T00:00:00Z")
	later := time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC)
	lapsed.Timestamp = &later

	docs := make([]Document, 2)
	for i, doc := range []hdf.HDFResults{inForce, lapsed} {
		data, err := json.Marshal(doc)
		require.NoError(t, err)
		docs[i] = Document{Name: []string{"2020.json", "2021.json"}[i], Data: data}
	}
	out, err := ConvertHDFDocumentsToHTML(docs, Options{ReportType: Executive})
	require.NoError(t, err)
	html := string(out)

	assert.Contains(t, html, `<p class="lead">1 of 2 requirements have an amendment in force, each counted below by its most recent one.</p>`)
	assert.Contains(t, html, wantNeutralStat("1", "Waiver")+"\n"+wantNeutralStat("1", "Expired, not applied"))
	// passed, failed, notReviewed, notApplicable, error, total, compliance, raw
	assert.Contains(t, html, wantSummaryRow(`<a href="#source-1">2020.json</a>`, "1", "0", "0", "0", "0", "1", "100.00%", "0.00%"))
	assert.Contains(t, html, wantSummaryRow(`<a href="#source-2">2021.json</a>`, "0", "1", "0", "0", "0", "1", "0.00%", "0.00%"))
	assert.Contains(t, html, wantSummaryRow("All sources", "1", "1", "0", "0", "0", "2", "50.00%", "0.00%"))
	assert.Contains(t, html, `<table class="summary" aria-label="Amendments by source">`+"\n"+
		`<thead><tr><th scope="col">Source</th><th scope="col">Waiver</th></tr></thead>`+"\n<tbody>\n"+
		wantSummaryRow(`<a href="#source-1">2020.json</a>`, "1")+"\n"+
		wantSummaryRow(`<a href="#source-2">2021.json</a>`, "0")+"\n</tbody>\n<tfoot>\n"+
		wantSummaryRow("All sources", "1"))
}

// The summary tables carry the same columns, in the same order, in every report.
func TestStatusByBaseline_SameColumnsInEveryReport(t *testing.T) {
	for _, table := range []string{"Status by baseline", "Amendments by baseline"} {
		head := regexp.MustCompile(`<table class="summary" aria-label="` + table + `">\n(<thead>.*</thead>)`)
		want := head.FindStringSubmatch(renderAmended(t, Executive))
		require.Len(t, want, 2, table)
		for _, reportType := range reportTypes {
			got := head.FindStringSubmatch(renderAmended(t, reportType))
			require.Len(t, got, 2, table+" "+string(reportType))
			assert.Equal(t, want[1], got[1], table+" "+string(reportType))
		}
	}
}

// Amended sits after Failed: it selects every requirement an amendment governs,
// whatever its effective status.
func TestResults_FilterIncludesAmended(t *testing.T) {
	for _, reportType := range []ReportType{Manager, Administrator} {
		t.Run(string(reportType), func(t *testing.T) {
			out := renderAmended(t, reportType)
			var buttons []string
			for _, f := range [][2]string{
				{"all", "All"}, {"passed", "Passed"}, {"failed", "Failed"}, {"amended", "Amended"},
				{"not-applicable", "Not Applicable"}, {"not-reviewed", "Not Reviewed"}, {"error", "Error"},
			} {
				pressed := "false"
				if f[0] == "all" {
					pressed = "true"
				}
				buttons = append(buttons, `<button type="button" class="filter" data-status="`+f[0]+`" aria-pressed="`+pressed+`">`+f[1]+"</button>")
			}
			assert.Contains(t, out, `<div class="filters" role="group" aria-label="Filter by status">`+"\n"+strings.Join(buttons, "\n")+"\n"+closeDiv)
		})
	}
}

// Each amended requirement names its governing type for the filter; the others
// carry no marker, so the count matches the Amendments card.
func TestRequirement_MarksAmendedForTheFilter(t *testing.T) {
	out := renderAmended(t, Manager)
	assert.Equal(t, 8, strings.Count(out, ` data-amended="`))
	assert.Equal(t, 26, strings.Count(out, `<article class="requirement `))
	for _, want := range []string{
		`data-status="passed" data-amended="waiver"`,
		`data-status="not-applicable" data-amended="falsePositive"`,
		`data-status="failed" data-amended="poam"`,
		`data-status="passed" data-amended="attestation"`,
		`data-status="passed" data-amended="inherited"`,
	} {
		assert.Contains(t, out, want)
	}
}

func TestConvertHDFToHTML_AmendedGolden(t *testing.T) {
	input := amendedInput(t)
	result := validators.ValidateResults(input)
	require.True(t, result.Valid, "amended.json must validate as hdf-results: %s", result.Error())
	for _, reportType := range reportTypes {
		t.Run(string(reportType), func(t *testing.T) {
			out, err := ConvertHDFToHTMLWithOptions(input, Options{ReportType: reportType})
			require.NoError(t, err)
			require.NoError(t, htmlStructureValidator{}.Validate(out))
			assertSelfContained(t, string(out), true)
			assertGolden(t, fixturePath("expected", "amended."+string(reportType)+".html"), out)
		})
	}
}

// BRAKE0105's false positive makes it Not Applicable; a POA&M applied a day later
// sets no status. The false positive is credited with its status and is its
// Disposition; the POA&M, which governs, marks it for the Amended filter.
func TestRequirement_CreditsTheOverrideThatSetTheStatus(t *testing.T) {
	out, err := ConvertHDFToHTML(findingDetail(t))
	require.NoError(t, err)
	html := string(out)
	assert.Contains(t, html, `<summary><span class="state">`+badge("not-applicable", "Not Applicable")+
		`<span class="amended">by false positive · raw: Failed</span></span><span class="req-id">BRAKE0105</span>`)
	assert.Contains(t, html, `<span class="lbl">Not Applicable</span><span class="sub">1 by false positive</span></li>`)
	assert.Contains(t, html, `<tr><th scope="row">Disposition</th><td>falsePositive</td></tr>`)
	assert.Contains(t, html, `data-status="not-applicable" data-amended="poam"`)
	assert.NotContains(t, html, "by POA&amp;M")
	assert.Contains(t, html, `<p class="lead">1 of 1 requirement has an amendment in force, each counted below by its most recent one.</p>`)
}
