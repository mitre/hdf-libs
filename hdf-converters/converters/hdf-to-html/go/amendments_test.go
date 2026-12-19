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

// assertSummary checks id's summary line: its status badge first, then the id, and
// its Amendment cell last.
func assertSummary(t *testing.T, html, id, badgeHTML, cellHTML string) {
	t.Helper()
	marker := `<span class="req-id">` + id + closeSpan
	i := strings.Index(html, marker)
	require.GreaterOrEqual(t, i, 0, id)
	start := strings.LastIndex(html[:i], "<summary>")
	end := strings.Index(html[i:], "</summary>")
	require.True(t, start >= 0 && end >= 0, id)
	line := html[start : i+end+len("</summary>")]
	assert.True(t, strings.HasPrefix(line, "<summary>"+badgeHTML+marker), line)
	assert.True(t, strings.HasSuffix(line, cellHTML+"</summary>"), line)
}

// wantAmendmentCell is a requirement summary's Amendment column; label is HTML.
func wantAmendmentCell(label string) string {
	if label == "" {
		return `<span class="amendment"></span>`
	}
	return `<span class="amendment"><span class="vh">Amendment: </span>` + label + closeSpan
}

// The posture is already amended, so the dashboard shows it as is: no amendment
// panel, no per-type breakdown on the status cards, no raw compliance.
func TestStatusPanel_ShowsNoAmendmentDetail(t *testing.T) {
	for _, reportType := range reportTypes {
		t.Run(string(reportType), func(t *testing.T) {
			out := renderAmended(t, reportType)
			for _, gone := range []string{
				`panel amendments`, `<h3>Amendments</h3>`, `stat-neutral`, "Expired, not applied", "Expiring within",
				`class="raw"`, "Raw, without amendments", "Raw compliance", " by attestation", " by waiver", " by false positive",
			} {
				assert.NotContains(t, out, gone)
			}
		})
	}
}

func TestStatusPanel_StatusCardsCarryOnlyTheCheckCounts(t *testing.T) {
	out := renderAmended(t, Executive)
	for _, want := range []string{
		`<span class="lbl">Passed</span><span class="sub">0 individual checks passed</span></li>`,
		`<span class="lbl">Failed</span><span class="sub">0 individual checks passed, 6 failed out of 26 total checks</span></li>`,
		`<span class="lbl">Not Applicable</span></li>`,
		`<span class="lbl">Not Reviewed</span></li>`,
	} {
		assert.Contains(t, out, want)
	}
	assert.Contains(t, out, `<span class="pct">16.67%</span>`)
	assert.Contains(t, out, `<p class="level">Low compliance</p>`+"\n"+`<p class="formula">`)
}

// The status table ends at compliance; the amendment types get their own table
// below it.
func TestStatusByBaseline_AmendmentsInTheirOwnTable(t *testing.T) {
	out := renderAmended(t, Executive)
	assert.Contains(t, out, `<th scope="col">Total</th><th scope="col">Compliance</th></tr></thead>`)
	// passed, failed, notReviewed, notApplicable, error, total, compliance
	cells := []string{"4", "6", "14", "2", "0", "26", "16.67%"}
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

// The Amendment column names the governing amendment beside the effective status,
// never a raw status, so a POA&M on a failure reads Failed | POA&M.
func TestRequirement_AmendmentColumnNamesTheGoverningAmendment(t *testing.T) {
	out := renderAmended(t, Manager)
	assert.Contains(t, out, `<div class="req-head" aria-hidden="true"><span>Status</span><span>ID</span>`)
	assert.Contains(t, out, `<span>800-53 Controls &amp; CCIs</span><span>Amendment</span></div>`)
	assertSummary(t, out, "Grype/CVE-2019-1010204", badge("passed", "Passed"), wantAmendmentCell("Waiver"))
	assertSummary(t, out, "Grype/CVE-2024-4032", badge("not-applicable", "Not Applicable"), wantAmendmentCell("False positive"))
	// The contested requirement: a POA&M applied after its waiver governs it.
	assertSummary(t, out, "Grype/CVE-2020-13844", badge("failed", "Failed"), wantAmendmentCell("POA&amp;M"))
	// An unamended requirement keeps its grid position with an empty cell.
	assert.Contains(t, out, wantAmendmentCell("")+"</summary>")
	assert.Equal(t, 26, strings.Count(out, `<span class="amendment">`))
	assert.Equal(t, 8, strings.Count(out, `<span class="amendment"><span class="vh">`))
	for _, gone := range []string{`class="state"`, `class="amended"`, "raw: "} {
		assert.NotContains(t, out, gone)
	}
}

// An amended requirement's status bar is dashed: same color, same width, drawn as a
// gradient so the rounded corner clips it as it clips the solid bar.
func TestAssets_AmendedRequirementBarIsDashed(t *testing.T) {
	assert.Contains(t, reportCSS, "article.requirement[data-amended] { border-left-color: transparent; background-image: repeating-linear-gradient(var(--c) 0 7px, transparent 7px 12px); background-origin: border-box; background-size: 6px 100%; background-repeat: no-repeat; }")
	assert.NotContains(t, reportCSS, "border-left-style: dashed")
	assert.Contains(t, reportCSS, ".amendment:empty { display: none; }", "an empty Amendment cell takes no row in the two-column layout")
	for _, gone := range []string{".stat-neutral", ".dashboard .amendments", ".amendments > .lead", ".compliance > .raw", ".state {", ".amended {"} {
		assert.NotContains(t, reportCSS, gone)
	}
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
// The Amendment column and the Amended filter still see the POA&M.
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
	assertSummary(t, out, "V-2", badge("failed", "Failed"), wantAmendmentCell("POA&amp;M"))
	assertSummary(t, out, "V-3", badge("failed", "Failed"), wantAmendmentCell(""))
	assert.Equal(t, 1, strings.Count(out, `data-amended="poam"`))
	assert.Equal(t, 1, strings.Count(out, "data-amended="), "the stored field alone amends nothing")
}

// Amendments are judged at the assessment time: assessed 2020-01-01, a waiver
// lapsing 2020-01-15 is in force and one lapsed 2019-12-31 is not.
func TestRequirement_LapsedAmendmentIsNotShown(t *testing.T) {
	expiring := waived(t, "2020-01-15T00:00:00Z").Baselines[0].Requirements[0]
	lapsed := waived(t, "2019-12-31T00:00:00Z").Baselines[0].Requirements[0]
	lapsed.ID = "V-9"
	doc := testhdf.Results(expiring, lapsed)
	ts := testhdf.DefaultStartTime
	doc.Timestamp = &ts

	out := renderDoc(t, doc, Manager)
	assertSummary(t, out, "V-1", badge("passed", "Passed"), wantAmendmentCell("Waiver"))
	assertSummary(t, out, "V-9", badge("failed", "Failed"), wantAmendmentCell(""))
	assert.Equal(t, 1, strings.Count(out, "data-amended="))
	assert.Contains(t, amendmentsByBaselineTable(t, out), wantSummaryRow("All baselines", "1"))
}

func TestStatusPanel_NoAmendments(t *testing.T) {
	out := renderDoc(t, testhdf.Results(testhdf.Req("V-1", testhdf.Impact(0.5), testhdf.Status(hdf.Failed))), Manager)
	assertSummary(t, out, "V-1", badge("failed", "Failed"), wantAmendmentCell(""))
	assert.NotContains(t, out, "data-amended=")
	assert.Contains(t, out, `<th scope="col">Total</th><th scope="col">Compliance</th></tr></thead>`)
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

	// passed, failed, notReviewed, notApplicable, error, total, compliance
	assert.Contains(t, html, wantSummaryRow(`<a href="#source-1">2020.json</a>`, "1", "0", "0", "0", "0", "1", "100.00%"))
	assert.Contains(t, html, wantSummaryRow(`<a href="#source-2">2021.json</a>`, "0", "1", "0", "0", "0", "1", "0.00%"))
	assert.Contains(t, html, wantSummaryRow("All sources", "1", "1", "0", "0", "0", "2", "50.00%"))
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
// carry no marker, so the count matches the Amendments-by-baseline total.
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
// sets no status but governs, so the Amendment column and the Amended filter name
// the POA&M while the Disposition row names the false positive.
func TestRequirement_AmendmentColumnIsTheGoverningType(t *testing.T) {
	out, err := ConvertHDFToHTML(findingDetail(t))
	require.NoError(t, err)
	html := string(out)
	assertSummary(t, html, "BRAKE0105", badge("not-applicable", "Not Applicable"), wantAmendmentCell("POA&amp;M"))
	assert.Contains(t, html, `<span class="lbl">Not Applicable</span></li>`)
	assert.Contains(t, html, `<tr><th scope="row">Disposition</th><td>falsePositive</td></tr>`)
	assert.Contains(t, html, `data-status="not-applicable" data-amended="poam"`)
}
