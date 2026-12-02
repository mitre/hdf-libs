package testinput

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNessusScan_RendersTheEnvelopeOnce(t *testing.T) {
	got := NessusScan(Item("999999", El("cvss_base_score", "5.0")))
	assert.Equal(t, 1, strings.Count(got, "<NessusClientData_v2>"))
	assert.Equal(t, 1, strings.Count(got, "</NessusClientData_v2>"))
	assert.Contains(t, got, `pluginID="999999"`)
	assert.Contains(t, got, "<cvss_base_score>5.0</cvss_base_score>")
}

// A test hands the builder the text a scan would carry, including text no
// number parser accepts, so the builder must not judge or normalize it.
func TestNessusScan_RendersValuesVerbatim(t *testing.T) {
	for _, raw := range []string{"NaN", "Inf", "", "not a date", "  6.1  ", "<![CDATA[x]]>"} {
		got := NessusScan(Item("999999", El("cvss_temporal_score", raw)))
		assert.Contains(t, got, "<cvss_temporal_score>"+raw+"</cvss_temporal_score>")
	}
}

func TestNessusScan_KeepsElementOrder(t *testing.T) {
	got := NessusScan(Item("999999",
		El("cvss_base_score", "5.0"),
		El("epss_score", "0.004"),
		El("epss_percentile", "0.42"),
	))
	base := strings.Index(got, "cvss_base_score")
	score := strings.Index(got, "epss_score")
	pct := strings.Index(got, "epss_percentile")
	require.NotEqual(t, -1, base)
	assert.Less(t, base, score, "elements render in the order given")
	assert.Less(t, score, pct)
}

func TestNessusScan_HostStartIsPresentAbsentOrRaw(t *testing.T) {
	withDefault := NessusScan(Item("999999"))
	assert.Contains(t, withDefault, `<tag name="HOST_START">`, "a scan has a start time unless told otherwise")

	none := NessusScan(NoHostStart(), Item("999999"))
	assert.NotContains(t, none, "HOST_START")

	raw := NessusScan(HostStart("not a date"), Item("999999"))
	assert.Contains(t, raw, `<tag name="HOST_START">not a date</tag>`)
}

func TestNessusScan_IsDeterministic(t *testing.T) {
	build := func() string {
		return NessusScan(HostStart("Mon Jan 29 10:00:00 2024"),
			Item("999999", El("cvss_base_score", "5.0"), El("epss_score", "0.004")))
	}
	assert.Equal(t, build(), build())
}

func TestNessusScan_CarriesSeveralItems(t *testing.T) {
	got := NessusScan(Item("111"), Item("222"))
	assert.Equal(t, 1, strings.Count(got, "<ReportHost"))
	assert.Equal(t, 2, strings.Count(got, "<ReportItem"))
	assert.Contains(t, got, `pluginID="111"`)
	assert.Contains(t, got, `pluginID="222"`)
}

// NamedItem is what a case uses when the plugin name or family matters to the
// converter, so both must reach the rendered scan verbatim.
func TestNessusScan_NamedItemCarriesBothAttributes(t *testing.T) {
	got := NessusScan(NamedItem("999999", "Synthetic Computed Severity Finding", "Misc.",
		El("cvss_base_score", "5.0")))
	assert.Contains(t, got, `pluginID="999999"`)
	assert.Contains(t, got, `pluginName="Synthetic Computed Severity Finding"`)
	assert.Contains(t, got, `pluginFamily="Misc."`)

	deflt := NessusScan(Item("999999"))
	assert.Contains(t, deflt, `pluginName="Synthetic Finding 999999"`)
	assert.Contains(t, deflt, `pluginFamily="General"`, "Item defaults what NamedItem states")
}
