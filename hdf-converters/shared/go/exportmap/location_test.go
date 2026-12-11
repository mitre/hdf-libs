package exportmap

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestResultLocation_PerResultLocationWins(t *testing.T) {
	req := map[string]interface{}{
		"sourceLocation": map[string]interface{}{"ref": "first.go", "line": 1.0},
		"tags": map[string]interface{}{
			RegionTag: map[string]interface{}{"endLine": 9.0, "sourceLanguage": "go"},
			"sarif-results": []interface{}{
				map[string]interface{}{"location": map[string]interface{}{"ref": "first.go", "region": map[string]interface{}{"startLine": 1.0}}},
				map[string]interface{}{"location": map[string]interface{}{"ref": "second.go", "region": map[string]interface{}{"startLine": 7.0, "endLine": 8.0, "snippet": map[string]interface{}{"text": "x := 1"}}}},
			},
		},
	}
	source, region := ResultLocation(req, 1)
	assert.Equal(t, "second.go", GetStr(source, "ref"))
	assert.Equal(t, map[string]interface{}{
		"startLine": 7.0, "endLine": 8.0, "sourceLanguage": "go",
		"snippet": map[string]interface{}{"text": "x := 1"},
	}, region)
}

func TestResultLocation_FallsBackToSourceLocationAndRegionTag(t *testing.T) {
	req := map[string]interface{}{
		"sourceLocation": map[string]interface{}{"ref": "app.py", "line": 12.0},
		"tags": map[string]interface{}{RegionTag: map[string]interface{}{
			"endLine": 14.0, "startColumn": 2.5, "endColumn": -1.0,
			"snippet": map[string]interface{}{"text": "eval(x)"},
		}},
	}
	source, region := ResultLocation(req, 3)
	assert.Equal(t, "app.py", GetStr(source, "ref"))
	assert.Equal(t, map[string]interface{}{
		"startLine": 12.0, "endLine": 14.0,
		"snippet": map[string]interface{}{"text": "eval(x)"},
	}, region, "a fractional or negative position is dropped, not coerced")
}

func TestResultLocation_NothingCarried(t *testing.T) {
	source, region := ResultLocation(map[string]interface{}{"tags": map[string]interface{}{"sarif-results": "not a list"}}, 0)
	assert.Nil(t, source)
	assert.Empty(t, region)
	assert.Nil(t, CarriedResultLocation(map[string]interface{}{}, 0))
	assert.Nil(t, CarriedResultLocation(map[string]interface{}{"tags": map[string]interface{}{"sarif-results": []interface{}{"x"}}}, 0))
	assert.Nil(t, CarriedResultLocation(map[string]interface{}{"tags": map[string]interface{}{"sarif-results": []interface{}{map[string]interface{}{}}}}, 0))
	assert.Nil(t, CarriedResultLocation(map[string]interface{}{"tags": map[string]interface{}{"sarif-results": []interface{}{}}}, -1))
}

func TestImpactOverrideInForce(t *testing.T) {
	override := func(appliedAt, expiresAt string, impact any) map[string]interface{} {
		o := map[string]interface{}{"type": "riskAdjustment", "appliedAt": appliedAt, "expiresAt": expiresAt}
		if impact != nil {
			o["impact"] = map[string]interface{}{"value": impact}
		}
		return o
	}
	req := map[string]interface{}{"statusOverrides": []interface{}{
		override("2020-01-01T00:00:00Z", "2099-12-31T00:00:00Z", 0.2),
		override("2021-01-01T00:00:00Z", "2099-12-31T00:00:00Z", nil),
		"not an override",
		map[string]interface{}{"appliedAt": "2022-01-01T00:00:00Z", "expiresAt": "2099-12-31T00:00:00Z", "impact": 0.9},
	}}
	impact, ok := ImpactOverrideInForce(req)
	assert.True(t, ok)
	assert.InDelta(t, 0.2, impact, 1e-9, "a newer override with no impact, or a bare number where the schema has {value}, does not displace the re-score")

	_, ok = ImpactOverrideInForce(map[string]interface{}{"statusOverrides": []interface{}{
		override("2019-01-01T00:00:00Z", "2020-01-01T00:00:00Z", 0.9),
	}})
	assert.False(t, ok, "an expired re-score does not govern")
	_, ok = ImpactOverrideInForce(map[string]interface{}{})
	assert.False(t, ok)
}
