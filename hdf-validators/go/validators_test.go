package hdfvalidators

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateResults_ValidDocuments(t *testing.T) {
	t.Run("should validate minimal valid HDF results", func(t *testing.T) {
		validResults := []byte(`{
			"baselines": [{
				"name": "Test Baseline",
				"integrity": { "algorithm": "sha256", "checksum": "abc123" },
				"requirements": [{
					"id": "REQ-001",
					"descriptions": [{ "label": "default", "data": "Test description" }],
					"impact": 0.5,
					"tags": {},
					"results": [{
						"status": "passed",
						"codeDesc": "Test",
						"startTime": "2025-01-01T00:00:00Z"
					}]
				}]
			}],
			"components": [],
			"statistics": {}
		}`)

		result := ValidateResults(validResults)
		assert.True(t, result.Valid, "Should be valid")
		assert.Empty(t, result.Errors)
	})

	t.Run("should validate results with components and statistics", func(t *testing.T) {
		validResults := []byte(`{
			"baselines": [{
				"name": "Test Baseline",
				"integrity": { "algorithm": "sha256", "checksum": "abc123" },
				"requirements": [{
					"id": "REQ-001",
					"descriptions": [{ "label": "default", "data": "Test" }],
					"impact": 0.5,
					"tags": {},
					"results": [{ "status": "passed", "codeDesc": "OK", "startTime": "2025-01-01T00:00:00Z" }]
				}]
			}],
			"components": [{
				"name": "web-server-01",
				"type": "host"
			}],
			"statistics": {
				"duration": 45.5
			}
		}`)

		result := ValidateResults(validResults)
		if !result.Valid {
			t.Logf("Validation errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})
}

func TestValidateResults_InvalidDocuments(t *testing.T) {
	t.Run("should reject results missing baselines field", func(t *testing.T) {
		invalid := []byte(`{
			"components": [],
			"statistics": {}
		}`)

		result := ValidateResults(invalid)
		assert.False(t, result.Valid)
		assert.NotEmpty(t, result.Errors)
		assert.Contains(t, result.Error(), "baselines")
	})

	t.Run("should reject results with invalid baselines type", func(t *testing.T) {
		invalid := []byte(`{
			"baselines": "not an array",
			"components": [],
			"statistics": {}
		}`)

		result := ValidateResults(invalid)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "baselines")
	})

	t.Run("should reject baseline missing required name field", func(t *testing.T) {
		invalid := []byte(`{
			"baselines": [{
				"integrity": { "algorithm": "sha256", "checksum": "abc123" },
				"requirements": []
			}],
			"components": [],
			"statistics": {}
		}`)

		result := ValidateResults(invalid)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "name")
	})

	t.Run("should reject invalid JSON", func(t *testing.T) {
		invalid := []byte(`not valid json`)

		result := ValidateResults(invalid)
		assert.False(t, result.Valid)
		assert.NotEmpty(t, result.Errors)
	})
}

func TestValidateSystem_TrailingDataDiagnostic(t *testing.T) {
	valid := []byte(`{"name":"test-system","components":[{"name":"c","type":"application"}]}`)
	require.True(t, ValidateSystem(valid).Valid)
	for _, suffix := range []string{" EXTRA", " {}", " null", " ]"} {
		t.Run(suffix, func(t *testing.T) {
			result := ValidateSystem(append(append([]byte{}, valid...), suffix...))
			require.False(t, result.Valid)
			require.Len(t, result.Errors, 1)
			assert.Contains(t, result.Error(), "trailing data")
		})
	}
	require.True(t, ValidateSystem(append(valid, []byte(" \n\t")...)).Valid)
}

func TestValidateSystem_RequiredDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  []string
	}{
		{"one missing property", `{"name":"test-system"}`, []string{"components is required"}},
		{"multiple missing properties", `{}`, []string{"name is required", "components is required"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ValidateSystem([]byte(tc.input))
			require.False(t, result.Valid)
			require.Len(t, result.Errors, len(tc.want))
			var descriptions []string
			for _, item := range result.Errors {
				assert.Equal(t, "(root)", item.Field)
				assert.Equal(t, "required", item.Keyword)
				descriptions = append(descriptions, item.Description)
			}
			assert.ElementsMatch(t, tc.want, descriptions)
		})
	}
}

func TestValidateBaseline_ValidDocuments(t *testing.T) {
	t.Run("should validate minimal valid baseline", func(t *testing.T) {
		validBaseline := []byte(`{
			"name": "Test Baseline",
			"title": "Test Baseline Title",
			"version": "1.0.0",
			"integrity": { "algorithm": "sha256", "checksum": "abc123" },
			"requirements": [{
				"id": "REQ-001",
				"title": "Test Requirement",
				"descriptions": [{ "label": "default", "data": "Description" }],
				"impact": 0.7,
				"tags": {}
			}]
		}`)

		result := ValidateBaseline(validBaseline)
		assert.True(t, result.Valid)
		assert.Empty(t, result.Errors)
	})

	t.Run("should validate baseline with requirements", func(t *testing.T) {
		validBaseline := []byte(`{
			"name": "Test Baseline",
			"title": "Test Title",
			"version": "1.0.0",
			"integrity": { "algorithm": "sha256", "checksum": "abc123" },
			"requirements": [{
				"id": "REQ-001",
				"title": "Test Requirement",
				"descriptions": [{ "label": "default", "data": "Description" }],
				"impact": 0.7,
				"tags": { "nist": ["AC-1"] }
			}]
		}`)

		result := ValidateBaseline(validBaseline)
		assert.True(t, result.Valid)
	})
}

func TestValidateBaseline_InvalidDocuments(t *testing.T) {
	t.Run("should reject baseline missing name", func(t *testing.T) {
		invalid := []byte(`{
			"title": "Test",
			"version": "1.0.0",
			"integrity": { "algorithm": "sha256", "checksum": "abc123" },
			"requirements": [{
				"id": "REQ-001",
				"descriptions": [{ "label": "default", "data": "Test" }],
				"impact": 0.5,
				"tags": {}
			}]
		}`)

		result := ValidateBaseline(invalid)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "name")
	})

	t.Run("should reject baseline missing requirements", func(t *testing.T) {
		invalid := []byte(`{
			"name": "Test",
			"title": "Test",
			"version": "1.0.0"
		}`)

		result := ValidateBaseline(invalid)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "requirements")
	})
}

func TestValidationResult_ErrorMessage(t *testing.T) {
	t.Run("should format error messages correctly", func(t *testing.T) {
		result := ValidationResult{
			Valid: false,
			Errors: []ValidationError{
				{Field: "baselines", Description: "is required"},
				{Field: "baselines[0].name", Description: "must be a string"},
			},
		}

		msg := result.Error()
		assert.Contains(t, msg, "baselines")
		assert.Contains(t, msg, "name")
	})

	t.Run("should return empty string for valid results", func(t *testing.T) {
		result := ValidationResult{
			Valid:  true,
			Errors: []ValidationError{},
		}

		assert.Empty(t, result.Error())
	})
}

// ---------------------------------------------------------------------------
// CVE-ecosystem primitives (Cvss, Epss, Kev, AffectedPackage, cwe[]).
// Wave 1 of epic hdf-libs-8zn0 / bead hdf-libs-tilc.
//
// These tests exercise the embedded-bundled-schema path: a failure here
// indicates a schema or wiring bug, not a test bug.
// ---------------------------------------------------------------------------

// resultsWith wraps the given Evaluated_Requirement JSON fragment in a
// minimal-valid hdf-results document. The fragment is inserted verbatim as
// extra fields on the requirement object.
func resultsWith(reqFields string) []byte {
	base := `{
		"baselines": [{
			"name": "CVE-Ecosystem Test Baseline",
			"integrity": { "algorithm": "sha256", "checksum": "abc123" },
			"requirements": [{
				"id": "CVE-2024-12345",
				"descriptions": [{ "label": "default", "data": "Test CVE finding" }],
				"impact": 0.7,
				"tags": {},
				"results": [{ "status": "failed", "codeDesc": "Vulnerable", "startTime": "2026-05-26T00:00:00Z" }]
				REQ_EXTRA
			}]
		}],
		"components": [],
		"statistics": {}
	}`
	extra := ""
	if reqFields != "" {
		extra = "," + reqFields
	}
	return []byte(strings.Replace(base, "REQ_EXTRA", extra, 1))
}

func TestCveEcosystem_Cvss(t *testing.T) {
	t.Run("accepts full Base+Threat+Environmental entry", func(t *testing.T) {
		data := resultsWith(`"cvss": [{
			"version": "3.1",
			"source": "CVE-2024-3094",
			"baseVector": "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
			"baseScore": 6.7,
			"baseSeverity": "medium",
			"threatVector": "E:A/RL:O/RC:C",
			"threatScore": 6.5,
			"environmentalVector": "MAV:N/CR:H/IR:H/AR:H",
			"environmentalScore": 9.0,
			"computedScore": 9.0,
			"computedSeverity": "critical"
		}]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
		assert.Empty(t, result.Errors)
	})

	t.Run("accepts multiple CVSS entries on one requirement", func(t *testing.T) {
		data := resultsWith(`"cvss": [
			{"version": "3.1", "source": "CVE-2024-12345", "baseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "critical"},
			{"version": "3.1", "source": "CVE-2024-12346", "baseVector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "baseScore": 4.7, "baseSeverity": "medium"},
			{"version": "2.0", "source": "CVE-2014-0160", "baseVector": "AV:N/AC:L/Au:N/C:P/I:N/A:N", "baseScore": 5.0}
		]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("rejects malformed baseVector", func(t *testing.T) {
		data := resultsWith(`"cvss": [{
			"version": "3.1", "source": "CVE-2024-12345",
			"baseVector": "not a vector", "baseScore": 9.8
		}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "baseVector")
	})

	t.Run("rejects missing required version field", func(t *testing.T) {
		data := resultsWith(`"cvss": [{
			"source": "CVE-2024-12345",
			"baseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"baseScore": 9.8
		}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "version")
	})

	t.Run("rejects baseScore above 10.0", func(t *testing.T) {
		data := resultsWith(`"cvss": [{
			"version": "3.1",
			"baseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			"baseScore": 12.5
		}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "baseScore")
	})
}

func TestCveEcosystem_Epss(t *testing.T) {
	t.Run("accepts full EPSS object", func(t *testing.T) {
		data := resultsWith(`"epss": {"score": 0.97532, "percentile": 0.99987, "date": "2026-05-26"}`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
		assert.Empty(t, result.Errors)
	})

	t.Run("rejects EPSS score above 1.0", func(t *testing.T) {
		data := resultsWith(`"epss": {"score": 1.5, "percentile": 0.5, "date": "2026-05-26"}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "score")
	})

	t.Run("rejects EPSS score below 0.0", func(t *testing.T) {
		data := resultsWith(`"epss": {"score": -0.1, "percentile": 0.5, "date": "2026-05-26"}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "score")
	})

	t.Run("rejects EPSS missing date", func(t *testing.T) {
		data := resultsWith(`"epss": {"score": 0.5, "percentile": 0.5}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "date")
	})

	t.Run("rejects EPSS percentile above 1.0", func(t *testing.T) {
		data := resultsWith(`"epss": {"score": 0.5, "percentile": 1.01, "date": "2026-05-26"}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "percentile")
	})
}

func TestCveEcosystem_Kev(t *testing.T) {
	t.Run("accepts inKev:true with dateAdded + dueDate", func(t *testing.T) {
		data := resultsWith(`"kev": {
			"inKev": true,
			"dateAdded": "2026-03-15",
			"dueDate": "2026-04-05",
			"notes": "Active ransomware exploitation observed."
		}`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("accepts inKev:false without dates", func(t *testing.T) {
		data := resultsWith(`"kev": {"inKev": false}`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("rejects inKev:true with missing dateAdded", func(t *testing.T) {
		data := resultsWith(`"kev": {"inKev": true, "dueDate": "2026-04-05"}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "dateAdded")
	})

	t.Run("rejects inKev:true with missing dueDate", func(t *testing.T) {
		data := resultsWith(`"kev": {"inKev": true, "dateAdded": "2026-03-15"}`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "dueDate")
	})
}

func TestCveEcosystem_Cwe(t *testing.T) {
	t.Run("accepts three valid CWE IDs", func(t *testing.T) {
		data := resultsWith(`"cwe": ["CWE-79", "CWE-89", "CWE-352"]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("accepts an empty cwe array", func(t *testing.T) {
		data := resultsWith(`"cwe": []`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("rejects lowercase cwe-79", func(t *testing.T) {
		data := resultsWith(`"cwe": ["cwe-79"]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
	})

	t.Run("rejects bare numeric ID", func(t *testing.T) {
		data := resultsWith(`"cwe": ["79"]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
	})

	t.Run("rejects CWE-0", func(t *testing.T) {
		data := resultsWith(`"cwe": ["CWE-0"]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
	})

	t.Run("rejects CWE-079 (leading zero)", func(t *testing.T) {
		data := resultsWith(`"cwe": ["CWE-079"]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
	})
}

func TestCveEcosystem_AffectedPackages(t *testing.T) {
	t.Run("accepts rpm + npm + maven entries", func(t *testing.T) {
		data := resultsWith(`"affectedPackages": [
			{"name": "openssl", "version": "1.1.1k-7.el8_4", "ecosystem": "rpm",
			 "cpe": "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*",
			 "purl": "pkg:rpm/redhat/openssl@1.1.1k-7.el8_4?arch=x86_64",
			 "fixedInVersion": "1.1.1l"},
			{"name": "lodash", "version": "4.17.20", "ecosystem": "npm",
			 "purl": "pkg:npm/lodash@4.17.20", "fixedInVersion": "4.17.21"},
			{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "maven",
			 "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
			 "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
			 "fixedInVersion": "2.17.1"}
		]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("rejects missing required ecosystem field", func(t *testing.T) {
		data := resultsWith(`"affectedPackages": [{"name": "openssl", "version": "1.1.1k"}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "ecosystem")
	})

	t.Run("rejects bad CPE prefix", func(t *testing.T) {
		data := resultsWith(`"affectedPackages": [{"name": "openssl", "version": "1.1.1k", "ecosystem": "rpm", "cpe": "openssl:1.0"}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "cpe")
	})

	t.Run("rejects bad PURL prefix", func(t *testing.T) {
		data := resultsWith(`"affectedPackages": [{"name": "foo", "version": "1.0", "ecosystem": "npm", "purl": "foo@1.0"}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "purl")
	})

	t.Run("accepts uppercase and complex PURL type names", func(t *testing.T) {
		// The pattern mirrors parsePurl's accept-and-warn behavior: type may be
		// uppercase or contain digits / '.' / '+' / '-' per the PURL grammar.
		data := resultsWith(`"affectedPackages": [
			{"name": "lodash", "version": "4.17.20", "ecosystem": "npm", "purl": "pkg:NPM/lodash@4.17.20"},
			{"name": "thing", "version": "1.0", "ecosystem": "generic", "purl": "pkg:docker.io/library/nginx@1.25"}
		]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("rejects unknown ecosystem enum value", func(t *testing.T) {
		data := resultsWith(`"affectedPackages": [{"name": "thing", "version": "1.0", "ecosystem": "snapcraft"}]`)
		result := ValidateResults(data)
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "ecosystem")
	})
}

func TestCveEcosystem_OverrideCvss(t *testing.T) {
	t.Run("accepts Status_Override with attached cvss block", func(t *testing.T) {
		data := resultsWith(`"statusOverrides": [{
			"type": "riskAdjustment",
			"impact": {"value": 0.5},
			"reason": "Environmental exposure reduced — internal VPN only.",
			"appliedBy": {"type": "email", "identifier": "sec@org.gov"},
			"appliedAt": "2026-04-14T10:00:00Z",
			"expiresAt": "2026-10-14T00:00:00Z",
			"cvss": {
				"version": "3.1",
				"source": "CVE-2024-12345",
				"baseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"baseScore": 9.8,
				"baseSeverity": "critical",
				"environmentalVector": "MAV:A/CR:M/IR:M/AR:M",
				"environmentalScore": 5.0,
				"computedScore": 5.0,
				"computedSeverity": "medium"
			}
		}]`)
		result := ValidateResults(data)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})

	t.Run("accepts Standalone_Override in amendments with cvss block", func(t *testing.T) {
		doc := []byte(`{
			"name": "CVE-Ecosystem Amendments",
			"overrides": [{
				"type": "riskAdjustment",
				"requirementId": "CVE-2024-12345",
				"baselineRef": "Test",
				"impact": {"value": 0.5},
				"reason": "Environmental enrichment — internal-only exposure.",
				"appliedBy": {"type": "email", "identifier": "sec@org.gov"},
				"appliedAt": "2026-04-14T10:00:00Z",
				"expiresAt": "2026-10-14T00:00:00Z",
				"cvss": {
					"version": "3.1",
					"source": "CVE-2024-12345",
					"baseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
					"baseScore": 9.8,
					"baseSeverity": "critical",
					"environmentalVector": "MAV:A/CR:M/IR:M/AR:M",
					"environmentalScore": 5.0,
					"computedScore": 5.0,
					"computedSeverity": "medium"
				}
			}]
		}`)
		result := ValidateAmendments(doc)
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})
}

// TestPoamRequiresExpiresAt asserts a POA&M is time-boxed: without an expiresAt
// deadline it lets a failing requirement duck remediation indefinitely, so the
// schema must reject it (bead 2cyd).
func TestPoamRequiresExpiresAt(t *testing.T) {
	poam := func(expiresAt string) []byte {
		return resultsWith(`"poams": [{
			"type": "remediation",
			"explanation": "Patch deployment scheduled pending vendor fix.",
			"appliedBy": { "type": "email", "identifier": "ops@agency.gov" },
			"appliedAt": "2026-01-20T10:00:00Z"` + expiresAt + `
		}]`)
	}

	t.Run("rejects a POA&M without expiresAt", func(t *testing.T) {
		result := ValidateResults(poam(""))
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "expiresAt")
	})

	t.Run("accepts a POA&M with expiresAt", func(t *testing.T) {
		result := ValidateResults(poam(`, "expiresAt": "2099-12-31T00:00:00Z"`))
		if !result.Valid {
			t.Logf("Unexpected errors: %s", result.Error())
		}
		assert.True(t, result.Valid)
	})
}

func TestValidateAmendments_RequirementIDMustNotBeEmpty(t *testing.T) {
	doc := func(requirementID string) []byte {
		return []byte(`{"name": "Waivers", "overrides": [{
			"type": "waiver", "requirementId": ` + requirementID + `, "status": "passed",
			"reason": "Risk accepted by the AO",
			"appliedBy": {"type": "email", "identifier": "ao@agency.gov"},
			"appliedAt": "2026-01-15T10:00:00Z", "expiresAt": "2099-12-31T00:00:00Z"
		}]}`)
	}

	t.Run("rejects an empty requirementId", func(t *testing.T) {
		result := ValidateAmendments(doc(`""`))
		assert.False(t, result.Valid)
		assert.Contains(t, result.Error(), "requirementId")
	})

	t.Run("accepts a non-empty requirementId", func(t *testing.T) {
		result := ValidateAmendments(doc(`"SV-257777"`))
		assert.True(t, result.Valid, result.Error())
	})
}

// TestValidateAmendments_MilestoneTitleAndEvidenceData is asserted case for case
// by the TS peer, so both regex engines are held to the same title and base64
// verdicts: the title pattern avoids \S and '.', which Go regexp and ECMA-262
// read differently, so a carriage return must be rejected by both.
func TestValidateAmendments_MilestoneTitleAndEvidenceData(t *testing.T) {
	doc := func(extra string) []byte {
		return []byte(`{"name": "POA&Ms", "overrides": [{
			"type": "poam", "requirementId": "SV-257777", "status": "failed",
			"reason": "Remediation scheduled",
			"appliedBy": {"type": "email", "identifier": "ao@agency.gov"},
			"appliedAt": "2026-01-15T10:00:00Z", "expiresAt": "2099-12-31T00:00:00Z",
			` + extra + `
		}]}`)
	}
	milestone := func(title string) string {
		return `"milestones": [{"title": ` + title + `, "description": "Apply RHSA-2026:1234",
			"estimatedCompletion": "2026-04-15T00:00:00Z", "status": "pending"}]`
	}

	evidence := func(data, encoding string) string {
		return `"evidence": [{"type": "screenshot", "data": ` + data + `, "mimeType": "image/png", "encoding": ` + encoding + `}]`
	}

	for _, tc := range []struct {
		name  string
		extra string
		valid bool
	}{
		{"titled milestone", milestone(`"Apply vendor patch"`), true},
		{"single-character title", milestone(`"X"`), true},
		{"empty title", milestone(`""`), false},
		{"title with a line feed", milestone(`"Apply\npatch"`), false},
		{"title with a carriage return", milestone(`"Apply\rpatch"`), false},
		{"title with a leading space", milestone(`" Apply patch"`), false},
		{"title with a trailing tab", milestone(`"Apply patch\t"`), false},
		{"evidence with data", `"evidence": [{"type": "url", "data": "https://jira.example.com/SEC-1"}]`, true},
		{"evidence with empty data", `"evidence": [{"type": "url", "data": ""}]`, false},
		{"base64 evidence with real base64", evidence(`"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="`, `"base64"`), true},
		{"base64 evidence with non-base64 text", evidence(`"not base64!"`, `"base64"`), false},
		{"base64 evidence with a data: URI", evidence(`"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="`, `"base64"`), false},
		{"base64 evidence with a trailing line feed", evidence(`"aGk=\n"`, `"base64"`), false},
		{"URL evidence with encoding absent", `"evidence": [{"type": "url", "data": "https://evidence.example.com/firewall.png"}]`, true},
		{"URL evidence with utf-8 encoding", evidence(`"https://evidence.example.com/firewall.png"`, `"utf-8"`), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := ValidateAmendments(doc(tc.extra))
			assert.Equal(t, tc.valid, result.Valid, result.Error())
		})
	}
}

// amendmentAndVulnRequirementFields is the shared shape asserted identically by
// the Go and TS validator suites: a requirement carrying amendment fields
// (effectiveStatus, disposition, statusOverrides, poams) and vulnerability
// fields (cwe, cvss, refs) together. Keep its fields and values in sync with the
// TS peer in validators.test.ts so both languages validate the same document.
const amendmentAndVulnRequirementFields = `"effectiveStatus": "failed",
	"disposition": "poam",
	"statusOverrides": [{
		"type": "riskAdjustment",
		"impact": { "value": 0.4 },
		"reason": "Environmental exposure reduced — internal VPN only.",
		"appliedBy": { "type": "simple", "identifier": "sec" },
		"appliedAt": "2025-01-01T00:00:00Z",
		"expiresAt": "2099-12-31T00:00:00Z"
	}],
	"poams": [{
		"type": "remediation",
		"explanation": "Patch deployment scheduled pending vendor fix.",
		"appliedBy": { "type": "simple", "identifier": "ops" },
		"appliedAt": "2025-01-01T00:00:00Z",
		"expiresAt": "2099-12-31T00:00:00Z"
	}],
	"cwe": ["CWE-327"],
	"cvss": [{ "version": "3.1", "baseScore": 7.5, "baseSeverity": "high" }],
	"refs": [{ "url": "https://example.gov/advisory" }]`

func TestValidateResults_AmendmentAndVulnFields(t *testing.T) {
	result := ValidateResults(resultsWith(amendmentAndVulnRequirementFields))
	if !result.Valid {
		t.Logf("Unexpected errors: %s", result.Error())
	}
	assert.True(t, result.Valid)
}

func TestSetSchemaDir(t *testing.T) {
	t.Run("should allow loading schemas from custom directory", func(t *testing.T) {
		// Store original
		originalDir := GetSchemaDir()
		defer SetSchemaDir(originalDir)

		// Set custom directory
		customDir := "../../hdf-schema/dist/schemas"
		SetSchemaDir(customDir)

		assert.Equal(t, customDir, GetSchemaDir())

		// Should still validate correctly
		validResults := []byte(`{
			"baselines": [{
				"name": "Test",
				"integrity": { "algorithm": "sha256", "checksum": "abc" },
				"requirements": [{"id": "SV-1", "impact": 0.5, "tags": {}, "descriptions": [{"label": "default", "data": "Test"}], "results": [{"status": "passed", "codeDesc": "Test", "startTime": "2025-01-01T00:00:00Z"}]}]
			}],
			"components": [],
			"statistics": {}
		}`)

		result := ValidateResults(validResults)
		assert.True(t, result.Valid)
	})
}

func TestValidateRequirementChangeEvent(t *testing.T) {
	validEvent := []byte(`{
		"eventId": "0190f6f2-1c4e-7c3a-9f2a-3b1d5e7a9c01",
		"source": "inspec://web01/rhel9-stig",
		"sequence": 412,
		"systemRef": "apptier.hdf-system.json",
		"componentId": "6e0f2a3b-9c01-4d5e-8f7a-1b2c3d4e5f60",
		"timestamp": "2026-07-22T14:03:11Z",
		"priorChecksum": { "algorithm": "sha256", "value": "704f62b2d0803438ad6b7b9bab45e2c4f350b7344135a2a7f8ef986d98669021" },
		"requirementId": "RHEL-09-255065",
		"state": "fixed",
		"changeReasons": ["resultChanged"],
		"before": { "effectiveStatus": "failed", "effectiveImpact": 0.5 },
		"after": [{
			"id": "RHEL-09-255065",
			"impact": 0.5,
			"tags": {},
			"descriptions": [{ "label": "default", "data": "SSH FIPS ciphers" }],
			"results": [{ "status": "passed", "codeDesc": "ciphers ok", "startTime": "2026-07-22T14:03:11Z" }]
		}]
	}`)

	t.Run("should validate a well-formed change event", func(t *testing.T) {
		result := ValidateRequirementChangeEvent(validEvent)
		assert.True(t, result.Valid, "Should be valid: %v", result.Errors)
		assert.Empty(t, result.Errors)
	})

	t.Run("should reject an event with null after on a non-absent state", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(validEvent, &doc))
		doc["after"] = nil
		data, err := json.Marshal(doc)
		require.NoError(t, err)
		result := ValidateRequirementChangeEvent(data)
		assert.False(t, result.Valid, "updated/fixed events must carry a full after requirement")
	})

	t.Run("should reject a batch-only state", func(t *testing.T) {
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(validEvent, &doc))
		doc["state"] = "split"
		data, err := json.Marshal(doc)
		require.NoError(t, err)
		result := ValidateRequirementChangeEvent(data)
		assert.False(t, result.Valid, "split is batch-only and not producer-computable")
	})
}

// shippedFormatCase is one row of ../testdata/shipped-format-cases.json. The
// TypeScript peer reads the same file, so the two shipped validators cannot
// disagree about whether a document is valid HDF without a test saying so.
type shippedFormatCase struct {
	Name  string `json:"name"`
	Field string `json:"field"`
	Value string `json:"value"`
	Valid bool   `json:"valid"`
	Why   string `json:"why"`
}

// formatCaseDocument places the case's value at a real `format`-bearing site in
// hdf-results: componentId on a component, startTime on a result, systemRef at
// the root (uri-reference) and a repository component's url (uri).
func formatCaseDocument(t *testing.T, tc shippedFormatCase) []byte {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(resultsWith(""), &doc))
	switch tc.Field {
	case "componentId":
		doc["components"] = []any{map[string]any{
			"componentId": tc.Value, "type": "host", "name": "h",
		}}
	case "startTime":
		baseline := doc["baselines"].([]any)[0].(map[string]any)
		req := baseline["requirements"].([]any)[0].(map[string]any)
		req["results"].([]any)[0].(map[string]any)["startTime"] = tc.Value
	case "systemRef":
		doc["systemRef"] = tc.Value
	case "repositoryUrl":
		doc["components"] = []any{map[string]any{
			"type": "repository", "name": "r", "url": tc.Value,
		}}
	default:
		t.Fatalf("unknown field %q", tc.Field)
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

// The shipped Go validator and the shipped TypeScript validator are a public API
// pair: a document one accepts, the other must accept. gojsonschema's format
// checkers broke that in four ways at once — rejecting an uppercase UUID and a
// lowercase RFC 3339 `t`, rejecting a legal leap second, and accepting a bare
// date as a date-time — so `hdf validate` disagreed with validateResults on
// documents that are valid HDF.
func TestValidateResults_FormatsMatchTheRFCs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "shipped-format-cases.json"))
	require.NoError(t, err, "read the shared format table")
	var table struct {
		Cases []shippedFormatCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)

	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			result := ValidateResults(formatCaseDocument(t, tc))
			assert.Equal(t, tc.Valid, result.Valid, "%s\ngot: %s", tc.Why, result.Error())
		})
	}
}

// IsUUID is what callers use to reject a componentId before writing it, so it
// must give the verdict the schema's `format: uuid` gives for the same string.
func TestIsUUID_AgreesWithSchemaFormat(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "shipped-format-cases.json"))
	require.NoError(t, err, "read the shared format table")
	var table struct {
		Cases []shippedFormatCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))

	checked := 0
	for _, tc := range table.Cases {
		if tc.Field != "componentId" {
			continue
		}
		checked++
		t.Run(tc.Name, func(t *testing.T) {
			assert.Equal(t, tc.Valid, IsUUID(tc.Value), tc.Why)
			assert.Equal(t, ValidateResults(formatCaseDocument(t, tc)).Valid, IsUUID(tc.Value),
				"IsUUID and the schema validator must agree")
		})
	}
	require.NotZero(t, checked, "the table must carry componentId cases")
	assert.False(t, IsUUID(""), "an empty string is not a UUID")
}

// IsURI and IsURIReference are what a command uses to check a reference before
// writing it, so each must give the verdict the schema's format gives.
func TestIsURIAndIsURIReference_AgreeWithSchemaFormat(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "shipped-format-cases.json"))
	require.NoError(t, err, "read the shared format table")
	var table struct {
		Cases []shippedFormatCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))

	checkers := map[string]func(string) bool{"systemRef": IsURIReference, "repositoryUrl": IsURI}
	checked := map[string]int{}
	for _, tc := range table.Cases {
		check, ok := checkers[tc.Field]
		if !ok {
			continue
		}
		checked[tc.Field]++
		t.Run(tc.Name, func(t *testing.T) {
			assert.Equal(t, tc.Valid, check(tc.Value), tc.Why)
			assert.Equal(t, ValidateResults(formatCaseDocument(t, tc)).Valid, check(tc.Value),
				"the exported check and the schema validator must agree")
		})
	}
	assert.Equal(t, map[string]int{"systemRef": 33, "repositoryUrl": 9}, checked,
		"the table must carry the uri-reference and uri cases")
}

// firstSegmentColonCase is one row of ../testdata/first-segment-colon-cases.json.
// The TypeScript peer reads the same file, so the two cannot drift on a value no
// fixture happens to carry.
type firstSegmentColonCase struct {
	Name    string `json:"name"`
	Input   string `json:"input"`
	Escaped string `json:"escaped"`
	Why     string `json:"why"`
}

// EscapeFirstSegmentColon is what a producer calls to make a relative path
// recordable where the schema declares uri-reference. It lived in three places
// before — the SARIF exporter in both languages and the CLI's evidence reference
// encoder — each with its own copy of the rule and its own prose for it.
func TestEscapeFirstSegmentColon_MatchesTheSharedTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "first-segment-colon-cases.json"))
	require.NoError(t, err, "read the shared first-segment table")
	var table struct {
		Cases []firstSegmentColonCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)

	for _, tc := range table.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			got := EscapeFirstSegmentColon(tc.Input)
			assert.Equal(t, tc.Escaped, got, tc.Why)
			// A row whose escaped form is not a uri-reference is itself wrong. Not
			// airtight — "a:b" left bare would pass here, as an absolute URI with
			// scheme "a" — so the equality above is what carries the spec.
			assert.True(t, IsURIReference(got), "%s: %q is not a uri-reference", tc.Why, got)
			assert.Equal(t, got, EscapeFirstSegmentColon(got), "must be idempotent")
		})
	}
}
