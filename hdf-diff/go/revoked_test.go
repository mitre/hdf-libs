package diff

import (
	"testing"
	"time"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

var (
	rvApplied = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	rvRevoked = time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
	rvFar     = time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
)

const rvRef = "2025-06-01T00:00:00Z"

// rvRequirement fails, carrying a waiver to passed and a re-score that a later
// decision revoked, plus a disposition and impact cache neither may fall back to.
func rvRequirement() hdf.EvaluatedRequirement {
	passed := hdf.Passed
	return hdf.EvaluatedRequirement{
		ID: "V-1", Impact: 0.7,
		Results: []hdf.RequirementResult{stMakeResult(hdf.Failed)},
		StatusOverrides: []hdf.StatusOverride{{
			Type: hdf.OverrideTypeWaiver, Status: &passed, Reason: "revoked",
			AppliedAt: rvApplied, ExpiresAt: rvFar, RevokedAt: &rvRevoked,
			Impact: &hdf.ImpactOverride{Value: 0.1},
		}},
	}
}

func TestComputeEffectiveStatus_RevokedOverrideGovernsNothing(t *testing.T) {
	if got := ComputeEffectiveStatus(rvRequirement(), rvRef); got != stStatusFailed {
		t.Fatalf("effective status = %q, want failed", got)
	}
	if got := ComputeEffectiveStatus(rvRequirement(), "2025-02-01T00:00:00Z"); got != stStatusPassed {
		t.Fatalf("before the revocation the waiver governs: got %q", got)
	}
}

func TestComputeEffectiveImpactAndDisposition_SkipRevoked(t *testing.T) {
	req := rvRequirement()
	if got := ComputeEffectiveImpact(req, rvRef); got != 0.7 {
		t.Fatalf("effective impact = %v, want the requirement's own 0.7", got)
	}
	if got := ComputeDisposition(req, rvRef); got != nil {
		t.Fatalf("disposition = %v, want none", *got)
	}
}

// A revocation between scans ends the override but is not its expiry.
func TestClassifyChangeReasons_RevokedIsNotOverrideExpired(t *testing.T) {
	old := rvRequirement()
	old.StatusOverrides[0].ExpiresAt = time.Date(2025, 4, 1, 0, 0, 0, 0, time.UTC)
	newReq := old
	for _, r := range ClassifyChangeReasons(old, newReq, "2025-02-01T00:00:00Z", rvRef) {
		if r == ReasonOverrideExpired {
			t.Fatal("an override revoked before its deadline must not be reported as expired")
		}
	}
	old.StatusOverrides[0].RevokedAt = nil
	found := false
	for _, r := range ClassifyChangeReasons(old, old, "2025-02-01T00:00:00Z", rvRef) {
		found = found || r == ReasonOverrideExpired
	}
	if !found {
		t.Fatal("the same override unrevoked lapses between the scans")
	}
}
