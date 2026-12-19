package amend

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setClock pins the package clock for one test and restores the real one after.
func setClock(t *testing.T, instant string) {
	t.Helper()
	at, err := time.Parse(time.RFC3339, instant)
	require.NoError(t, err)
	Now = func() time.Time { return at }
	t.Cleanup(func() { Now = time.Now })
}

func TestVerifyAmendments_JudgesExpiryByThePackageClock(t *testing.T) {
	const doc = `{"name": "n", "overrides": [{
		"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "r",
		"appliedBy": {"type": "email", "identifier": "admin@example.com"},
		"appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]}`

	setClock(t, "2020-03-01T00:00:00Z")
	before, err := VerifyAmendments([]byte(doc))
	require.NoError(t, err)
	assert.Equal(t, 1, before.ValidOverrides, "in force on the clock's day")

	setClock(t, "2020-07-01T00:00:00Z")
	after, err := VerifyAmendments([]byte(doc))
	require.NoError(t, err)
	assert.Equal(t, 1, after.ExpiredCount, "lapsed by the clock's day")
}

func TestMergeAmendments_UndatedDocumentIsJudgedByThePackageClock(t *testing.T) {
	setClock(t, "2020-03-01T00:00:00Z")
	req := mergedAC1(t, []byte(minimalResults), `[
		{"type": "waiver", "requirementId": "AC-1", "status": "passed", "reason": "r",
		 "appliedBy": {"type": "email", "identifier": "admin@example.com"},
		 "appliedAt": "2020-01-01T00:00:00Z", "expiresAt": "2020-06-30T00:00:00Z"}]`)
	assert.Equal(t, "passed", req["effectiveStatus"], "the waiver is in force on the clock's day")
}
