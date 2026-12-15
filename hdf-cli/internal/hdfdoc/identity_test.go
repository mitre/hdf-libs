package hdfdoc

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Expected ids below were computed with CPython's uuid.uuid5, independently of
// hdfutil, from the identity keys host:fqdn=web01.example.gov and
// cloudAccount:provider=aws&accountId=123456789012.
const (
	testSystemID        = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
	suppliedComponentID = "9b2f6c3e-1a4d-4e8b-9c7f-2d5e8a1b3c4d"
	hostUnderSystem     = "683e26af-bcd1-56da-b583-cb1e94dd4509"
	acctUnderSystem     = "1b1890cc-5086-5a58-ab55-633d730278d4"
	hostUnderIssuer     = "0ad8ffad-f009-532a-92d7-ae277f3746a8"
	acctUnderIssuer     = "dfcf5cc0-d127-54d5-9f6e-73e0b3454225"
	hostUnseeded        = "115350e1-a875-5b0c-a871-9290787673d5"
	acctUnseeded        = "bb640e99-6e5e-515a-9003-b6e823c72b02"
	hostUnderCompID     = "0ff58035-3519-5f66-a1b5-251caaff348e"
	acctUnderCompID     = "8a4d5241-816c-5bb4-b750-a7c50ca081a5"
)

func hostAndAccount() []map[string]any {
	return []map[string]any{
		{"name": "web01", "type": "host", "fqdn": "web01.example.gov"},
		{"name": "AWS Account 123456789012", "type": "cloudAccount", "provider": "aws", "accountId": "123456789012"},
	}
}

func idsOf(components []map[string]any) []any {
	out := make([]any, len(components))
	for i, c := range components {
		out[i] = c["componentId"]
	}
	return out
}

func requireVersion(t *testing.T, id string, version uuid.Version) {
	t.Helper()
	u, err := uuid.Parse(id)
	require.NoError(t, err)
	assert.Equal(t, version, u.Version(), id)
	assert.Equal(t, uuid.RFC4122, u.Variant(), id)
}

func TestParseIDFlag_NormalizesAndReportsVersion(t *testing.T) {
	for version, in := range map[int]string{
		1: "C232AB00-9414-11EC-B3C8-9F6BDECED846",
		4: "urn:uuid:919108f7-52d1-4320-9bac-f847db4148a8",
		5: "urn:UUID:2ED6657D-E927-568B-95E1-2665A8AEA6A2",
		7: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
	} {
		got, v, err := ParseIDFlag("--system-id", in)
		require.NoError(t, err, in)
		assert.Equal(t, version, v, in)
		assert.Regexp(t, `^[0-9a-f-]{36}$`, got)
	}
}

func TestParseIDFlag_RefusalsNameTheFlagAndTheFinding(t *testing.T) {
	cases := map[string]string{
		"00000000-0000-0000-0000-000000000000": "Nil or Max",
		"ffffffff-ffff-ffff-ffff-ffffffffffff": "Nil or Max",
		"919108f7-52d1-4320-0bac-f847db4148a8": "variant",
		"919108f7-52d1-0320-9bac-f847db4148a8": "version 0",
		"not-a-uuid":                           "not a UUID",
	}
	for in, want := range cases {
		_, _, err := ParseIDFlag("--component-id", in)
		require.Error(t, err, in)
		assert.Contains(t, err.Error(), "--component-id", in)
		assert.Contains(t, err.Error(), want, in)
	}
}

func TestParseIDFlag_PointsAURLAtUUIDIssuer(t *testing.T) {
	for _, in := range []string{"https://emass.usaf.gov", "emass.usaf.gov"} {
		_, _, err := ParseIDFlag("--system-id", in)
		require.Error(t, err, in)
		assert.Contains(t, err.Error(), "--uuid-issuer", in)
	}
	_, _, err := ParseIDFlag("--system-id", "not-a-uuid")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "--uuid-issuer")
}

func TestAssignComponentIDs_SeedPrecedence(t *testing.T) {
	cases := []struct {
		name string
		opts IDOptions
		want []any
	}{
		{"system id", IDOptions{SystemID: testSystemID}, []any{hostUnderSystem, acctUnderSystem}},
		{"issuer", IDOptions{Issuer: "emass.usaf.gov"}, []any{hostUnderIssuer, acctUnderIssuer}},
		{"system id over issuer", IDOptions{SystemID: testSystemID, Issuer: "emass.usaf.gov"}, []any{hostUnderSystem, acctUnderSystem}},
		{"unseeded generate", IDOptions{Generate: true}, []any{hostUnseeded, acctUnseeded}},
		{"component id salts several", IDOptions{ComponentID: suppliedComponentID}, []any{hostUnderCompID, acctUnderCompID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comps := hostAndAccount()
			_, err := AssignComponentIDs(comps, tc.opts)
			require.NoError(t, err)
			assert.Equal(t, tc.want, idsOf(comps))
		})
	}
}

func TestAssignComponentIDs_NothingRequestedChangesNothing(t *testing.T) {
	comps := hostAndAccount()
	warnings, err := AssignComponentIDs(comps, IDOptions{})
	require.NoError(t, err)
	assert.Empty(t, warnings)
	assert.Equal(t, hostAndAccount(), comps)

	comps = hostAndAccount()
	_, err = AssignComponentIDs(comps, IDOptions{RandomV4: true})
	require.NoError(t, err)
	assert.Equal(t, []any{nil, nil}, idsOf(comps), "--uuid-v4 alone requests no component ids")
}

func TestAssignComponentIDs_UnseededWarnsThatIDsRepeat(t *testing.T) {
	warnings, err := AssignComponentIDs(hostAndAccount(), IDOptions{Generate: true})
	require.NoError(t, err)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], "--system-id")
	assert.Contains(t, warnings[0], "--uuid-issuer")

	warnings, err = AssignComponentIDs(hostAndAccount(), IDOptions{SystemID: testSystemID})
	require.NoError(t, err)
	assert.Empty(t, warnings)
}

func TestAssignComponentIDs_NeverOverwritesAnExistingID(t *testing.T) {
	existing := "c232ab00-9414-11ec-b3c8-9f6bdeced846"
	comps := hostAndAccount()
	comps[0]["componentId"] = existing
	_, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID})
	require.NoError(t, err)
	assert.Equal(t, []any{existing, acctUnderSystem}, idsOf(comps))
}

func TestAssignComponentIDs_NoIdentityFieldWarnsAndAssignsNothing(t *testing.T) {
	comps := []map[string]any{
		{"name": "JFrog Xray Scan", "type": "application"},
		{"name": "web01", "type": "host", "fqdn": "web01.example.gov"},
	}
	warnings, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID})
	require.NoError(t, err)
	assert.Equal(t, []any{nil, hostUnderSystem}, idsOf(comps))
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], `"JFrog Xray Scan"`)
	assert.Contains(t, warnings[0], "application")
}

func TestAssignComponentIDs_RefusesTwoComponentsWithOneIdentity(t *testing.T) {
	comps := []map[string]any{
		{"name": "a", "type": "host", "fqdn": "web01.example.gov"},
		{"name": "b", "type": "host", "fqdn": "WEB01.example.gov."},
	}
	_, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"a"`)
	assert.Contains(t, err.Error(), `"b"`)
	assert.Equal(t, []any{nil, nil}, idsOf(comps), "nothing is written when the assignment is refused")
}

func TestAssignComponentIDs_RefusesADerivedIDAnotherComponentAlreadyHolds(t *testing.T) {
	comps := hostAndAccount()
	comps[1]["componentId"] = hostUnderSystem
	_, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), hostUnderSystem)
}

func TestAssignComponentIDs_ComponentID(t *testing.T) {
	t.Run("one component stores it verbatim", func(t *testing.T) {
		comps := []map[string]any{{"name": "JFrog Xray Scan", "type": "application"}}
		_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID})
		require.NoError(t, err)
		assert.Equal(t, []any{suppliedComponentID}, idsOf(comps))
	})
	t.Run("one component with a different id is refused", func(t *testing.T) {
		comps := []map[string]any{{"name": "h", "type": "host", "componentId": hostUnderSystem}}
		_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID})
		require.Error(t, err)
		assert.Contains(t, err.Error(), hostUnderSystem)
	})
	t.Run("one component already carrying it is unchanged", func(t *testing.T) {
		comps := []map[string]any{{"name": "h", "type": "host", "componentId": suppliedComponentID}}
		_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID})
		require.NoError(t, err)
	})
	t.Run("several with a system seed is refused, naming the count", func(t *testing.T) {
		for _, opts := range []IDOptions{
			{ComponentID: suppliedComponentID, SystemID: testSystemID},
			{ComponentID: suppliedComponentID, Issuer: "emass.usaf.gov"},
		} {
			comps := hostAndAccount()
			_, err := AssignComponentIDs(comps, opts)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "2 components")
			assert.Equal(t, []any{nil, nil}, idsOf(comps))
		}
	})
	t.Run("one component of a many-document run is salted", func(t *testing.T) {
		comps := []map[string]any{{"name": "web01", "type": "host", "fqdn": "web01.example.gov"}}
		_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID, ManyDocuments: true})
		require.NoError(t, err)
		assert.Equal(t, []any{hostUnderCompID}, idsOf(comps))
	})
	t.Run("one with a system seed stores it verbatim", func(t *testing.T) {
		comps := []map[string]any{{"name": "web01", "type": "host", "fqdn": "web01.example.gov"}}
		_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID, SystemID: testSystemID})
		require.NoError(t, err)
		assert.Equal(t, []any{suppliedComponentID}, idsOf(comps))
	})
}

func TestAssignComponentIDs_RandomV4(t *testing.T) {
	comps := append(hostAndAccount(), map[string]any{"name": "JFrog Xray Scan", "type": "application"})
	warnings, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID, RandomV4: true})
	require.NoError(t, err)
	assert.Empty(t, warnings, "random ids need no identity field")
	seen := map[string]bool{}
	for _, c := range comps {
		id := c["componentId"].(string)
		requireVersion(t, id, 4)
		assert.False(t, seen[id])
		seen[id] = true
	}
}

func TestAssignComponentIDs_RecordsTheSuppliedIdentity(t *testing.T) {
	comps := hostAndAccount()
	comps[0]["externalIds"] = map[string]any{"cmdb": "A-1"}
	_, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID, Issuer: "emass.usaf.gov"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"cmdb": "A-1", "systemUUID": testSystemID, "uuidIssuer": "emass.usaf.gov"}, comps[0]["externalIds"])
	assert.Equal(t, map[string]any{"systemUUID": testSystemID, "uuidIssuer": "emass.usaf.gov"}, comps[1]["externalIds"])

	comps = hostAndAccount()
	_, err = AssignComponentIDs(comps, IDOptions{Generate: true})
	require.NoError(t, err)
	assert.Nil(t, comps[0]["externalIds"], "nothing supplied, nothing recorded")
}

func TestAssignComponentIDs_RefusesADifferentRecordedIdentity(t *testing.T) {
	comps := hostAndAccount()
	comps[1]["externalIds"] = map[string]any{"systemUUID": hostUnderSystem}
	_, err := AssignComponentIDs(comps, IDOptions{SystemID: testSystemID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "systemUUID")
	assert.Contains(t, err.Error(), hostUnderSystem)
	assert.Nil(t, comps[0]["componentId"], "nothing is written when the assignment is refused")
}

func TestNewSystemID(t *testing.T) {
	got, err := NewSystemID(IDOptions{SystemID: testSystemID, RandomV4: true})
	require.NoError(t, err)
	assert.Equal(t, testSystemID, got, "a supplied id is kept")

	for _, opts := range []IDOptions{{}, {Issuer: "emass.usaf.gov"}, {Generate: true}} {
		a, err := NewSystemID(opts)
		require.NoError(t, err)
		b, err := NewSystemID(opts)
		require.NoError(t, err)
		requireVersion(t, a, 5)
		assert.NotEqual(t, a, b, "an unsupplied system id is unique per run")
	}

	got, err = NewSystemID(IDOptions{RandomV4: true})
	require.NoError(t, err)
	requireVersion(t, got, 4)
}

func TestAssignAddedComponentIDs_LeavesTheExistingComponentsAlone(t *testing.T) {
	existing := []map[string]any{{"name": "old", "type": "host", "fqdn": "old.example.gov"}}
	added := hostAndAccount()
	_, err := AssignAddedComponentIDs(added, existing, IDOptions{SystemID: testSystemID})
	require.NoError(t, err)
	assert.Equal(t, []any{hostUnderSystem, acctUnderSystem}, idsOf(added))
	assert.Equal(t, []map[string]any{{"name": "old", "type": "host", "fqdn": "old.example.gov"}}, existing)
}

func TestAssignAddedComponentIDs_RefusesAnIDAnExistingComponentHolds(t *testing.T) {
	existing := []map[string]any{{"name": "web01 (first add)", "type": "host", "componentId": hostUnderSystem}}
	added := hostAndAccount()
	_, err := AssignAddedComponentIDs(added, existing, IDOptions{SystemID: testSystemID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"web01 (first add)"`)
	assert.Contains(t, err.Error(), `"web01"`)
	assert.Equal(t, []any{nil, nil}, idsOf(added))
}

func TestAssignComponentIDs_ComponentIDSaltRefusedUnderRandomV4(t *testing.T) {
	comps := hostAndAccount()
	_, err := AssignComponentIDs(comps, IDOptions{ComponentID: suppliedComponentID, RandomV4: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--uuid-v4")
}

var testNames = IDNames{SystemID: "systemId", ComponentID: "componentId", Issuer: "uuidIssuer", RandomV4: "uuidV4"}

func TestForManyDocuments(t *testing.T) {
	const cid = "9b2f6c3e-1a4d-4e8b-9c7f-2d5e8a1b3c4d"
	seedOnly := IDOptions{SystemID: "919108f7-52d1-4320-9bac-f847db4148a8"}
	got, err := seedOnly.ForManyDocuments(testNames, "a batch", "file")
	require.NoError(t, err)
	assert.Equal(t, seedOnly, got, "without a componentId nothing changes")

	got, err = IDOptions{ComponentID: cid}.ForManyDocuments(testNames, "a batch", "file")
	require.NoError(t, err)
	assert.Equal(t, IDOptions{ComponentID: cid, ManyDocuments: true}, got)

	for _, o := range []IDOptions{{ComponentID: cid, SystemID: seedOnly.SystemID}, {ComponentID: cid, Issuer: "emass.usaf.gov"}} {
		_, err = o.ForManyDocuments(testNames, "a batch", "file")
		require.EqualError(t, err, "componentId names one component, but a batch writes one document per file; "+
			"their componentIds are derived from systemId or uuidIssuer, so drop componentId")
	}
	_, err = IDOptions{ComponentID: cid, RandomV4: true}.ForManyDocuments(testNames, "a batch", "file")
	require.EqualError(t, err, "componentId would salt each file's componentIds, but uuidV4 asks for random ones; give one of them")
}
