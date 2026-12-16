package hdfutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// identityCases is ../testdata/identity-cases.json. The TypeScript peer reads the
// same file, and its expected UUIDs come from CPython's uuid module, so neither
// language is checked against itself.
type identityCases struct {
	DefaultNamespace struct {
		Namespace string `json:"namespace"`
		Input     string `json:"input"`
		UUID      string `json:"uuid"`
	} `json:"defaultNamespace"`
	Derive []struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Input     string `json:"input"`
		UUID      string `json:"uuid"`
	} `json:"derive"`
	Supplied []struct {
		Name    string `json:"name"`
		Input   string `json:"input"`
		UUID    string `json:"uuid"`
		Version int    `json:"version"`
		Valid   *bool  `json:"valid"`
		Error   string `json:"error"`
	} `json:"supplied"`
	Issuer []struct {
		Name      string `json:"name"`
		Input     string `json:"input"`
		Host      string `json:"host"`
		Namespace string `json:"namespace"`
		Valid     *bool  `json:"valid"`
		Error     string `json:"error"`
	} `json:"issuer"`
	IdentityKey []struct {
		Name      string         `json:"name"`
		Component map[string]any `json:"component"`
		Key       *string        `json:"key"`
	} `json:"identityKey"`
	ComponentID []struct {
		Name        string         `json:"name"`
		Seed        string         `json:"seed"`
		Component   map[string]any `json:"component"`
		ComponentID string         `json:"componentId"`
	} `json:"componentId"`
}

func loadIdentityCases(t *testing.T) identityCases {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "identity-cases.json"))
	require.NoError(t, err)
	var cases identityCases
	require.NoError(t, json.Unmarshal(raw, &cases))
	return cases
}

var rxV5 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestDefaultIdentityNamespace_IsTheURLNamespaceHashOfTheHDFCLIURL(t *testing.T) {
	c := loadIdentityCases(t)
	assert.Equal(t, c.DefaultNamespace.UUID, DefaultIdentityNamespace,
		"changing it re-identifies every component hdf has ever derived without a seed")
	got, err := DeriveUUIDv5(NamespaceURL, c.DefaultNamespace.Input)
	require.NoError(t, err)
	assert.Equal(t, DefaultIdentityNamespace, got)
}

func TestDeriveUUIDv5_MatchesAnIndependentImplementation(t *testing.T) {
	for _, tc := range loadIdentityCases(t).Derive {
		t.Run(tc.Name, func(t *testing.T) {
			got, err := DeriveUUIDv5(tc.Namespace, tc.Input)
			require.NoError(t, err)
			assert.Equal(t, tc.UUID, got)
			assert.Regexp(t, rxV5, got, "version 5, RFC 9562 variant, lowercase")
		})
	}
}

func TestDeriveUUIDv5_RefusesANamespaceThatIsNotAUUID(t *testing.T) {
	_, err := DeriveUUIDv5("hdf-cli", "x")
	assert.ErrorContains(t, err, `"hdf-cli"`)
}

func TestParseUUID_AcceptsEveryRFC9562VersionAndRefusesTheRest(t *testing.T) {
	cases := loadIdentityCases(t).Supplied
	require.Len(t, cases, 23)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, version, err := ParseUUID(tc.Input)
			if tc.Valid != nil && !*tc.Valid {
				require.NotEmpty(t, tc.Error, "every refusal names its reason")
				assert.ErrorContains(t, err, tc.Error)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.UUID, got)
			assert.Equal(t, tc.Version, version)
		})
	}
}

func TestIssuerNamespace_CanonicalizesTheHostAndRefusesAnythingElse(t *testing.T) {
	cases := loadIdentityCases(t).Issuer
	require.Len(t, cases, 21)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			host, hostErr := CanonicalIssuer(tc.Input)
			ns, nsErr := IssuerNamespace(tc.Input)
			if tc.Valid != nil && !*tc.Valid {
				require.NotEmpty(t, tc.Error, "every refusal names its reason")
				assert.ErrorContains(t, hostErr, tc.Error)
				assert.ErrorContains(t, nsErr, tc.Error)
				return
			}
			require.NoError(t, hostErr)
			require.NoError(t, nsErr)
			assert.Equal(t, tc.Host, host)
			assert.Equal(t, tc.Namespace, ns)
		})
	}
}

func TestComponentIdentityKey_FollowsTheSpecifiedFieldsPerType(t *testing.T) {
	cases := loadIdentityCases(t).IdentityKey
	require.Len(t, cases, 82)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			key, ok := ComponentIdentityKey(tc.Component)
			if tc.Key == nil {
				assert.False(t, ok, "no key, got %q", key)
				assert.Empty(t, key)
				return
			}
			assert.True(t, ok)
			assert.Equal(t, *tc.Key, key)
		})
	}
}

func TestComponentUUID_DerivesFromTheSeedAndTheIdentityKey(t *testing.T) {
	cases := loadIdentityCases(t).ComponentID
	require.Len(t, cases, 14)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			got, ok, err := ComponentUUID(tc.Seed, tc.Component)
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, tc.ComponentID, got)
		})
	}
}

func TestComponentUUID_ReportsAComponentWithNoIdentity(t *testing.T) {
	got, ok, err := ComponentUUID(DefaultIdentityNamespace, map[string]any{"type": "host", "name": "web01"})
	require.NoError(t, err)
	assert.False(t, ok, "a name alone never derives an id")
	assert.Empty(t, got)
}

func TestComponentUUID_RefusesASeedThatIsNotAUUID(t *testing.T) {
	_, _, err := ComponentUUID("not-a-uuid", map[string]any{"type": "host", "name": "h", "fqdn": "h.example.gov"})
	assert.Error(t, err)
}

// A Go caller may build the component map itself, so port arrives as an int as well
// as the float64 JSON decoding gives; a negative or fractional port identifies nothing.
func TestComponentIdentityKey_ReadsPortAsAnyWholeNumber(t *testing.T) {
	db := func(port any) map[string]any {
		return map[string]any{"type": "database", "name": "d", "host": "db01", "engine": "postgresql", "port": port}
	}
	for _, tc := range []struct {
		name string
		port any
		want string
	}{
		{"int", 5432, "database:host=db01&port=5432&engine=postgresql"},
		{"float64", float64(5432), "database:host=db01&port=5432&engine=postgresql"},
		{"negative int", -1, ""},
		{"fractional", 5432.5, ""},
		{"string", "5432", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, ok := ComponentIdentityKey(db(tc.port))
			assert.Equal(t, tc.want, key)
			assert.Equal(t, tc.want != "", ok)
		})
	}
}
