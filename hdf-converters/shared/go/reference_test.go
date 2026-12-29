package shared

import (
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tekuri "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

type referenceCase struct {
	Value  string `json:"value"`
	Member string `json:"member"`
	Go     bool   `json:"go"`
	Why    string `json:"why"`
}

func loadReferenceCases(t *testing.T) []referenceCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(getSharedDir(), "..", "reference-url-cases.json"))
	require.NoError(t, err)
	var table struct {
		Cases []referenceCase `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)
	return table.Cases
}

func assertReferenceMember(t *testing.T, value, member string, got hdf.Reference) {
	t.Helper()
	assert.Nil(t, got.URI)
	switch member {
	case "url":
		require.NotNil(t, got.URL)
		assert.Equal(t, value, *got.URL)
		assert.Nil(t, got.Ref)
	case "ref":
		require.NotNil(t, got.Ref)
		require.NotNil(t, got.Ref.String)
		assert.Equal(t, value, *got.Ref.String)
		assert.Nil(t, got.Ref.AnythingMapArray)
		assert.Nil(t, got.URL)
	default:
		t.Fatalf("unknown member %q", member)
	}
}

func TestReferenceFor_SchemeLessValueGoesToRef(t *testing.T) {
	assertReferenceMember(t, "access.redhat.com/downloads/content/package-browser", "ref",
		ReferenceFor("access.redhat.com/downloads/content/package-browser"))
	assertReferenceMember(t, "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "url",
		ReferenceFor("https://nvd.nist.gov/vuln/detail/CVE-2021-44228"))
}

func TestReferenceFor_SharedCases(t *testing.T) {
	sch := compileURIFormat(t)
	for _, c := range loadReferenceCases(t) {
		t.Run(c.Why, func(t *testing.T) {
			assertReferenceMember(t, c.Value, c.Member, ReferenceFor(c.Value))
			assert.Equal(t, c.Member == "url", IsAbsoluteURI(c.Value))
			assert.Equal(t, c.Go, sch.Validate(c.Value) == nil, "the table's go verdict")
		})
	}
}

func compileURIFormat(t *testing.T) *tekuri.Schema {
	t.Helper()
	c := tekuri.NewCompiler()
	c.AssertFormat()
	require.NoError(t, c.AddResource("uri.json", map[string]any{"type": "string", "format": "uri"}))
	sch, err := c.Compile("uri.json")
	require.NoError(t, err)
	return sch
}

// Built from URI fragments that sit on the boundaries where ajv-formats and Go's
// net/url disagree, so the random strings reach those branches often.
func referenceCorpus(n int) []string {
	parts := []string{
		"a", "1", ":", "/", "//", "[", "]", "::1", "v1.x", "%41", "%25", "%c3%a9", "%zz",
		"@", "?", "#", "https", "https://", "1.2.3.4", "01.2", "ff", ".", "-", ":80",
		"!", "'", "~", "fe80::1", "[::1]", "[v1.ab]", "[v1.a:b]", "[::ffff:1.2.3.4]",
		"user:pw@", "+", " ", "|", "\\", "é",
	}
	r := rand.New(rand.NewSource(678))
	out := make([]string, 0, n)
	for range n {
		var sb strings.Builder
		for range 1 + r.Intn(7) {
			sb.WriteString(parts[r.Intn(len(parts))])
		}
		out = append(out, sb.String())
	}
	return out
}

func TestReferenceFor_URLOnlyWhenGoValidatorAccepts(t *testing.T) {
	sch := compileURIFormat(t)
	values := referenceCorpus(200000)
	for _, c := range loadReferenceCases(t) {
		values = append(values, c.Value)
	}
	urls := 0
	for _, v := range values {
		if !IsAbsoluteURI(v) {
			continue
		}
		urls++
		require.NoError(t, sch.Validate(v), "helper chose url for %q", v)
	}
	assert.Positive(t, urls)
}

// The regex already rules these shapes out; the guards keep the host checks safe
// on their own.
func TestReferenceFor_HostGuards(t *testing.T) {
	assert.False(t, bracketedHostOK("[::1"))
	assert.False(t, portOK("8080"))
	assert.True(t, portOK(""))
	assert.True(t, portOK(":"))
}
