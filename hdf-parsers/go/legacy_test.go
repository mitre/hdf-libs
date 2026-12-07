package hdfparsers_test

import (
	"testing"

	hdfparsers "github.com/mitre/hdf-libs/hdf-parsers/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLegacyRefUnion(t *testing.T) {
	t.Run("a non-empty string is the string arm", func(t *testing.T) {
		ref := hdfparsers.LegacyRefUnion("NIST SP 800-53")
		require.NotNil(t, ref)
		require.NotNil(t, ref.String)
		assert.Equal(t, "NIST SP 800-53", *ref.String)
		assert.Nil(t, ref.AnythingMapArray)
	})

	t.Run("an array of objects is the array arm", func(t *testing.T) {
		ref := hdfparsers.LegacyRefUnion([]any{map[string]any{"url": "https://example.test"}})
		require.NotNil(t, ref)
		require.Len(t, ref.AnythingMapArray, 1)
		assert.Equal(t, "https://example.test", ref.AnythingMapArray[0]["url"])
	})

	t.Run("nothing carried is absence, not a value", func(t *testing.T) {
		assert.Nil(t, hdfparsers.LegacyRefUnion(""))
		assert.Nil(t, hdfparsers.LegacyRefUnion([]any{}))
		assert.Nil(t, hdfparsers.LegacyRefUnion([]any{"not an object"}))
		assert.Nil(t, hdfparsers.LegacyRefUnion(nil))
		assert.Nil(t, hdfparsers.LegacyRefUnion(42))
	})
}

func TestLegacyReference(t *testing.T) {
	t.Run("a bare string becomes the ref", func(t *testing.T) {
		ref := hdfparsers.LegacyReference("AC-2")
		require.NotNil(t, ref)
		require.NotNil(t, ref.Ref)
		assert.Equal(t, "AC-2", *ref.Ref.String)
	})

	t.Run("an object carries ref, url and uri together", func(t *testing.T) {
		ref := hdfparsers.LegacyReference(map[string]any{
			"ref": "AC-2", "url": "https://example.test/u", "uri": "urn:example:1",
		})
		require.NotNil(t, ref)
		assert.Equal(t, "AC-2", *ref.Ref.String)
		assert.Equal(t, "https://example.test/u", *ref.URL)
		assert.Equal(t, "urn:example:1", *ref.URI)
	})

	t.Run("url alone is enough", func(t *testing.T) {
		ref := hdfparsers.LegacyReference(map[string]any{"url": "https://example.test/u"})
		require.NotNil(t, ref)
		assert.Nil(t, ref.Ref)
		assert.Equal(t, "https://example.test/u", *ref.URL)
	})

	t.Run("an element carrying nothing is dropped", func(t *testing.T) {
		assert.Nil(t, hdfparsers.LegacyReference(""))
		assert.Nil(t, hdfparsers.LegacyReference(map[string]any{}))
		assert.Nil(t, hdfparsers.LegacyReference(map[string]any{"ref": "", "url": "", "uri": ""}))
		assert.Nil(t, hdfparsers.LegacyReference(map[string]any{"unknown": "x"}))
		assert.Nil(t, hdfparsers.LegacyReference(nil))
	})
}

func TestLegacySupportedPlatform(t *testing.T) {
	t.Run("InSpec's hyphenated keys all land", func(t *testing.T) {
		sp, has := hdfparsers.LegacySupportedPlatform(map[string]any{
			"platform": "linux", "platform-family": "redhat",
			"platform-name": "rhel", "release": "9.4",
		})
		require.True(t, has)
		assert.Equal(t, "linux", *sp.Platform)
		assert.Equal(t, "redhat", *sp.PlatformFamily)
		assert.Equal(t, "rhel", *sp.PlatformName)
		assert.Equal(t, "9.4", *sp.Release)
	})

	t.Run("camelCase keys are not what InSpec writes", func(t *testing.T) {
		sp, has := hdfparsers.LegacySupportedPlatform(map[string]any{"platformFamily": "redhat"})
		assert.False(t, has)
		assert.Nil(t, sp.PlatformFamily)
	})

	t.Run("one key is enough, and empty values carry nothing", func(t *testing.T) {
		_, has := hdfparsers.LegacySupportedPlatform(map[string]any{"release": "9.4"})
		assert.True(t, has)
		_, empty := hdfparsers.LegacySupportedPlatform(map[string]any{"platform": "", "release": ""})
		assert.False(t, empty)
		_, none := hdfparsers.LegacySupportedPlatform(map[string]any{})
		assert.False(t, none)
	})
}
