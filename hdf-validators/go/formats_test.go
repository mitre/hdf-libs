package hdfvalidators

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// JSON Schema Validation 2020-12 §7.1: a format checks only the instance types it
// is defined for, so these string formats pass a number and leave it to "type".
func TestRegisterRFCFormats_ChecksStringsOnly(t *testing.T) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	RegisterRFCFormats(c)
	require.NoError(t, c.AddResource("urn:test:format", map[string]any{"format": "uuid"}))
	schema, err := c.Compile("urn:test:format")
	require.NoError(t, err)

	assert.NoError(t, schema.Validate(float64(42)))
	assert.NoError(t, schema.Validate("919108f7-52d1-4320-9bac-f847db4148a8"))
	require.Error(t, schema.Validate("919108f7-52d1-4320-9bac"))
	assert.Contains(t, schema.Validate("919108f7-52d1-4320-9bac").Error(), "invalid uuid")
}
