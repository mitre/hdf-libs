package schemas

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForVersion(t *testing.T) {
	for _, version := range []string{"15.0.7", "15.1.4", "15.2.5"} {
		raw, err := ForVersion(version)
		require.NoError(t, err, version)
		var schema struct {
			Schema string `json:"$schema"`
		}
		require.NoError(t, json.Unmarshal(raw, &schema))
		assert.Equal(t, "http://json-schema.org/draft-07/schema#", schema.Schema, version)
	}
	_, err := ForVersion("15.0.6")
	assert.Error(t, err, "only the vendored versions are embedded")
	_, err = ForVersion("../provenance")
	assert.Error(t, err, "the embed holds the dependency-scanning schemas only")
}
