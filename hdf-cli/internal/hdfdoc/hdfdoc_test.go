package hdfdoc

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	noTargetsJSON    = `{"baselines": []}`
	singleTargetJSON = `{"components": [{"name": "h1", "type": "host"}]}`
)

func TestApplyLabels(t *testing.T) {
	t.Run("apply labels to targets with no existing labels", func(t *testing.T) {
		input := `{
  "baselines": [],
  "components": [
    {"name": "host1", "type": "host"},
    {"name": "host2", "type": "host"}
  ]
}`
		labels := map[string]string{"env": "prod", "team": "security"}
		result, err := ApplyLabels([]byte(input), labels)
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(result, &doc))

		targets := doc["components"].([]interface{})
		for _, tRaw := range targets {
			target := tRaw.(map[string]interface{})
			targetLabels := target["labels"].(map[string]interface{})
			assert.Equal(t, "prod", targetLabels["env"])
			assert.Equal(t, "security", targetLabels["team"])
		}
	})

	t.Run("merge with existing labels", func(t *testing.T) {
		input := `{
  "components": [
    {"name": "host1", "type": "host", "labels": {"existing": "value"}}
  ]
}`
		labels := map[string]string{"env": "prod"}
		result, err := ApplyLabels([]byte(input), labels)
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(result, &doc))

		targets := doc["components"].([]interface{})
		target := targets[0].(map[string]interface{})
		targetLabels := target["labels"].(map[string]interface{})
		assert.Equal(t, "value", targetLabels["existing"])
		assert.Equal(t, "prod", targetLabels["env"])
	})

	t.Run("overwrite existing label key", func(t *testing.T) {
		input := `{
  "components": [
    {"name": "host1", "type": "host", "labels": {"env": "dev"}}
  ]
}`
		labels := map[string]string{"env": "prod"}
		result, err := ApplyLabels([]byte(input), labels)
		require.NoError(t, err)

		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal(result, &doc))

		targets := doc["components"].([]interface{})
		target := targets[0].(map[string]interface{})
		targetLabels := target["labels"].(map[string]interface{})
		assert.Equal(t, "prod", targetLabels["env"])
	})

	t.Run("no targets in document", func(t *testing.T) {
		input := noTargetsJSON
		labels := map[string]string{"env": "prod"}
		result, err := ApplyLabels([]byte(input), labels)
		require.NoError(t, err)
		// Should return unchanged
		assert.JSONEq(t, input, string(result))
	})

	t.Run("empty labels map is no-op", func(t *testing.T) {
		input := singleTargetJSON
		result, err := ApplyLabels([]byte(input), map[string]string{})
		require.NoError(t, err)
		assert.Equal(t, input, string(result))
	})

	t.Run("invalid JSON input", func(t *testing.T) {
		_, err := ApplyLabels([]byte("not json"), map[string]string{"k": "v"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse JSON")
	})

	t.Run("targets is not an array", func(t *testing.T) {
		input := `{"components": "not-an-array"}`
		_, err := ApplyLabels([]byte(input), map[string]string{"k": "v"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not an array")
	})
}

const (
	docSystemID   = "919108f7-52d1-4320-9bac-f847db4148a8"
	twoKeyedHosts = `{"components":[{"name":"web","type":"host","fqdn":"web-01.example.com"},{"name":"db","type":"host","fqdn":"db-01.example.com"}]}`
)

func TestAssignDocumentComponentIDs_DerivesFromSystemID(t *testing.T) {
	out, warnings, err := AssignDocumentComponentIDs([]byte(twoKeyedHosts), IDOptions{SystemID: docSystemID})
	require.NoError(t, err)
	assert.Empty(t, warnings)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out, &doc))
	comps := doc["components"].([]any)
	// CPython: uuid5(UUID(docSystemID), "host:fqdn=web-01.example.com"), and for db-01.
	assert.Equal(t, "e5a2ef2e-2bd6-5471-b099-30c59409721d", comps[0].(map[string]any)["componentId"])
	assert.Equal(t, "d661f2fe-966e-5884-84aa-3f67d267f457", comps[1].(map[string]any)["componentId"])
	assert.Equal(t, map[string]any{ExternalIDSystemUUID: docSystemID}, comps[0].(map[string]any)["externalIds"])
}

func TestAssignDocumentComponentIDs_ReturnsWarnings(t *testing.T) {
	out, warnings, err := AssignDocumentComponentIDs([]byte(singleTargetJSON), IDOptions{SystemID: docSystemID})
	require.NoError(t, err)
	assert.Equal(t, []string{`component "h1" (host) has none of its type's identity fields; no componentId was derived`}, warnings)
	assert.NotContains(t, string(out), `"componentId"`)
}

func TestAssignDocumentComponentIDs_RefusalHandsBackNoDocument(t *testing.T) {
	dup := `{"components":[{"name":"a","type":"host","fqdn":"web-01.example.com"},{"name":"b","type":"host","fqdn":"WEB-01.example.com"}]}`
	out, _, err := AssignDocumentComponentIDs([]byte(dup), IDOptions{SystemID: docSystemID})
	require.ErrorContains(t, err, `components "a" and "b" have the same identity`)
	assert.Nil(t, out)
}

// Stamping a document with nothing to stamp used to succeed and rewrite the file
// with no componentId anywhere — success reported for work not done.
func TestAssignDocumentComponentIDs_NoComponentsIsAnError(t *testing.T) {
	requests := map[string]IDOptions{
		"system id": {SystemID: docSystemID},
		"generate":  {Generate: true},
	}
	for docName, doc := range map[string]string{
		"no components field": `{"baselines":[]}`,
		"empty components":    `{"components":[]}`,
	} {
		for reqName, req := range requests {
			t.Run(docName+"/"+reqName, func(t *testing.T) {
				out, _, err := AssignDocumentComponentIDs([]byte(doc), req)
				require.ErrorIs(t, err, ErrNoComponents)
				assert.Nil(t, out, "a refused stamp must hand back no document")
			})
		}
	}
}

// The two no-components refusals are one sentence with one word changed, so a
// user who has met either recognizes the other.
func TestNoComponentsErrorsAgreeAcrossFields(t *testing.T) {
	_, _, cidErr := AssignDocumentComponentIDs([]byte(`{"components":[]}`), IDOptions{SystemID: docSystemID})
	require.Error(t, cidErr)
	assert.Equal(t, "document has no components to set componentId on", cidErr.Error())

	_, extErr := ApplyExternalIDs([]byte(`{"components":[]}`), map[string]string{"cmdb": "X"}, "")
	require.Error(t, extErr)
	assert.Equal(t, "document has no components to set external IDs on", extErr.Error())
	require.ErrorIs(t, extErr, ErrNoComponents)
}

// Callers that thread unset id options unconditionally (the MCP convert tool)
// must not be refused for a document that was never asked to carry one.
func TestAssignDocumentComponentIDs_NothingRequested(t *testing.T) {
	for _, in := range []string{singleTargetJSON, noTargetsJSON, "not json"} {
		out, warnings, err := AssignDocumentComponentIDs([]byte(in), IDOptions{RandomV4: true})
		require.NoError(t, err)
		assert.Empty(t, warnings)
		assert.Equal(t, in, string(out))
	}
}

func TestAssignDocumentComponentIDs_Errors(t *testing.T) {
	opts := IDOptions{SystemID: docSystemID}
	_, _, err := AssignDocumentComponentIDs([]byte("not json"), opts)
	require.ErrorContains(t, err, "failed to parse JSON")
	_, _, err = AssignDocumentComponentIDs([]byte(`{"components":"nope"}`), opts)
	require.ErrorContains(t, err, "not an array")
	_, _, err = AssignDocumentComponentIDs([]byte(`{"components":["nope"]}`), opts)
	assert.ErrorContains(t, err, "component at index 0 is not an object")
}

const twoComponentsWithIDs = `{"components":[
  {"name":"web","type":"host","externalIds":{"cmdb":"OLD","aws":"i-0abc"}},
  {"name":"db","type":"host"}
]}`

func externalIDsOf(t *testing.T, out []byte) []map[string]any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(out, &doc))
	comps := doc["components"].([]any)
	ids := make([]map[string]any, len(comps))
	for i, c := range comps {
		ids[i], _ = c.(map[string]any)["externalIds"].(map[string]any)
	}
	return ids
}

func TestApplyExternalIDs_MergesIntoEveryComponent(t *testing.T) {
	out, err := ApplyExternalIDs([]byte(twoComponentsWithIDs), map[string]string{"cmdb": "CI0012345", "emass": "1234"}, "")
	require.NoError(t, err)

	ids := externalIDsOf(t, out)
	assert.Equal(t, map[string]any{"cmdb": "CI0012345", "aws": "i-0abc", "emass": "1234"}, ids[0],
		"a named scheme is overwritten, an unnamed one kept, a new one added")
	assert.Equal(t, map[string]any{"cmdb": "CI0012345", "emass": "1234"}, ids[1])
}

func TestApplyExternalIDs_ComponentName(t *testing.T) {
	t.Run("only the named component is written", func(t *testing.T) {
		out, err := ApplyExternalIDs([]byte(twoComponentsWithIDs), map[string]string{"cmdb": "CI-DB"}, "db")
		require.NoError(t, err)
		ids := externalIDsOf(t, out)
		assert.Equal(t, "OLD", ids[0]["cmdb"])
		assert.Equal(t, map[string]any{"cmdb": "CI-DB"}, ids[1])
	})

	t.Run("no component by that name is an error", func(t *testing.T) {
		out, err := ApplyExternalIDs([]byte(twoComponentsWithIDs), map[string]string{"cmdb": "X"}, "cache")
		require.Error(t, err)
		assert.Nil(t, out)
		assert.Contains(t, err.Error(), `"cache"`)
	})
}

func TestApplyExternalIDs_NothingToWriteOnIsAnError(t *testing.T) {
	for name, doc := range map[string]string{
		"no components field": `{"baselines":[]}`,
		"empty components":    `{"components":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			out, err := ApplyExternalIDs([]byte(doc), map[string]string{"cmdb": "X"}, "")
			require.Error(t, err)
			assert.Nil(t, out)
			assert.Contains(t, err.Error(), "no components")
		})
	}
}

func TestApplyExternalIDs_Errors(t *testing.T) {
	ids := map[string]string{"cmdb": "X"}
	_, err := ApplyExternalIDs([]byte("not json"), ids, "")
	require.Error(t, err)
	_, err = ApplyExternalIDs([]byte(`{"components":"nope"}`), ids, "")
	require.Error(t, err)
	_, err = ApplyExternalIDs([]byte(`{"components":["nope"]}`), ids, "")
	require.Error(t, err)

	t.Run("no ids is a no-op", func(t *testing.T) {
		in := []byte(twoComponentsWithIDs)
		out, err := ApplyExternalIDs(in, nil, "")
		require.NoError(t, err)
		assert.Equal(t, in, out)
	})

	t.Run("a non-object externalIds is replaced", func(t *testing.T) {
		out, err := ApplyExternalIDs([]byte(`{"components":[{"name":"h","externalIds":null}]}`), ids, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"cmdb": "X"}, externalIDsOf(t, out)[0])
	})
}

func TestRemoveExternalIDs(t *testing.T) {
	t.Run("removes the scheme and keeps the rest", func(t *testing.T) {
		out, err := RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{"cmdb"}, "")
		require.NoError(t, err)
		ids := externalIDsOf(t, out)
		assert.Equal(t, map[string]any{"aws": "i-0abc"}, ids[0])
		assert.Nil(t, ids[1])
	})

	t.Run("an emptied map is dropped rather than left as {}", func(t *testing.T) {
		out, err := RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{"cmdb", "aws"}, "")
		require.NoError(t, err)
		assert.NotContains(t, string(out), "externalIds")
	})

	t.Run("a missing scheme is ignored", func(t *testing.T) {
		out, err := RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{"emass"}, "")
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"cmdb": "OLD", "aws": "i-0abc"}, externalIDsOf(t, out)[0])
	})

	t.Run("component name limits the removal", func(t *testing.T) {
		out, err := RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{"cmdb"}, "db")
		require.NoError(t, err)
		assert.Equal(t, "OLD", externalIDsOf(t, out)[0]["cmdb"])

		_, err = RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{"cmdb"}, "cache")
		require.Error(t, err)
	})

	t.Run("no schemes or no components is a no-op", func(t *testing.T) {
		in := []byte(twoComponentsWithIDs)
		out, err := RemoveExternalIDs(in, nil, "")
		require.NoError(t, err)
		assert.Equal(t, in, out)

		in = []byte(`{"baselines":[]}`)
		out, err = RemoveExternalIDs(in, []string{"cmdb"}, "")
		require.NoError(t, err)
		assert.Equal(t, in, out)
	})

	t.Run("errors", func(t *testing.T) {
		_, err := RemoveExternalIDs([]byte("not json"), []string{"cmdb"}, "")
		require.Error(t, err)
		_, err = RemoveExternalIDs([]byte(`{"components":"nope"}`), []string{"cmdb"}, "")
		require.Error(t, err)
		_, err = RemoveExternalIDs([]byte(`{"components":["nope"]}`), []string{"cmdb"}, "")
		require.Error(t, err)
	})
}

const twoComponentsSameName = `{"components":[
  {"name":"web","type":"host","externalIds":{"cmdb":"OLD"}},
  {"name":"web","type":"containerImage"}
]}`

// A name can repeat — componentId is identity, the name is a label — so a name
// matching several components selects no single one, and the flag's promise of
// one component cannot be kept.
func TestExternalIDs_AmbiguousComponentNameIsAnError(t *testing.T) {
	t.Run("ApplyExternalIDs", func(t *testing.T) {
		out, err := ApplyExternalIDs([]byte(twoComponentsSameName), map[string]string{"cmdb": "NEW"}, "web")
		require.Error(t, err)
		assert.Nil(t, out, "an ambiguous name must hand back no document")
		assert.Contains(t, err.Error(), `component name "web" matches 2 components`)
	})

	t.Run("RemoveExternalIDs", func(t *testing.T) {
		out, err := RemoveExternalIDs([]byte(twoComponentsSameName), []string{"cmdb"}, "web")
		require.Error(t, err)
		assert.Nil(t, out, "an ambiguous name must hand back no document")
		assert.Contains(t, err.Error(), `component name "web" matches 2 components`)
	})
}

func TestExternalIDs_RefuseTheRecordedIdentitySchemes(t *testing.T) {
	for _, scheme := range []string{ExternalIDSystemUUID, ExternalIDUUIDIssuer} {
		t.Run(scheme, func(t *testing.T) {
			out, err := ApplyExternalIDs([]byte(twoComponentsWithIDs), map[string]string{"cmdb": "X", scheme: "v"}, "")
			require.ErrorIs(t, err, ErrRecordedIdentityScheme)
			assert.Nil(t, out)
			assert.Contains(t, err.Error(), "externalIds."+scheme)

			out, err = RemoveExternalIDs([]byte(twoComponentsWithIDs), []string{scheme}, "")
			require.ErrorIs(t, err, ErrRecordedIdentityScheme)
			assert.Nil(t, out)
		})
	}
}
