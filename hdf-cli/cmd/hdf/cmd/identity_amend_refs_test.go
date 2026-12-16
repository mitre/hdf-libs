package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeDoc marshals v, schema-validates it, and writes it to dir/name.
func writeDoc(t *testing.T, dir, name string, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	require.NoError(t, validateHDFDocument(data), name)
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func componentRefs(t *testing.T, path string) []string {
	t.Helper()
	var doc struct {
		Assessments []struct{ ComponentRef string } `json:"assessments"`
		Overrides   []struct{ ComponentRef string } `json:"overrides"`
		Contents    []struct{ ComponentRef string } `json:"contents"`
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &doc))
	var refs []string
	for _, a := range doc.Assessments {
		refs = append(refs, a.ComponentRef)
	}
	for _, o := range doc.Overrides {
		refs = append(refs, o.ComponentRef)
	}
	for _, c := range doc.Contents {
		refs = append(refs, c.ComponentRef)
	}
	return refs
}

// The systems are oscal-to-hdf's output for real SSPs, whose components carry the
// SSP's own uuids (FedRAMP's includes an uppercase one). The data flows and the
// plan, amendments and evidence references are built here, aimed at those ids,
// since no published source carries them.
func TestSystemAmend_KeepsEveryComponentIDAndReference(t *testing.T) {
	for _, ssp := range []string{"ssp-example.json", "ssp-fedramp.json"} {
		t.Run(ssp, func(t *testing.T) {
			dir := t.TempDir()
			sysFile := filepath.Join(dir, "system.json")
			_, stderr, err := executeCommand("convert", converterFixturePath(t, "oscal-to-hdf", "input/"+ssp), "-o", sysFile)
			require.NoError(t, err, stderr)

			sys := readSystemDoc(t, sysFile)
			ids := componentIDs(sys)
			require.GreaterOrEqual(t, len(ids), 4)
			flows := []any{
				map[string]any{"from": ids[0], "to": ids[1], "protocol": "https", "port": 443},
				map[string]any{"from": ids[1], "to": map[string]any{
					"systemRef": "https://cmdb.example.gov/systems/42", "componentId": ids[2]}},
			}
			sys["dataFlows"] = flows
			writeDoc(t, dir, "system.json", sys)
			flows = readSystemDoc(t, sysFile)["dataFlows"].([]any)

			ref := func(i int) *string { s := ids[i].(string); return &s }
			assessment := testhdf.Assessment("AU-1")
			assessment.ComponentRef = ref(1)
			override := testhdf.Override(hdf.OverrideTypeWaiver, "AU-1")
			override.ComponentRef = ref(2)
			content := testhdf.Content("results.json", hdf.HdfResults)
			content.ComponentRef = ref(3)
			referrers := []string{
				writeDoc(t, dir, "plan.json", testhdf.Plan("plan", assessment)),
				writeDoc(t, dir, "amendments.json", testhdf.Amendments("amendments", override)),
				writeDoc(t, dir, "evidence.json", testhdf.EvidencePackage("evidence", content)),
			}

			_, stderr, err = executeCommand("system", "set", sysFile, "--system-id", idSystem)
			require.NoError(t, err, stderr)
			_, stderr, err = executeCommand("system", "add-component", sameImage("alpine-3.20.trivy.cdx.json"),
				"--system", sysFile, "--system-id", idSystem)
			require.NoError(t, err, stderr)

			amended := readSystemDoc(t, sysFile)
			data, err := json.Marshal(amended)
			require.NoError(t, err)
			require.NoError(t, validateHDFDocument(data))
			after := componentIDs(amended)
			assert.Equal(t, ids, after[:len(ids)], "every existing componentId is kept byte for byte")
			assert.Equal(t, []any{alpineUnderSystem}, after[len(ids):], "only the added component gets a new id")
			assert.Equal(t, flows, amended["dataFlows"])

			present := map[any]bool{}
			for _, id := range after {
				present[id] = true
			}
			var refs []string
			for _, path := range referrers {
				refs = append(refs, componentRefs(t, path)...)
			}
			assert.Equal(t, []string{*ref(1), *ref(2), *ref(3)}, refs, "the plan, amendments and evidence references read back")
			for _, r := range refs {
				assert.True(t, present[r], "componentRef %s names a component of the amended system", r)
			}
			for _, c := range componentsOf(amended) {
				assert.Equal(t, idSystem, c["externalIds"].(map[string]any)["systemUUID"], c["name"])
			}
		})
	}
}
