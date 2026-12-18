package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/same-image holds real Trivy and Grype output for one image, alpine:3.20
// on linux/amd64. Expected ids were computed with CPython's uuid.uuid5 under
// idSystem from containerImage:imageId=<the image id> and
// containerImage:purl=<the escaped purl>.
const (
	alpineImageID     = "sha256:bf8527eb54c3680e728d5b4b383a8ba730d72dae7236fbc8dff97ed6b224a731"
	alpinePURL        = "pkg:oci/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc?arch=amd64&repository_url=index.docker.io%2Flibrary%2Falpine"
	alpineUnderSystem = "dcfd87fc-714a-5a0f-b301-000dba26f9e8"
	alpinePURLUnder   = "26c48e30-e605-5762-89ed-98c5327402d5"
)

func sameImage(name string) string { return filepath.Join("testdata", "same-image", name) }

// runToDoc runs hdf with args plus -o <tmp> and returns the document it wrote.
func runToDoc(t *testing.T, args ...string) (map[string]any, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out.json")
	_, stderr, err := executeCommand(append(args, "-o", out)...)
	require.NoError(t, err, stderr)
	doc := readSystemDoc(t, out)
	data, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, validateHDFDocument(data))
	return doc, stderr
}

func onlyComponent(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	comps := componentsOf(doc)
	require.Len(t, comps, 1)
	return comps[0]
}

func TestSameImage_SBOMSystemAndScansShareTheComponentID(t *testing.T) {
	sys := []string{"--system-id", idSystem}
	for _, sbom := range []string{"alpine-3.20.trivy.cdx.json", "alpine-3.20.trivy.spdx.json"} {
		t.Run(sbom, func(t *testing.T) {
			doc, _ := runToDoc(t, append([]string{"system", "create", sameImage(sbom)}, sys...)...)
			c := onlyComponent(t, doc)
			assert.Equal(t, "containerImage", c["type"])
			assert.Equal(t, alpineImageID, c["imageId"])
			assert.Equal(t, map[string]any{"systemUUID": idSystem, "purl": alpinePURL}, c["externalIds"])
			assert.Equal(t, alpineUnderSystem, c["componentId"])
		})
	}
	for _, scan := range []string{"alpine-3.20.trivy.json", "alpine-3.20.grype.json"} {
		t.Run(scan, func(t *testing.T) {
			doc, _ := runToDoc(t, append([]string{"convert", sameImage(scan)}, sys...)...)
			c := onlyComponent(t, doc)
			assert.Equal(t, alpineImageID, c["imageId"])
			assert.Equal(t, alpineUnderSystem, c["componentId"])
		})
	}
}

// An SBOM without the image id falls back to its purl: the id is stable, but it
// cannot match a scan, which keys on the image id. The input is the real Trivy
// SBOM with the one ImageID property dropped.
func TestSameImage_SBOMWithoutTheImageIDIsKeyedByItsPURL(t *testing.T) {
	var bom map[string]any
	data, err := os.ReadFile(sameImage("alpine-3.20.trivy.cdx.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &bom))
	subject := bom["metadata"].(map[string]any)["component"].(map[string]any)
	var kept []any
	for _, p := range subject["properties"].([]any) {
		if p.(map[string]any)["name"] != "aquasecurity:trivy:ImageID" {
			kept = append(kept, p)
		}
	}
	require.Len(t, kept, len(subject["properties"].([]any))-1)
	subject["properties"] = kept
	in := filepath.Join(t.TempDir(), "sbom.cdx.json")
	data, err = json.Marshal(bom)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(in, data, 0o600))

	doc, _ := runToDoc(t, "system", "create", in, "--system-id", idSystem)
	c := onlyComponent(t, doc)
	assert.NotContains(t, c, "imageId")
	assert.Equal(t, alpinePURL, c["externalIds"].(map[string]any)["purl"])
	assert.Equal(t, alpinePURLUnder, c["componentId"])
}

func TestSameImage_SBOMWithNeitherImageIDNorPURLIsWarned(t *testing.T) {
	doc, stderr := runToDoc(t, "system", "create", sameImage("alpine-3.20.grype.cdx.json"), "--system-id", idSystem)
	c := onlyComponent(t, doc)
	assert.Equal(t, "containerImage", c["type"])
	assert.NotContains(t, c, "componentId")
	assert.Equal(t, map[string]any{"systemUUID": idSystem}, c["externalIds"])
	assert.Contains(t, stderr, `component "alpine" (containerImage) has none of its type's identity fields`)
}

func TestSameImage_AddComponentGivesTheScansID(t *testing.T) {
	base, _ := runToDoc(t, "system", "create", sameImage("alpine-3.20.grype.cdx.json"), "--system-id", idSystem)
	sysFile := filepath.Join(t.TempDir(), "system.json")
	data, err := json.Marshal(base)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(sysFile, data, 0o600))

	_, stderr, err := executeCommand("system", "add-component", sameImage("alpine-3.20.trivy.cdx.json"),
		"--system", sysFile, "--component-name", "alpine-amd64", "--system-id", idSystem)
	require.NoError(t, err, stderr)
	comps := componentsOf(readSystemDoc(t, sysFile))
	require.Len(t, comps, 2)
	assert.Equal(t, alpineUnderSystem, comps[1]["componentId"])
}

// Nessus: a system built from a scan's results identifies each host as converting
// the scan with the same --system-id does.
func TestSameHost_ResultsSystemAndScanShareComponentIDs(t *testing.T) {
	plain, _, err := convertNessus(t)
	require.NoError(t, err)
	for _, c := range componentsOf(plain) {
		delete(c, "componentId")
		delete(c, "externalIds")
	}
	results := filepath.Join(t.TempDir(), "results.json")
	data, err := json.Marshal(plain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(results, data, 0o600))

	sys, _ := runToDoc(t, "system", "create", results, "--system-id", cidSystem)
	scan, _, err := convertNessus(t, "--system-id", cidSystem)
	require.NoError(t, err)
	assert.Equal(t, nessusUnderSystem, componentIDs(sys))
	assert.Equal(t, nessusUnderSystem, componentIDs(scan))
}

// Each case drops whole elements from the real Trivy SPDX SBOM.
func TestSBOMComponent_SPDXContainerIdentityNeedsEachElement(t *testing.T) {
	subjectOf := func(doc map[string]any) map[string]any {
		for _, p := range doc["packages"].([]any) {
			if p.(map[string]any)["primaryPackagePurpose"] == "CONTAINER" {
				return p.(map[string]any)
			}
		}
		t.Fatal("no CONTAINER package")
		return nil
	}
	cases := []struct {
		name string
		drop func(doc map[string]any)
		want map[string]any
	}{
		{"as captured", func(map[string]any) {}, map[string]any{
			"type": "containerImage", "imageId": alpineImageID, "externalIds": map[string]any{"purl": alpinePURL}}},
		{"without the annotations", func(d map[string]any) { delete(subjectOf(d), "annotations") }, map[string]any{
			"type": "containerImage", "externalIds": map[string]any{"purl": alpinePURL}}},
		{"without the external refs", func(d map[string]any) { delete(subjectOf(d), "externalRefs") }, map[string]any{
			"type": "containerImage", "imageId": alpineImageID}},
		{"without the relationships", func(d map[string]any) { delete(d, "relationships") }, map[string]any{
			"type": "application"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			data, err := os.ReadFile(sameImage("alpine-3.20.trivy.spdx.json"))
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(data, &doc))
			tc.drop(doc)
			comp, err := buildSBOMComponent(doc, bomFormatSPDX, bomComponentBuildOpts{fileRef: "sbom.spdx.json"})
			require.NoError(t, err)
			got := map[string]any{"type": comp["type"]}
			for _, k := range []string{"imageId", "externalIds"} {
				if v, ok := comp[k]; ok {
					got[k] = v
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}
