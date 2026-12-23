package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/handle"
)

const (
	idTestSystem   = "919108f7-52d1-4320-9bac-f847db4148a8"
	idTestSupplied = "9b2f6c3e-1a4d-4e8b-9c7f-2d5e8a1b3c4d"
)

// Each identity argument is checked before any input is read, and the refusal
// names the argument as an MCP caller gives it, never the CLI flag.
func TestHdfConvert_IdentityRefusalsNameTheArguments(t *testing.T) {
	cases := map[string]struct {
		in   convertInput
		want string
	}{
		"bad systemId":        {convertInput{SystemID: "CI0012345"}, "invalid systemId:"},
		"issuer as systemId":  {convertInput{SystemID: "emass.usaf.gov"}, "use uuidIssuer"},
		"bad componentId":     {convertInput{ComponentID: "CI0012345"}, "invalid componentId:"},
		"bad uuidIssuer":      {convertInput{UUIDIssuer: "https://emass.usaf.gov/path"}, "invalid uuidIssuer:"},
		"uuidV4 on its own":   {convertInput{UUIDV4: true}, "uuidV4 says how to create componentIds; also give one of systemId, uuidIssuer, componentId"},
		"seed and many hosts": {convertInput{SystemID: idTestSystem, ComponentID: idTestSupplied}, "componentId names one component, but the output has 3 components; each one's id is derived from systemId or uuidIssuer, so drop componentId"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HDF_MCP_ROOT", t.TempDir())
			t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
			writeInRoot(t, "sample.nessus", nessusSample(t))
			tc.in.Source = &handle.Source{Path: "sample.nessus"}
			tc.in.Output = "out.json"
			res, _ := callConvert(t, tc.in)
			if res == nil || !res.IsError {
				t.Fatalf("want a refusal containing %q, got %+v", tc.want, res)
			}
			if txt := payloadText(t, res); !strings.Contains(txt, tc.want) || strings.Contains(txt, "--") {
				t.Fatalf("refusal = %s, want %q and no CLI flag", txt, tc.want)
			}
			if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json")); !os.IsNotExist(err) {
				t.Fatal("a refused conversion must not write a file")
			}
		})
	}
}

// A batch writes one document per file, so componentId with a seed or uuidV4 is
// refused before any file is converted, as for a CLI bulk convert.
func TestHdfConvert_Batch_ComponentIDRefusalsComeBeforeConverting(t *testing.T) {
	for want, in := range map[string]convertInput{
		"componentId names one component, but a batch convert writes one document per file": {SystemID: idTestSystem},
		"componentId would salt each file's componentIds, but uuidV4 asks for random ones":  {UUIDV4: true},
	} {
		t.Setenv("HDF_MCP_ROOT", t.TempDir())
		t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
		stageMixedBatch(t)
		in.Directory, in.OutputDir, in.ComponentID = "in", "out", idTestSupplied
		res, out := callConvert(t, in)
		assertArgError(t, res, want)
		if len(out.Batch) != 0 {
			t.Errorf("a refused batch must report no per-file entries: %+v", out.Batch)
		}
		if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out")); !os.IsNotExist(err) {
			t.Error("a refused batch must not create the output directory")
		}
	}
}

func nessusSample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "hdf-converters", "converters", "nessus-to-hdf", "fixtures", "input", "sample.nessus"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
