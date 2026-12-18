package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	appmcp "github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/tools"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// convertThroughMCP runs hdf_convert on the real in-process server, rooted at root.
func convertThroughMCP(t *testing.T, root string, args map[string]any) *sdkmcp.CallToolResult {
	t.Helper()
	t.Setenv("HDF_MCP_ROOT", root)
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	ctx := context.Background()
	s := appmcp.NewServer("test-version", appmcp.NewStderrLogger("error"))
	tools.RegisterAll(s)
	clientT, serverT := sdkmcp.NewInMemoryTransports()
	_, err := s.Connect(ctx, serverT, nil)
	require.NoError(t, err)
	cs, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "parity", Version: "1.0.0"}, nil).Connect(ctx, clientT, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{Name: "hdf_convert", Arguments: args})
	require.NoError(t, err)
	return res
}

func stageInRoot(t *testing.T, root, name, from string) {
	t.Helper()
	data, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(root, name), data, 0o600))
}

// The CLI and hdf_convert are two doors onto one id assignment: the same input and
// options give the same componentIds and the same recorded externalIds.
func TestConvertIDsAgreeWithMCP(t *testing.T) {
	cases := []struct {
		name string
		cli  []string
		mcp  map[string]any
		want []any
	}{
		{"systemId", []string{"--system-id", cidSystem}, map[string]any{"systemId": cidSystem}, nessusUnderSystem},
		{"uuidIssuer", []string{"--uuid-issuer", "https://Emass.USAF.gov/"}, map[string]any{"uuidIssuer": "https://Emass.USAF.gov/"}, nessusUnderIssuer},
		{"componentId on three hosts", []string{"--component-id", cidSupplied}, map[string]any{"componentId": cidSupplied}, nessusSalted},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliDoc, _, err := convertNessus(t, tc.cli...)
			require.NoError(t, err)

			root := t.TempDir()
			stageInRoot(t, root, "sample.nessus", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"))
			args := map[string]any{"source": map[string]any{"path": "sample.nessus"}, "output": "out.json"}
			for k, v := range tc.mcp {
				args[k] = v
			}
			res := convertThroughMCP(t, root, args)
			require.False(t, res.IsError, "%+v", res.Content)
			mcpDoc := readSystemDoc(t, filepath.Join(root, "out.json"))

			assert.Equal(t, tc.want, componentIDs(cliDoc))
			assert.Equal(t, componentIDs(cliDoc), componentIDs(mcpDoc))
			for i, c := range componentsOf(cliDoc) {
				assert.Equal(t, c["externalIds"], componentsOf(mcpDoc)[i]["externalIds"])
			}
		})
	}
}

// A batch is the MCP's bulk convert: componentId salts each file's ids the same way.
func TestConvertBulkIDsAgreeWithMCPBatch(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "out") + string(filepath.Separator)
	_, _, err := executeCommand(append(append([]string{"convert"}, bulkInputs(t)...), "-o", outDir, "--component-id", cidSupplied)...)
	require.NoError(t, err)

	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "in"), 0o750))
	inputs := bulkInputs(t)
	stageInRoot(t, root, "in/zero.webappsecurity.json", inputs[0])
	stageInRoot(t, root, "in/neuvector-mitre-heimdall.json", inputs[1])
	res := convertThroughMCP(t, root, map[string]any{"directory": "in", "outputDir": "out", "componentId": cidSupplied})
	require.False(t, res.IsError, "%+v", res.Content)

	for name, want := range map[string]string{
		"zero.webappsecurity.hdf.json":      niktoZeroSalted,
		"neuvector-mitre-heimdall.hdf.json": neuvectorHeimSalted,
	} {
		assert.Equal(t, want, bulkComponentID(t, outDir, name))
		assert.Equal(t, want, bulkComponentID(t, filepath.Join(root, "out"), name))
	}
}

// Random ids cannot agree between two runs, so the MCP tool is checked for what
// --uuid-v4 promises instead: a v4 id on every host and the system UUID recorded.
func TestConvertThroughMCP_UUIDV4GivesRandomIDsAndRecordsTheSystem(t *testing.T) {
	root := t.TempDir()
	stageInRoot(t, root, "sample.nessus", converterFixturePath(t, "nessus-to-hdf", "input/sample.nessus"))
	res := convertThroughMCP(t, root, map[string]any{"source": map[string]any{"path": "sample.nessus"}, "output": "out.json",
		"systemId": cidSystem, "uuidV4": true})
	require.False(t, res.IsError, "%+v", res.Content)
	doc := readFetchedDoc(t, filepath.Join(root, "out.json"))
	ids := componentIDs(doc)
	require.Len(t, ids, 3)
	for i, id := range ids {
		assertUUIDVersion(t, id, 4)
		assert.Equal(t, cidSystem, componentsOf(doc)[i]["externalIds"].(map[string]any)["systemUUID"])
	}
	assert.NotEqual(t, ids[0], ids[1])
}
