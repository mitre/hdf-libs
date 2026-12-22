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

// applyThroughMCP runs hdf_apply_amendment on the real in-process server and
// returns the merged document it wrote, or the tool's refusal.
func applyThroughMCP(t *testing.T, root, results, amendments, output string) (merged []byte, refused bool) {
	t.Helper()
	ctx := context.Background()
	s := appmcp.NewServer("test-version", appmcp.NewStderrLogger("error"))
	tools.RegisterAll(s)
	clientT, serverT := sdkmcp.NewInMemoryTransports()
	_, err := s.Connect(ctx, serverT, nil)
	require.NoError(t, err)
	cs, err := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "parity", Version: "1.0.0"}, nil).Connect(ctx, clientT, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = cs.Close() })

	res, err := cs.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "hdf_apply_amendment",
		Arguments: map[string]any{
			"results":    map[string]any{"path": results},
			"amendments": map[string]any{"path": amendments},
			"output":     output,
		},
	})
	require.NoError(t, err)
	if res.IsError {
		return nil, true
	}
	merged, err = os.ReadFile(filepath.Join(root, output))
	require.NoError(t, err)
	return merged, false
}

// The CLI and the MCP tool are two doors onto one apply, so on the same input
// they must accept the same amendments and write the same document, including
// for a results file that records no timestamp.
func TestAmendApplyAgreesWithMCPOnAnUndatedDocument(t *testing.T) {
	cases := []struct {
		name       string
		amendments string
		refused    bool
	}{
		{"an override not yet expired is applied by both", farFutureWaiver, false},
		{"an expired override is refused by both", `{
			"name": "lapsed",
			"overrides": [{
				"type": "waiver",
				"requirementId": "AC-1",
				"status": "passed",
				"reason": "Risk accepted pending remediation",
				"appliedBy": {"type": "email", "identifier": "admin@example.com"},
				"appliedAt": "2019-01-01T00:00:00Z",
				"expiresAt": "2020-01-01T00:00:00Z"
			}]
		}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("HDF_MCP_ROOT", root)
			t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
			resultsPath := filepath.Join(root, "results.json")
			amendPath := filepath.Join(root, "amend.json")
			require.NoError(t, os.WriteFile(resultsPath, []byte(resultsWithTimestamp(t, "", false)), 0o600))
			require.NoError(t, os.WriteFile(amendPath, []byte(tc.amendments), 0o600))

			cliOut := filepath.Join(root, "cli.json")
			cliErr := runAmendApply(nil, resultsPath, amendPath, cliOut, false)
			mcpMerged, mcpRefused := applyThroughMCP(t, root, "results.json", "amend.json", "mcp.json")

			assert.Equal(t, tc.refused, cliErr != nil, "CLI verdict: %v", cliErr)
			assert.Equal(t, tc.refused, mcpRefused, "MCP verdict")
			if tc.refused || cliErr != nil || mcpRefused {
				return
			}
			cliMerged, err := os.ReadFile(cliOut)
			require.NoError(t, err)
			assert.JSONEq(t, string(cliMerged), string(mcpMerged), "the CLI and the MCP tool must write the same document")
		})
	}
}
