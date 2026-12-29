package tools

import (
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/loader"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// RegisterAll installs every HDF MCP tool on the server. It is the default
// surface and is passed to mcp.Run as the registration hook.
func RegisterAll(s *sdkmcp.Server) {
	RegisterSelected(s, nil)
}

// RegisterSelected installs only the named tools, sharing one loader (so the
// byte-bounded parsed-document cache is shared across tools). A nil or empty
// names slice installs every tool. Names are expected to be valid — resolve an
// operator-supplied spec through ResolveToolSelection first, which validates and
// orders them; an unrecognized name here is skipped rather than registered.
//
// Keeping the mcp package free of any dependency on this one, the wiring is
// injected: mcp never imports tools.
func RegisterSelected(s *sdkmcp.Server, names []string) {
	maxInput := mcpMaxInputSizeInt()
	// Publish the ceiling as the converters' process default here, not per call:
	// the SDK runs tools/call handlers concurrently, so a per-call write races
	// every converter's read of this documented set-once global. Registration
	// precedes the transport, and only hdf_convert reaches detection today.
	hdfutil.SetDefaultMaxInputSize(maxInput)
	ldr := loader.New(maxInput, 0, 0)
	if len(names) == 0 {
		names = canonicalToolOrder
	}
	for _, name := range names {
		if reg := registrarByName[name]; reg != nil {
			reg(s, ldr)
		}
	}
}
