package tools

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/mcperr"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestGuardFileSize(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "doc.json")
	if err := os.WriteFile(p, make([]byte, 300), 0o600); err != nil {
		t.Fatal(err)
	}
	if terr := guardFileSize(p, "doc.json", "source", 100); terr == nil || terr.Code != mcperr.TooLarge {
		t.Fatalf("300-byte file over a 100 limit must be TOO_LARGE, got %v", terr)
	}
	if terr := guardFileSize(p, "doc.json", "source", 1000); terr != nil {
		t.Fatalf("300-byte file under a 1000 limit must pass, got %v", terr)
	}
	if terr := guardFileSize(filepath.Join(root, "nope.json"), "nope.json", "source", 1000); terr == nil || terr.Code != mcperr.DocumentNotFound {
		t.Fatalf("missing file must be DOCUMENT_NOT_FOUND, got %v", terr)
	}
}

func TestMcpMaxInputSize_Env(t *testing.T) {
	t.Setenv("HDF_MCP_MAX_SIZE", "1234")
	if got := mcpMaxInputSize(); got != 1234 {
		t.Fatalf("env override = %d, want 1234", got)
	}
	t.Setenv("HDF_MCP_MAX_SIZE", "garbage")
	if got := mcpMaxInputSize(); got != int64(hdfutil.DefaultMaxInputSize) {
		t.Fatalf("garbage env must fall back to the default, got %d", got)
	}
	t.Setenv("HDF_MCP_MAX_SIZE", "")
	if got := mcpMaxInputSize(); got != int64(hdfutil.DefaultMaxInputSize) {
		t.Fatalf("unset env must use the default, got %d", got)
	}
}

// HDF_MCP_MAX_SIZE parses as int64 but several callers need an int. Narrowing
// must be bounded, or a value past int32 wraps on a 32-bit build and yields a
// ceiling smaller than the caller asked for — or a negative one.
func TestMCPMaxInputSizeInt_ClampsToABoundedInt(t *testing.T) {
	t.Setenv("HDF_MCP_MAX_SIZE", "9223372036854775807")
	if got := mcpMaxInputSizeInt(); got != math.MaxInt32 {
		t.Fatalf("a value past int32 must clamp to the documented ceiling, got %d", got)
	}
	t.Setenv("HDF_MCP_MAX_SIZE", "1234")
	if got := mcpMaxInputSizeInt(); got != 1234 {
		t.Fatalf("a value that fits must pass through, got %d", got)
	}
	t.Setenv("HDF_MCP_MAX_SIZE", "0")
	if got := mcpMaxInputSizeInt(); got != hdfutil.DefaultMaxInputSize {
		t.Fatalf("a rejected value must fall back to the default, got %d", got)
	}
}

// The server publishes its ceiling as the converters' process default once, at
// registration. Auto-detection and every converter's size guard resolve that
// default, so without it they would sit at the built-in value while rawInput
// validated against HDF_MCP_MAX_SIZE — the two disagreeing about one document.
// It is published at install, not per call, because the SDK hands every
// tools/call to jsonrpc2.Async: concurrent handlers writing this global race
// every converter's read of it, which the race detector reports.
func TestRegisterSelected_PublishesTheCeilingAsTheProcessDefault(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	hdfutil.SetDefaultMaxInputSize(0)
	t.Setenv("HDF_MCP_MAX_SIZE", "4242")

	s := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil)
	RegisterSelected(s, nil)
	if got := hdfutil.ResolveMaxInputSize(0); got != 4242 {
		t.Fatalf("process default = %d, want the MCP ceiling 4242", got)
	}
}

// A selection that excludes hdf_convert still publishes the ceiling. Only
// hdf_convert loads a converter, so no read tool reaches detection today and
// this pins the invariant rather than a live path; it kills an implementation
// that published only when hdf_convert is named.
func TestRegisterSelected_PublishesEvenWithoutTheConvertTool(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	hdfutil.SetDefaultMaxInputSize(0)
	t.Setenv("HDF_MCP_MAX_SIZE", "4243")

	s := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil)
	RegisterSelected(s, toolProfiles["read"])
	if got := hdfutil.ResolveMaxInputSize(0); got != 4243 {
		t.Fatalf("process default = %d, want the MCP ceiling 4243", got)
	}
}

// TestReadFile_RejectsOversizeBeforeRead proves the pre-read gate: a file over
// HDF_MCP_MAX_SIZE returns TOO_LARGE (via os.Stat) without reading it in.
func TestReadFile_RejectsOversizeBeforeRead(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HDF_MCP_ROOT", root)
	t.Setenv("HDF_MCP_MAX_SIZE", "50") // tiny ceiling; any real doc exceeds it
	p := filepath.Join(root, "big.json")
	if err := os.WriteFile(p, []byte(`{"generator":{"name":"x","version":"1"},"baselines":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, terr := readFile(p, "big.json", "source")
	if terr == nil || terr.Code != mcperr.TooLarge {
		t.Fatalf("a file over HDF_MCP_MAX_SIZE must return TOO_LARGE, got %v", terr)
	}
}

// Concurrent hdf_convert handlers must not write the converters' process-wide
// default: the SDK releases every tools/call to run alongside the next, so a
// per-call publish races every converter's read of that global. This is the
// regression guard for that fix and is only meaningful under -race, which CI
// runs as its test-go-race job; without it the per-call write can come back
// silently, since no other test drives two handlers at once.
func TestHDFConvert_ConcurrentHandlersDoNotWriteTheProcessDefault(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	hdfutil.SetDefaultMaxInputSize(0)
	t.Setenv("HDF_MCP_MAX_SIZE", "4244")

	s := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "t", Version: "1"}, nil)
	RegisterSelected(s, nil)

	// Argument-less calls are refused inside the handler, which is enough: the
	// race was on the publish at handler entry, before any input is read.
	h := hdfConvert(nil)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := h(context.Background(), nil, convertInput{}); err != nil {
				t.Errorf("handler returned a transport error: %v", err)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = hdfutil.ResolveMaxInputSize(0)
	}()
	wg.Wait()

	if got := hdfutil.ResolveMaxInputSize(0); got != 4244 {
		t.Fatalf("process default = %d, want the ceiling published at registration", got)
	}
}
