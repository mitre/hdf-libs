package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/hdfdoc"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/handle"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/loader"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/mcp/mcperr"
	convreg "github.com/mitre/hdf-libs/hdf-converters/v3/registry/convert"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func callConvert(t *testing.T, in convertInput) (*sdkmcp.CallToolResult, convertOutput) {
	t.Helper()
	res, out, err := hdfConvert(loader.New(0, 0, 0))(context.Background(), nil, in)
	if err != nil {
		t.Fatalf("hdfConvert returned a Go error (should use taxonomy paths): %v", err)
	}
	return res, out
}

// gosecFixture reads a real gosec fixture that converts to a valid hdf-results
// document (1 baseline, 3 requirements).
func gosecFixture(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "hdf-converters", "converters", "gosec-to-hdf", "fixtures", "input", "real.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("gosec fixture unavailable: %v", err)
	}
	return b
}

// The card's designated first-failing test.
func TestHdfConvert_SummaryOnly_NoArtifactBody(t *testing.T) {
	res, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec"})
	if res != nil {
		t.Fatalf("valid conversion must not error: %s", payloadText(t, res))
	}
	if out.DocType != "results" || !out.Valid {
		t.Fatalf("expected valid results summary, got %+v", out)
	}
	if out.BaselineCount != 1 || out.RequirementCount != 3 {
		t.Fatalf("summary counts = %d baselines / %d reqs, want 1/3", out.BaselineCount, out.RequirementCount)
	}
	if out.Sha256 == "" || out.Handle == "" {
		t.Fatalf("summary must carry sha256 + handle, got %+v", out)
	}
	// The converted document body must NEVER appear in the response.
	blob := mustJSON(&out)
	for _, forbidden := range []string{"\"baselines\"", "\"requirements\"", "\"profiles\"", "\"code\""} {
		if strings.Contains(blob, forbidden) {
			t.Fatalf("response leaked document body (%s): %s", forbidden, blob)
		}
	}
}

func TestHdfConvert_AutoDetect(t *testing.T) {
	// from omitted → fingerprint detection.
	res, out := callConvert(t, convertInput{Content: string(gosecFixture(t))})
	if res != nil {
		t.Fatalf("auto-detected conversion must not error: %s", payloadText(t, res))
	}
	if !out.Valid || out.RequirementCount != 3 {
		t.Fatalf("auto-detect produced %+v", out)
	}
}

func TestHdfConvert_PureCompute_NoWrite(t *testing.T) {
	_, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec"})
	if out.OutputPath != "" || out.Notice != "" {
		t.Fatalf("no output requested → no write, no notice: %+v", out)
	}
	if out.Handle == "" {
		t.Fatal("pure compute must still return a handle")
	}
}

func TestHdfConvert_WritesEnabled(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	writeInRoot(t, "scan.json", gosecFixture(t))
	_, out := callConvert(t, convertInput{Source: &handle.Source{Path: "scan.json"}, From: "gosec", Output: "out.json"})
	if out.OutputPath != "out.json" {
		t.Fatalf("enabled write should report the path, got %+v", out)
	}
	data, err := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json"))
	if err != nil {
		t.Fatalf("file not written: %v", err)
	}
	if !validators.ValidateResults(data).Valid {
		t.Fatal("written document must validate as hdf-results")
	}
}

func TestHdfConvert_RefusesOverwritingSourceInput(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	writeInRoot(t, "scan.json", gosecFixture(t))
	// output == the source path being read must be refused even with overwrite:true —
	// writing the converted result there would destroy the input mid-conversion.
	res, _ := callConvert(t, convertInput{
		Source: &handle.Source{Path: "scan.json"}, From: "gosec", Output: "scan.json", Overwrite: true,
	})
	if res == nil {
		t.Fatal("converting with output == source input must be refused, even with overwrite:true")
	}
	got, _ := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "scan.json"))
	if string(got) != string(gosecFixture(t)) {
		t.Fatal("the source input must be left intact")
	}
}

func TestHdfConvert_RefusesClobberWithoutOverwrite(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	writeInRoot(t, "out.json", []byte("precious existing data"))
	// Existing output, no overwrite → refused; the existing file is preserved.
	res, _ := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json"})
	if res == nil {
		t.Fatal("writing over an existing output without overwrite must be refused")
	}
	got, _ := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json"))
	if string(got) != "precious existing data" {
		t.Fatalf("existing file must be preserved, got %q", got)
	}
	// With overwrite:true it replaces the file with valid HDF.
	_, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json", Overwrite: true})
	if out.OutputPath != "out.json" {
		t.Fatalf("overwrite:true must write, got %+v", out)
	}
	got, _ = os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json"))
	if !validators.ValidateResults(got).Valid {
		t.Fatal("overwritten document must validate as hdf-results")
	}
}

func TestHdfConvert_DryRun(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	_, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json", DryRun: true})
	if out.OutputPath != "" || out.Notice == "" {
		t.Fatalf("dry_run must not write + must carry a notice: %+v", out)
	}
	if !out.Valid || out.Sha256 == "" {
		t.Fatal("dry_run must still return the summary")
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json")); !os.IsNotExist(err) {
		t.Fatal("dry_run must not create a file")
	}
}

func TestHdfConvert_WritesDisabled(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "")
	_, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json"})
	if out.OutputPath != "" || !out.WritesDisabled || !strings.Contains(out.Notice, "WRITES_DISABLED") {
		t.Fatalf("writes-disabled must preview, not write: %+v", out)
	}
	if !out.Valid || out.Sha256 == "" {
		t.Fatal("writes-disabled must still return the summary")
	}
}

// awsConfigFixture reads a real aws-config fixture whose HDF output carries a
// component, so label/componentId threading is observable.
func awsConfigFixture(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "hdf-converters", "converters", "aws-config-to-hdf", "fixtures", "input", "minimal.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("aws-config fixture unavailable: %v", err)
	}
	return b
}

func TestHdfConvert_LabelsAndComponentIDThreaded(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	_, out := callConvert(t, convertInput{
		Content: string(awsConfigFixture(t)), From: "aws-config", Output: "out.json",
		Labels: map[string]string{"system": "Portal"}, ComponentID: "11111111-1111-1111-1111-111111111111",
	})
	if out.OutputPath != "out.json" {
		t.Fatalf("write failed: %+v", out)
	}
	data, _ := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json"))
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	comps, _ := doc["components"].([]any)
	if len(comps) == 0 {
		t.Fatal("aws-config output must carry a component to thread labels onto")
	}
	c0 := comps[0].(map[string]any)
	if c0["componentId"] != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("componentId not threaded: %v", c0["componentId"])
	}
	labels, _ := c0["labels"].(map[string]any)
	if labels["system"] != "Portal" {
		t.Fatalf("label not threaded: %v", labels)
	}
}

func TestHdfConvert_UnknownFrom_NoConverter(t *testing.T) {
	res, _ := callConvert(t, convertInput{Content: `{"x":1}`, From: "not-a-real-format"})
	if res == nil || !res.IsError {
		t.Fatal("an unknown from must be an isError result")
	}
	if !strings.Contains(payloadText(t, res), "NO_CONVERTER") {
		t.Fatalf("expected NO_CONVERTER: %s", payloadText(t, res))
	}
}

func TestHdfConvert_NeitherSourceNorContent(t *testing.T) {
	res, _ := callConvert(t, convertInput{From: "gosec"})
	if res == nil || !res.IsError {
		t.Fatal("neither source nor content must be an isError result")
	}
}

func TestHdfConvert_HandleRejected(t *testing.T) {
	res, _ := callConvert(t, convertInput{Source: &handle.Source{Handle: "abc"}, From: "gosec"})
	if res == nil || !res.IsError {
		t.Fatal("a handle source must be rejected (convert takes raw output)")
	}
}

func TestHdfConvert_RefuseInvalidResults(t *testing.T) {
	// Directly exercise the schema-invalid refusal (no real converter emits bad
	// output, so this guards the refuse path with hand-crafted invalid HDF).
	if terr := refuseInvalidResults([]byte(`{"baselines":"not-an-array"}`)); terr == nil {
		t.Fatal("schema-invalid output must be refused")
	}
	if terr := refuseInvalidResults(gosecConverted(t)); terr != nil {
		t.Fatalf("valid results must not be refused: %v", terr)
	}
}

// gosecConverted returns a known-valid converted hdf-results document.
func gosecConverted(t *testing.T) []byte {
	t.Helper()
	conv, terr := resolveConverter("gosec", gosecFixture(t))
	if terr != nil {
		t.Fatalf("resolveConverter: %v", terr)
	}
	out, err := conv.Convert(gosecFixture(t))
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	return out
}

func TestHdfConvert_ConversionError(t *testing.T) {
	// An XML converter given non-XML input → conversion fails.
	res, _ := callConvert(t, convertInput{Content: "this is not xml at all", From: "nessus"})
	if res == nil || !res.IsError {
		t.Fatal("bad input for the chosen converter must be an isError result")
	}
}

func TestHdfConvert_BothSourceAndContent(t *testing.T) {
	// A mutually-exclusive-argument conflict is a caller mistake: a code-less
	// argError, not the AMBIGUOUS_FORMAT document code (reserved for converter
	// format ties).
	res, _ := callConvert(t, convertInput{Source: &handle.Source{Path: "x"}, Content: "y", From: "gosec"})
	assertArgError(t, res, "either source or content")
}

func TestHdfConvert_PathDenied(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	res, _ := callConvert(t, convertInput{Source: &handle.Source{Path: "../../../etc/passwd"}, From: "gosec"})
	if res == nil || !res.IsError {
		t.Fatal("a path escaping HDF_MCP_ROOT must be denied")
	}
}

func TestHdfConvert_AutoDetect_Undetectable(t *testing.T) {
	res, _ := callConvert(t, convertInput{Content: `{"totally":"unrecognizable","blob":123}`})
	if res == nil || !res.IsError {
		t.Fatal("undetectable input with no from must be an isError result")
	}
}

// schemaInvalidFake stands in for a defective converter: it emits a document that
// is not valid hdf-results for one designated input and converts every other
// input for real, so a batch can hold one of each.
type schemaInvalidFake struct {
	inner convreg.Converter
	bad   []byte
}

func (f *schemaInvalidFake) Name() string { return "Schema-invalid fake" }
func (f *schemaInvalidFake) Convert(in []byte) ([]byte, error) {
	if bytes.Equal(in, f.bad) {
		return []byte(`{"baselines":"not-an-array"}`), nil
	}
	return f.inner.Convert(in)
}

func registerSchemaInvalidFake(t *testing.T, name string, bad []byte) {
	t.Helper()
	inner, err := convreg.GetConverter("gosec", "hdf")
	if err != nil {
		t.Fatal(err)
	}
	convreg.RegisterConverter(name, "hdf", &schemaInvalidFake{inner: inner, bad: bad})
	t.Cleanup(func() { convreg.UnregisterConverter(name, "hdf") })
}

func TestHdfConvert_SchemaInvalidEndToEnd(t *testing.T) {
	// A converter whose output fails schema validation is refused: nothing is
	// written or handed back.
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	bad := awsConfigFixture(t)
	registerSchemaInvalidFake(t, "schema-invalid-fake", bad)
	res, out := callConvert(t, convertInput{Content: string(bad), From: "schema-invalid-fake", Output: "out.json"})
	if res == nil || !res.IsError || !strings.Contains(payloadText(t, res), "SCHEMA_INVALID") {
		t.Fatalf("invalid output must be refused with SCHEMA_INVALID: %+v / %s", out, payloadTextOrEmpty(res))
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json")); !os.IsNotExist(err) {
		t.Fatal("refused conversion must not write a file")
	}
}

// componentId must be a UUID; anything else is a bad argument, refused before
// the converter runs rather than discovered when the output fails validation.
func TestHdfConvert_RejectsNonUUIDComponentID(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	res, _ := callConvert(t, convertInput{
		Content: string(awsConfigFixture(t)), From: "aws-config", Output: "out.json",
		ComponentID: "CI0012345",
	})
	assertArgError(t, res, "CI0012345")
	if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json")); !os.IsNotExist(err) {
		t.Fatal("a refused componentId must not write a file")
	}
}

// A converter whose source names no target produces no component, so a
// componentId that could not be applied is a notice on a successful conversion —
// the same call the CLI makes a warning, never a refusal.
func TestHdfConvert_ComponentIDOnComponentlessOutputNotices(t *testing.T) {
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	res, out := callConvert(t, convertInput{
		Content: string(gosecFixture(t)), From: "gosec", Output: "out.json",
		ComponentID: "11111111-1111-1111-1111-111111111111",
	})
	if res != nil && res.IsError {
		t.Fatalf("an unapplied componentId must not fail the conversion: %s", payloadTextOrEmpty(res))
	}
	if !strings.Contains(out.Notice, "no components") || !strings.Contains(out.Notice, "componentId") {
		t.Fatalf("the notice must say the componentId was not applied, got %q", out.Notice)
	}
	data, err := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "11111111-1111-1111-1111-111111111111") {
		t.Fatal("nothing was stamped, so the written document must not carry the id")
	}
}

func TestConvertAndPostProcess_RejectsNonUUIDComponentID(t *testing.T) {
	conv, err := convreg.GetConverter("aws-config", "hdf")
	if err != nil {
		t.Fatal(err)
	}
	out, _, terr := convertAndPostProcess(conv, awsConfigFixture(t), postProcess{componentID: "CI0012345"})
	if terr == nil || out != nil {
		t.Fatalf("a non-UUID componentId must be refused with no document, got %d bytes / %v", len(out), terr)
	}
}

func payloadTextOrEmpty(res *sdkmcp.CallToolResult) string {
	if res == nil || len(res.Content) == 0 {
		return ""
	}
	if tc, ok := res.Content[0].(*sdkmcp.TextContent); ok {
		return tc.Text
	}
	return ""
}

// The deployer's size ceiling applies to inline content too, not just to path
// sources — hdf_validate already gates inline input, hdf_convert must match.
func TestHdfConvert_InlineContentOverCeiling(t *testing.T) {
	t.Setenv("HDF_MCP_MAX_SIZE", "64")
	res, _ := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec"})
	if res == nil || !res.IsError {
		t.Fatal("inline content over HDF_MCP_MAX_SIZE must be refused")
	}
	if payload := payloadText(t, res); !strings.Contains(payload, "TOO_LARGE") {
		t.Errorf("expected TOO_LARGE, got %s", payload)
	}
}

// A produced document too large to retain in the content cache yields a handle
// that can never resolve; the caller is told to persist it instead of being
// pointed at a re-author that cannot help.
func TestHdfConvert_UnretainedDocumentCarriesNotice(t *testing.T) {
	res, out, err := hdfConvert(loader.New(0, 0, 16))(context.Background(), nil,
		convertInput{Content: string(gosecFixture(t)), From: "gosec"})
	if err != nil {
		t.Fatalf("hdfConvert returned a Go error: %v", err)
	}
	if res != nil {
		t.Fatalf("a successful conversion must not error: %s", payloadText(t, res))
	}
	if !strings.Contains(out.Notice, "output") {
		t.Errorf("expected a notice telling the caller to persist the document, got %q", out.Notice)
	}
}

// Auto-detection resolves an XCCDF benchmark to the "xccdf" converter, as the
// CLI does, and the conversion succeeds — but it yields an HDF baseline, and
// this tool returns hdf-results only. The refusal must say that, not report a
// converter defect.
func TestHdfConvert_AutoDetect_XccdfBenchmark_WrongDocType(t *testing.T) {
	res, _ := callConvert(t, convertInput{Content: string(xccdfBenchmarkFixture(t))})
	if res == nil || !res.IsError {
		t.Fatal("a benchmark through a results-only tool must be an isError result")
	}
	text := payloadText(t, res)
	if !strings.Contains(text, "WRONG_DOC_TYPE") || !strings.Contains(text, "baseline") {
		t.Fatalf("expected WRONG_DOC_TYPE naming the baseline, got: %s", text)
	}
}

// xccdfBenchmarkFixture reads a tracked XCCDF benchmark (no TestResult).
func xccdfBenchmarkFixture(t *testing.T) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "hdf-converters", "converters", "xccdf-results-to-hdf", "fixtures", "input", "benchmark-minimal-1.1.xml")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("xccdf benchmark fixture is tracked in the repo and must be readable: %v", err)
	}
	return b
}

// mcpSystemYAML is validated against the hdf-system schema by the loader on
// every call, so each test applies a document the schema admits.
const mcpSystemYAML = `name: Enterprise Portal Production
labels:
  system: Portal
externalIds:
  emass: 1234
  aws: 012345670123
components:
  - name: Engineering workstations
    type: host
    componentId: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
    targetSelector:
      labels.rbacGroupName: Engineering
    labels:
      tier: workstation
      provider: aws
  - name: DatabaseTier
    type: database
    componentId: 11111111-2222-3333-4444-555555555555
`

func mdeFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "hdf-converters", "converters",
		"msft-defender-endpoint-to-hdf", "fixtures", "input", "sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readRootJSON(t *testing.T, rel string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(os.Getenv("HDF_MCP_ROOT"), rel))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func systemRoot(t *testing.T) {
	t.Helper()
	t.Setenv("HDF_MCP_ROOT", t.TempDir())
	t.Setenv("HDF_MCP_ENABLE_WRITES", "1")
	writeInRoot(t, "system.yml", []byte(mcpSystemYAML))
}

func assertRootValues(t *testing.T, doc map[string]any) {
	t.Helper()
	if got := mustJSON(doc["labels"]); got != `{"system":"Portal"}` {
		t.Errorf("root labels = %s", got)
	}
	if got := mustJSON(doc["externalIds"]); got != `{"aws":"012345670123","emass":"1234"}` {
		t.Errorf("root externalIds = %s", got)
	}
}

func TestHdfConvert_SystemRootValuesOnResultsWithNoComponents(t *testing.T) {
	systemRoot(t)
	res, out := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json", System: "system.yml"})
	if res != nil {
		t.Fatalf("conversion with a system file must succeed: %s", payloadText(t, res))
	}
	if out.Notice != "" {
		t.Errorf("a componentless result has nothing to warn about, got %q", out.Notice)
	}
	doc := readRootJSON(t, "out.json")
	assertRootValues(t, doc)
	if _, has := doc["components"]; has {
		t.Error("no component is invented to hold the values")
	}
}

func TestHdfConvert_SystemMatchesComponentsWithPrecedenceNotices(t *testing.T) {
	systemRoot(t)
	res, out := callConvert(t, convertInput{
		Content: string(mdeFixture(t)), From: "msft-defender-endpoint", Output: "out.json", System: "system.yml",
		Labels: map[string]string{"provider": "gcp"},
	})
	if res != nil {
		t.Fatalf("conversion must succeed: %s", payloadText(t, res))
	}
	for _, want := range []string{
		`results component "server02.corp.contoso.com": matches no system component, so only the system's root values apply`,
		`results component "workstation01.corp.contoso.com": label "provider" takes the labels value "gcp" over the scanner's "azure"`,
		`results component "workstation01.corp.contoso.com": label "provider" keeps the labels value "gcp" over the system file's "aws"`,
	} {
		if !strings.Contains(out.Notice, want) {
			t.Errorf("notice lacks %q:\n%s", want, out.Notice)
		}
	}
	doc := readRootJSON(t, "out.json")
	assertRootValues(t, doc)
	comps, _ := doc["components"].([]any)
	for _, raw := range comps {
		comp, _ := raw.(map[string]any)
		labels, _ := comp["labels"].(map[string]any)
		wantTier := comp["name"] == "workstation01.corp.contoso.com"
		if _, has := labels["tier"]; has != wantTier {
			t.Errorf("component %v: tier present = %v, want %v", comp["name"], has, wantTier)
		}
	}
}

func TestHdfConvert_SystemAppliesToEveryBatchFile(t *testing.T) {
	systemRoot(t)
	writeInRoot(t, "in/a.json", gosecFixture(t))
	writeInRoot(t, "in/b.json", gosecFixture(t))
	res, out := callConvert(t, convertInput{Directory: "in", From: "gosec", OutputDir: "out", System: "system.yml"})
	if res != nil {
		t.Fatalf("batch must succeed: %s", payloadText(t, res))
	}
	if len(out.Batch) != 2 {
		t.Fatalf("want 2 batch entries, got %d", len(out.Batch))
	}
	for _, name := range []string{"out/a.hdf.json", "out/b.hdf.json"} {
		assertRootValues(t, readRootJSON(t, name))
	}
}

func TestHdfConvert_SystemIsRefusedWhenItCannotBeRead(t *testing.T) {
	systemRoot(t)
	writeInRoot(t, "bad.yml", []byte("name: no components\n"))
	cases := []struct {
		system, code, text string
	}{
		{"../outside.yml", string(mcperr.PathDenied), "system resolves outside HDF_MCP_ROOT"},
		{"missing.yml", string(mcperr.DocumentNotFound), "no document at the given path"},
		{"bad.yml", string(mcperr.SchemaInvalid), "bad.yml: not a valid hdf-system document"},
	}
	for _, tc := range cases {
		t.Run(tc.system, func(t *testing.T) {
			res, _ := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json", System: tc.system})
			if res == nil || !res.IsError {
				t.Fatal("an unreadable system file must be an error result")
			}
			if tr := toolResultPayload(t, res); string(tr.Code) != tc.code || !strings.Contains(tr.Message, tc.text) {
				t.Errorf("got %s %q, want %s containing %q", tr.Code, tr.Message, tc.code, tc.text)
			}
			if _, err := os.Stat(filepath.Join(os.Getenv("HDF_MCP_ROOT"), "out.json")); !os.IsNotExist(err) {
				t.Error("nothing is written when the system file is refused")
			}
		})
	}
	t.Run("an unsupported extension", func(t *testing.T) {
		writeInRoot(t, "system.txt", []byte(mcpSystemYAML))
		res, _ := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", System: "system.txt"})
		assertArgError(t, res, "unsupported hdf-system file extension")
	})
}

// The MCP server takes its system file from the call, never from the environment
// it was started in, so a client cannot be handed values it did not ask for.
func TestHdfConvert_SystemIsNotReadFromTheEnvironment(t *testing.T) {
	systemRoot(t)
	t.Setenv("HDF_SYSTEM_FILE", filepath.Join(os.Getenv("HDF_MCP_ROOT"), "system.yml"))
	if res, _ := callConvert(t, convertInput{Content: string(gosecFixture(t)), From: "gosec", Output: "out.json"}); res != nil {
		t.Fatalf("conversion must succeed: %s", payloadText(t, res))
	}
	if _, has := readRootJSON(t, "out.json")["labels"]; has {
		t.Error("HDF_SYSTEM_FILE must not apply to hdf_convert")
	}
}

func TestApplySystemParam_WhatItCannotWriteOn(t *testing.T) {
	post := postProcess{system: &hdfdoc.System{Labels: map[string]string{"system": "Portal"}}}
	baseline := []byte(`{"name": "b", "requirements": []}`)
	out, notice, terr := applySystemParam(baseline, post, "")
	if terr != nil || string(out) != string(baseline) {
		t.Fatalf("a baseline is left as it is, got %s / %v", out, terr)
	}
	if notice != "system not applied: document is not an hdf-results document." {
		t.Errorf("notice = %q", notice)
	}
	_, _, terr = applySystemParam([]byte(`{"baselines": [], "labels": "x"}`), post, "")
	if terr == nil || terr.Message != "applying the system file failed: results root: labels is not an object" {
		t.Errorf("a malformed results document must be refused, got %+v", terr)
	}
}
