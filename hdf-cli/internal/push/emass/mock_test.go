package emass

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
)

// These checks hold the adapter's write table and requests against the published eMASS
// specification and a Prism mock served from it. Nothing runs them in CI and
// the specification never enters this repository, so the skip message below is
// their documentation.
const mockHowTo = `These checks run only against a local copy of the eMASS specification and a
Prism mock served from it. From a clone of github.com/mitre/emass_client:

  npx --yes @stoplight/prism-cli@5 mock --errors docs/eMASSRestOpenApi.yaml -p 4010

then, from hdf-cli:

  HDF_EMASS_SPEC=<emass_client>/docs/eMASSRestOpenApi.yaml \
  HDF_EMASS_MOCK=http://127.0.0.1:4010 \
    go test ./internal/push/emass/ -run Mock -v -count=1

HDF_EMASS_SPEC alone runs the checks that read the specification; HDF_EMASS_MOCK
runs the ones that send requests. Keep --errors on: Prism documents it as also
turning a response that breaks the specification into an error.`

const (
	envMockSpec = "HDF_EMASS_SPEC"
	envMockURL  = "HDF_EMASS_MOCK"
)

// openAPI is the specification decoded as plain YAML, read only by these checks.
type openAPI struct{ doc map[string]any }

// TestMock runs every check as a subtest, so a run with neither variable set
// reports one skip rather than one per check.
func TestMock(t *testing.T) {
	if os.Getenv(envMockSpec) == "" && os.Getenv(envMockURL) == "" {
		t.Skipf("set %s or %s to run these checks.\n\n%s", envMockSpec, envMockURL, mockHowTo)
	}
	for _, c := range []struct {
		name  string
		check func(*testing.T)
	}{
		{"EveryFieldTheAdapterWritesIsInTheSpecification", mockEveryFieldTheAdapterWritesIsInTheSpecification},
		{"TheReadsTheAdapterIssuesAreNotPaginated", mockTheReadsTheAdapterIssuesAreNotPaginated},
		{"EveryRequestTheAdapterIssuesParsesAndItsResponseDecodes", mockEveryRequestTheAdapterIssuesParsesAndItsResponseDecodes},
		{"RefusesTheAdaptersBodyWithOneWrongTypedFieldSoTheHarnessIsLive", mockRefusesTheAdaptersBodyWithOneWrongTypedFieldSoTheHarnessIsLive},
		{"BatchWritesGoAsOneRequest", mockBatchWritesGoAsOneRequest},
		{"TheClientDecodesEveryGeneratedReadResponse", mockTheClientDecodesEveryGeneratedReadResponse},
		{"ArtifactsGoOneToARequestThoughTheSpecificationTakesABatch", mockArtifactsGoOneToARequestThoughTheSpecificationTakesABatch},
	} {
		t.Run(c.name, c.check)
	}
}

func loadSpec(t *testing.T) *openAPI {
	t.Helper()
	path, ok := os.LookupEnv(envMockSpec)
	if !ok || path == "" {
		t.Skipf("set %s to run this check.\n\n%s", envMockSpec, mockHowTo)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(data, &doc))
	require.Contains(t, doc, "openapi", "%s is not an OpenAPI document", path)
	return &openAPI{doc: doc}
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func (s *openAPI) components(section string) map[string]any {
	return object(object(s.doc["components"])[section])
}

// deref follows a local $ref; the specification uses no other kind.
func (s *openAPI) deref(t *testing.T, node map[string]any) map[string]any {
	t.Helper()
	for node["$ref"] != nil {
		ref, _ := node["$ref"].(string)
		const prefix = "#/components/schemas/"
		require.True(t, strings.HasPrefix(ref, prefix), "unexpected $ref %q", ref)
		target := object(s.components("schemas")[strings.TrimPrefix(ref, prefix)])
		require.NotNil(t, target, "$ref %q resolves to nothing", ref)
		node = target
	}
	return node
}

// properties collects the properties a body's items carry, through $ref, allOf
// composition and array items — the shapes the write bodies are built from.
func (s *openAPI) properties(t *testing.T, node map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	var walk func(n map[string]any)
	walk = func(n map[string]any) {
		n = s.deref(t, n)
		for _, key := range []string{"allOf", "oneOf", "anyOf"} {
			parts, _ := n[key].([]any)
			for _, part := range parts {
				walk(object(part))
			}
		}
		if items := object(n["items"]); items != nil {
			walk(items)
		}
		for name, prop := range object(n["properties"]) {
			out[name] = object(prop)
		}
	}
	walk(node)
	return out
}

// requestBody is the schema an operation accepts under one media type.
func (s *openAPI) requestBody(t *testing.T, path, method, mediaType string) map[string]any {
	t.Helper()
	op := object(object(object(s.doc["paths"])[path])[method])
	require.NotNil(t, op, "the specification has no %s %s", strings.ToUpper(method), path)
	schema := object(object(object(object(op["requestBody"])["content"])[mediaType])["schema"])
	require.NotNil(t, schema, "%s %s takes no %s body", strings.ToUpper(method), path, mediaType)
	return schema
}

// writeSurface names the request bodies the adapter writes one kind through.
type writeSurface struct {
	path, method, mediaType string
}

const (
	testResultsPath = "/api/systems/{systemId}/test-results"
	poamsPath       = "/api/systems/{systemId}/poams"
	artifactsPath   = "/api/systems/{systemId}/artifacts"
)

var writeSurfaces = map[push.EntityKind][]writeSurface{
	push.KindTestResult: {{testResultsPath, "post", "application/json"}},
	push.KindPOAM:       {{poamsPath, "post", "application/json"}, {poamsPath, "put", "application/json"}},
	push.KindArtifact:   {{artifactsPath, "post", "multipart/form-data"}, {artifactsPath, "put", "application/json"}},
}

// surfaceProperties is every property the bodies a kind is written through
// carry. A milestone is written inside a POA&M body, so its surface is that
// body's milestones items.
func (s *openAPI) surfaceProperties(t *testing.T, kind push.EntityKind) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	if kind == kindEmbeddedMilestone {
		for _, w := range writeSurfaces[push.KindPOAM] {
			milestones := s.properties(t, s.requestBody(t, w.path, w.method, w.mediaType))["milestones"]
			require.NotNil(t, milestones, "%s %s carries no milestones", strings.ToUpper(w.method), w.path)
			for name := range s.properties(t, milestones) {
				out[name] = true
			}
		}
		return out
	}
	surfaces, ok := writeSurfaces[kind]
	require.True(t, ok, "no write surface is listed for %s; add the bodies it is written through", kind)
	for _, w := range surfaces {
		for name := range s.properties(t, s.requestBody(t, w.path, w.method, w.mediaType)) {
			out[name] = true
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// For every field the adapter's write tables declare, the specification's write
// bodies must actually carry it. The subject is writeSchemas: a field it
// believes exists and the specification does not is a body eMASS would ignore.
func mockEveryFieldTheAdapterWritesIsInTheSpecification(t *testing.T) {
	spec := loadSpec(t)
	for _, kind := range sortedKeys(kindsOf(writeSchemas)) {
		schema := writeSchemas[push.EntityKind(kind)]
		carried := spec.surfaceProperties(t, push.EntityKind(kind))
		for _, field := range schema.fields {
			if !carried[field] {
				t.Errorf("the adapter writes %s.%s, but no %s write body in the specification carries it (it carries %v)",
					schema.label, field, kind, sortedKeys(carried))
			}
		}
	}
}

func kindsOf(m map[push.EntityKind]writeSchema) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[string(k)] = true
	}
	return out
}

// The adapter reads each list in one request. That is complete only while the
// specification pages none of them, so a page parameter or a pagination block
// on any of the three fails here and the client has to start paging.
func mockTheReadsTheAdapterIssuesAreNotPaginated(t *testing.T) {
	spec := loadSpec(t)
	for _, path := range []string{testResultsPath, poamsPath, artifactsPath} {
		op := object(object(object(spec.doc["paths"])[path])["get"])
		require.NotNil(t, op, "the specification has no GET %s", path)
		params, _ := op["parameters"].([]any)
		for _, p := range params {
			ref, _ := object(p)["$ref"].(string)
			param := object(spec.components("parameters")[strings.TrimPrefix(ref, "#/components/parameters/")])
			if param == nil {
				param = object(p)
			}
			name, _ := param["name"].(string)
			require.NotEmpty(t, name, "GET %s has a parameter this check cannot read: %v", path, p)
			if strings.Contains(strings.ToLower(name), "page") {
				t.Errorf("GET %s takes %q, so one request may not return the whole list", path, name)
			}
		}
		response := object(object(object(object(object(op["responses"])["200"])["content"])["application/json"])["schema"])
		require.NotNil(t, response, "GET %s documents no JSON 200", path)
		if _, paged := object(spec.deref(t, response)["properties"])["pagination"]; paged {
			t.Errorf("GET %s responds with a pagination block, so one request may not return the whole list", path)
		}
	}
}

// exchange is one request the adapter sent through the proxy and what Prism
// answered.
type exchange struct {
	method, path, contentType string
	body                      []byte
	status                    int
}

// mockProxy sits between the adapter's client and Prism, recording every
// exchange and, when dynamic is set, asking Prism for a generated response
// rather than the static example.
type mockProxy struct {
	mu        sync.Mutex
	exchanges []exchange
	dynamic   bool
}

func (p *mockProxy) recorded() []exchange {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]exchange(nil), p.exchanges...)
}

func mockURL(t *testing.T) *url.URL {
	t.Helper()
	raw, ok := os.LookupEnv(envMockURL)
	if !ok || raw == "" {
		t.Skipf("set %s to run this check.\n\n%s", envMockURL, mockHowTo)
	}
	target, err := url.Parse(raw)
	require.NoError(t, err)
	return target
}

// newMockClient builds the adapter's client against a recording proxy in front
// of the mock, configured the way an operator configures a real push.
func newMockClient(t *testing.T, dynamic bool) (*Client, *mockProxy) {
	t.Helper()
	target := mockURL(t)
	p := &mockProxy{dynamic: dynamic}
	reverse := httputil.NewSingleHostReverseProxy(target)
	reverse.ModifyResponse = func(resp *http.Response) error {
		req := resp.Request
		body, _ := req.Context().Value(bodyKey{}).([]byte)
		p.mu.Lock()
		p.exchanges = append(p.exchanges, exchange{
			method: req.Method, path: req.URL.Path, contentType: req.Header.Get("Content-Type"),
			body: body, status: resp.StatusCode,
		})
		p.mu.Unlock()
		return nil
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if p.dynamic {
			r.Header.Set("Prefer", "dynamic=true")
		}
		reverse.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), bodyKey{}, body)))
	}))
	t.Cleanup(server.Close)

	env := map[string]string{EnvBaseURL: server.URL, EnvAPIKey: "123", EnvUserUID: "123"}
	c, err := NewClient(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	require.NoError(t, err)
	return c, p
}

type bodyKey struct{}

// The system ids the specification's static examples carry: Prism serves the
// example whatever the path says, and the client checks a system read is for
// the system it asked for.
const (
	mockSystem        = "35"
	mockExampleSystem = "33"
)

// mockPoam is a POA&M of the shape the adapter derives, for the write checks.
func mockPoam(uid string) Poam {
	active := true
	return Poam{
		PoamID: 45, DisplayPoamID: 100000045,
		ExternalUID: uid, Status: "Ongoing",
		VulnerabilityDescription:       "Policy not reviewed in the last year",
		SourceIdentifyingVulnerability: "InSpec",
		PocOrganization:                "Example Org",
		Resources:                      "Assessment staff",
		ControlAcronym:                 "AC-1",
		Severity:                       "Moderate",
		ScheduledCompletionDate:        4102358400,
		Comments:                       "Raised by an evidence-package push",
		Milestones: []Milestone{{
			Description: "Review and reissue the policy", ScheduledCompletionDate: 4102358400, IsActive: &active,
		}},
	}
}

func mockTestResult(procedure string) TestResult {
	return TestResult{
		AssessmentProcedure: procedure, TestedBy: "Smith, Joe", TestDate: 1638741660,
		Description: "Reviewed the policy", ComplianceStatus: "Compliant",
	}
}

// Every request the adapter issues reaches the mock and its response decodes.
// A 200 means the request parsed against the specification: its path, array
// shape, field types, required fields, auth headers and content type. It does
// not mean the body carries only fields eMASS knows — Prism admits an unknown
// property on a POA&M item — and Prism returns its example rather than echoing
// the input, so matching outcomes to objects is not tested here.
func mockEveryRequestTheAdapterIssuesParsesAndItsResponseDecodes(t *testing.T) {
	c, proxy := newMockClient(t, false)
	ctx := context.Background()

	system, err := c.GetSystem(ctx, mockExampleSystem)
	require.NoError(t, err)
	require.Equal(t, mockExampleSystem, system.ID)

	results, err := c.GetTestResults(ctx, mockSystem)
	require.NoError(t, err)
	require.NotEmpty(t, results, "the static example carries a test result")
	// The POA&M and artifact examples are data: [null], so these two reads
	// prove the request parses and the response decodes, not what it holds;
	// TheClientDecodesEveryGeneratedReadResponse covers content.
	_, err = c.GetPoams(ctx, mockSystem)
	require.NoError(t, err)
	_, err = c.GetArtifacts(ctx, mockSystem)
	require.NoError(t, err)

	outcomes, err := c.AddTestResults(ctx, mockSystem, []TestResult{mockTestResult("AC-1.1")})
	require.NoError(t, err)
	require.NotEmpty(t, outcomes)
	_, err = c.AddPoams(ctx, mockSystem, []Poam{mockPoam("hdf-push-1")})
	require.NoError(t, err)
	_, err = c.UpdatePoams(ctx, mockSystem, []Poam{mockPoam("hdf-push-1")})
	require.NoError(t, err)
	artifact := Artifact{Filename: "scan.json", Type: "Scan Result", Category: "Evidence", Description: "scanner output"}
	_, err = c.AddArtifact(ctx, mockSystem, artifact, []byte(`{"scan":"output"}`))
	require.NoError(t, err)
	_, err = c.UpdateArtifact(ctx, mockSystem, artifact)
	require.NoError(t, err)

	var issued []string
	for _, e := range proxy.recorded() {
		issued = append(issued, e.method+" "+e.path)
		require.Equal(t, http.StatusOK, e.status, "%s %s", e.method, e.path)
	}
	require.Equal(t, []string{
		"GET /api/systems/33",
		"GET /api/systems/35/test-results",
		"GET /api/systems/35/poams",
		"GET /api/systems/35/artifacts",
		"POST /api/systems/35/test-results",
		"POST /api/systems/35/poams",
		"PUT /api/systems/35/poams",
		"POST /api/systems/35/artifacts",
		"PUT /api/systems/35/artifacts",
	}, issued, "every request the adapter issues was exercised, and only those")
}

// The mock must refuse a body it should refuse, or every green above proves
// only that it answers. The adapter's own encoded body is replayed with one
// field in the last item given the wrong type; Prism must return 400, and the
// untouched body must still pass, so the refusal is about that field.
func mockRefusesTheAdaptersBodyWithOneWrongTypedFieldSoTheHarnessIsLive(t *testing.T) {
	c, proxy := newMockClient(t, false)
	ctx := context.Background()
	_, err := c.AddTestResults(ctx, mockSystem, []TestResult{mockTestResult("AC-1.1"), mockTestResult("AC-1.2")})
	require.NoError(t, err)
	_, err = c.AddPoams(ctx, mockSystem, []Poam{mockPoam("a"), mockPoam("b")})
	require.NoError(t, err)

	for _, tc := range []struct {
		path, field string
		wrong       any
	}{
		{"/api/systems/35/test-results", "testDate", "yesterday"},
		{"/api/systems/35/poams", "scheduledCompletionDate", "next year"},
	} {
		var sent exchange
		for _, e := range proxy.recorded() {
			if e.method == http.MethodPost && e.path == tc.path {
				sent = e
			}
		}
		require.NotEmpty(t, sent.body, "the adapter sent no body to %s", tc.path)

		var items []map[string]any
		require.NoError(t, json.Unmarshal(sent.body, &items))
		require.Len(t, items, 2, "the batch is sent as one array")
		require.Contains(t, items[1], tc.field)

		assert.Equal(t, http.StatusOK, replay(t, tc.path, sent.contentType, sent.body), "the adapter's own body is accepted")
		items[1][tc.field] = tc.wrong
		broken, err := json.Marshal(items)
		require.NoError(t, err)
		assert.Equal(t, http.StatusBadRequest, replay(t, tc.path, sent.contentType, broken),
			"a wrong-typed %s in the last item is refused; if this is 200, the mock is not validating requests", tc.field)
	}
}

func replay(t *testing.T, path, contentType string, body []byte) int {
	t.Helper()
	return replayMethod(t, http.MethodPost, path, contentType, body)
}

func replayMethod(t *testing.T, method, path, contentType string, body []byte) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, mockURL(t).JoinPath(path).String(), bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("api-key", "123")
	req.Header.Set("user-uid", "123")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// Test results and POA&M items, which the specification takes several to a
// body, go as one request per batch, and the mock admits it. Prism checks every
// item — the replay check above refuses a wrong type in the last — so a 200
// here covers each entry's shape and types, not only the first's. Artifacts
// are the exception; see
// mockArtifactsGoOneToARequestThoughTheSpecificationTakesABatch.
func mockBatchWritesGoAsOneRequest(t *testing.T) {
	c, proxy := newMockClient(t, false)
	ctx := context.Background()

	_, err := c.AddTestResults(ctx, mockSystem, []TestResult{mockTestResult("AC-1.1"), mockTestResult("AC-1.2"), mockTestResult("AC-2.1")})
	require.NoError(t, err)
	_, err = c.AddPoams(ctx, mockSystem, []Poam{mockPoam("a"), mockPoam("b"), mockPoam("c")})
	require.NoError(t, err)
	_, err = c.UpdatePoams(ctx, mockSystem, []Poam{mockPoam("a"), mockPoam("b"), mockPoam("c")})
	require.NoError(t, err)

	recorded := proxy.recorded()
	require.Len(t, recorded, 3, "three batches, three requests")
	for _, e := range recorded {
		var items []any
		require.NoError(t, json.Unmarshal(e.body, &items), "%s %s", e.method, e.path)
		assert.Len(t, items, 3, "%s %s carries the whole batch", e.method, e.path)
		assert.Equal(t, http.StatusOK, e.status, "%s %s", e.method, e.path)
	}
}

// The adapter's client decodes the generated responses too, which carry every
// property and arbitrary values, not only the static examples' happy shape.
// Each read is drawn until a response holds an item, within a bound, since a
// generated array may be empty.
func mockTheClientDecodesEveryGeneratedReadResponse(t *testing.T) {
	c, _ := newMockClient(t, true)
	ctx := context.Background()
	for name, read := range map[string]func() (int, error){
		"test results": func() (int, error) { r, err := c.GetTestResults(ctx, mockSystem); return len(r), err },
		"POA&M items":  func() (int, error) { r, err := c.GetPoams(ctx, mockSystem); return len(r), err },
		"artifacts":    func() (int, error) { r, err := c.GetArtifacts(ctx, mockSystem); return len(r), err },
	} {
		decoded := 0
		for attempt := 0; attempt < 20 && decoded == 0; attempt++ {
			n, err := read()
			require.NoError(t, err, "reading %s", name)
			decoded = n
		}
		require.Positive(t, decoded, "no generated %s response held an item, so decoding went unchecked", name)
	}
}

// The specification takes artifacts several at a time — an array on PUT, and a
// .zip of many files on POST with isBulk — but the adapter writes each artifact
// in a request of its own. This pins that gap rather than leaving it silent:
// the spec and the mock both admit the batch the adapter does not send, so a
// large evidence package costs one request per file. When the adapter batches
// artifacts, this check changes with it.
func mockArtifactsGoOneToARequestThoughTheSpecificationTakesABatch(t *testing.T) {
	spec := loadSpec(t)
	put := spec.deref(t, spec.requestBody(t, artifactsPath, "put", "application/json"))
	require.Equal(t, "array", put["type"], "PUT %s takes an array of artifacts", artifactsPath)
	post := object(object(object(spec.doc["paths"])[artifactsPath])["post"])
	var bulk bool
	params, _ := post["parameters"].([]any)
	for _, p := range params {
		ref, _ := object(p)["$ref"].(string)
		bulk = bulk || ref == "#/components/parameters/isBulk"
	}
	require.True(t, bulk, "POST %s takes isBulk, a .zip of several artifacts", artifactsPath)

	c, proxy := newMockClient(t, false)
	ctx := context.Background()
	for _, name := range []string{"a.json", "b.json", "c.json"} {
		_, err := c.UpdateArtifact(ctx, mockSystem, Artifact{Filename: name, Type: "Scan Result", Category: "Evidence"})
		require.NoError(t, err)
	}
	recorded := proxy.recorded()
	require.Len(t, recorded, 3, "three artifacts, three requests")
	var items []map[string]any
	for _, e := range recorded {
		var sent []map[string]any
		require.NoError(t, json.Unmarshal(e.body, &sent))
		require.Len(t, sent, 1, "each request carries one artifact")
		items = append(items, sent...)
	}

	batch, err := json.Marshal(items)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, replayMethod(t, http.MethodPut, "/api/systems/35/artifacts", recorded[0].contentType, batch),
		"the mock admits the three as one PUT, the batch the adapter does not send")
}
