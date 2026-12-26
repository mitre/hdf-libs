package emass_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	emassapi "github.com/mitre/emass_client/src/go_client/v3"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/httpguard/httpguardtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Client is the one place a generated eMASS type is converted, so these tests
// drive it over a recording HTTP server rather than a fake: what matters is the
// request that reaches the wire and the adapter-shaped value that comes back.

const (
	testAPIKey  = "api-key-for-tests-only" //nolint:gosec // test literal, not a credential
	testUserUID = "UID.TEST.1"
	testSystem  = "42"
)

var _ emass.API = (*emass.Client)(nil)

type recorded struct {
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   []byte
}

// stub is an eMASS instance that records what it was sent.
type stub struct {
	server   *httptest.Server
	requests []recorded
}

func newStub(t *testing.T, respond func(http.ResponseWriter, *http.Request)) *stub {
	t.Helper()
	s := &stub{}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		s.requests = append(s.requests, recorded{
			Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(),
			Header: r.Header.Clone(), Body: body,
		})
		r.Body = io.NopCloser(bytes.NewReader(body))
		respond(w, r)
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *stub) only(t *testing.T) recorded {
	t.Helper()
	require.Len(t, s.requests, 1, "expected exactly one request")
	return s.requests[0]
}

// serveJSON answers every request with one canned body.
func serveJSON(status int, body string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func env(baseURL string) map[string]string {
	return map[string]string{
		emass.EnvBaseURL: baseURL,
		emass.EnvAPIKey:  testAPIKey,
		emass.EnvUserUID: testUserUID,
	}
}

func lookup(pairs map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := pairs[k]
		return v, ok
	}
}

func newClient(t *testing.T, pairs map[string]string) *emass.Client {
	t.Helper()
	c, err := emass.NewClient(lookup(pairs))
	require.NoError(t, err)
	return c
}

func TestClient_SatisfiesTheAdapterAPI(t *testing.T) {
	// The var block above is the compile-time half. This asserts the interface
	// has not grown a method the wrapper quietly stopped covering.
	wrapper := reflect.TypeOf((*emass.Client)(nil))
	api := reflect.TypeOf((*emass.API)(nil)).Elem()
	for i := range api.NumMethod() {
		name := api.Method(i).Name
		_, ok := wrapper.MethodByName(name)
		assert.True(t, ok, "Client is missing %s", name)
	}
	assert.Equal(t, 9, api.NumMethod(), "the adapter's API changed; cover the new method here")
}

func TestClient_GetSystem(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":
		{"systemId":42,"name":"Test System","acronym":"TS","policy":"RMF"}}`))

	got, err := newClient(t, env(s.server.URL)).GetSystem(context.Background(), testSystem)
	require.NoError(t, err)

	req := s.only(t)
	assert.Equal(t, http.MethodGet, req.Method)
	assert.Equal(t, "/api/systems/42", req.Path, "read by its record id, which the path makes unique")
	assert.Equal(t, testAPIKey, req.Header.Get("api-key"))
	assert.Equal(t, emass.System{ID: "42", Name: "Test System", Acronym: "TS"}, got)
}

// Only a 404 means eMASS holds no such system. Anything else is a failure to
// find out, and must not be reported as an answer.
func TestClient_GetSystemSeparatesAnUnknownIDFromAFailureToRead(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		notFound bool
		kind     emass.FailureKind
		mentions []string
	}{
		{"no such system", http.StatusNotFound,
			`{"meta":{"code":404,"errorMessage":"Not Found"}}`, true, emass.FailureRemote, []string{"404"}},
		{"credential refused", http.StatusForbidden,
			`{"meta":{"code":403,"errorMessage":"Forbidden"}}`, false, emass.FailureRemote, []string{"403"}},
		// The id is in the path, so eMASS answers for one system or none. A body
		// for a different one means the instance and the request disagree.
		{"answers for another system", http.StatusOK,
			`{"meta":{"code":200},"data":{"systemId":43,"name":"Other"}}`, false, emass.FailureResponse, []string{"43", "42"}},
		{"answers with no system", http.StatusOK,
			`{"meta":{"code":200}}`, false, emass.FailureResponse, []string{"no system"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newStub(t, serveJSON(tc.status, tc.body))

			_, err := newClient(t, env(s.server.URL)).GetSystem(context.Background(), testSystem)

			require.Error(t, err)
			assert.Equal(t, tc.notFound, errors.Is(err, emass.ErrSystemNotFound))
			var apiErr *emass.APIError
			require.ErrorAs(t, err, &apiErr)
			assert.Equal(t, tc.kind, apiErr.Kind)
			assert.Equal(t, "reading the system", apiErr.Op)
			for _, m := range tc.mentions {
				assert.Contains(t, err.Error(), m)
			}
		})
	}
}

func TestClient_GetTestResults(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"control":"AC-1","cci":"CCI-000001","assessmentProcedure":"AC-1.1",
		 "testedBy":"Smith, Joe","testDate":1638741660,"description":"Reviewed the policy",
		 "complianceStatus":"Compliant"}]}`))

	got, err := newClient(t, env(s.server.URL)).GetTestResults(context.Background(), testSystem)
	require.NoError(t, err)

	req := s.only(t)
	assert.Equal(t, http.MethodGet, req.Method)
	assert.Equal(t, "/api/systems/42/test-results", req.Path)
	assert.Equal(t, testAPIKey, req.Header.Get("api-key"))
	assert.Equal(t, testUserUID, req.Header.Get("user-uid"))

	require.Len(t, got, 1)
	assert.Equal(t, emass.TestResult{
		Control:             "AC-1",
		AssessmentProcedure: "AC-1.1",
		TestedBy:            "Smith, Joe",
		TestDate:            1638741660,
		Description:         "Reviewed the policy",
		ComplianceStatus:    "Compliant",
	}, got[0])
}

func TestClient_GetPoamsCarriesMilestonesAndTheExternalHandle(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"poamId":7,"displayPoamId":1001,"externalUid":"V-12345",
		 "status":"Ongoing","vulnerabilityDescription":"Unpatched service",
		 "sourceIdentifyingVulnerability":"Nessus","pocOrganization":"MITRE",
		 "resources":"Engineering","controlAcronym":"SI-2","severity":"High",
		 "rawSeverity":"High","scheduledCompletionDate":1700000000,
		 "completionDate":0,"comments":"tracked","createdDate":1600000000,
		 "milestones":[{"milestoneId":3,"poamId":7,"description":"Patch it",
		   "scheduledCompletionDate":1700000000,"createdDate":1600000000}]}]}`))

	got, err := newClient(t, env(s.server.URL)).GetPoams(context.Background(), testSystem)
	require.NoError(t, err)

	assert.Equal(t, "/api/systems/42/poams", s.only(t).Path)
	require.Len(t, got, 1)
	p := got[0]
	assert.Equal(t, int64(7), p.PoamID)
	assert.Equal(t, int64(1001), p.DisplayPoamID)
	assert.Equal(t, "V-12345", p.ExternalUID)
	assert.Equal(t, "Ongoing", p.Status)
	assert.Equal(t, "Unpatched service", p.VulnerabilityDescription)
	assert.Equal(t, "Nessus", p.SourceIdentifyingVulnerability)
	assert.Equal(t, "MITRE", p.PocOrganization)
	assert.Equal(t, "Engineering", p.Resources)
	assert.Equal(t, "SI-2", p.ControlAcronym)
	assert.Equal(t, "High", p.Severity)
	assert.Equal(t, "High", p.RawSeverity)
	assert.Equal(t, int64(1700000000), p.ScheduledCompletionDate)
	assert.Equal(t, "tracked", p.Comments)
	assert.Equal(t, int64(1600000000), p.CreatedDate)
	require.Len(t, p.Milestones, 1)
	assert.Equal(t, emass.Milestone{
		MilestoneID: 3, PoamID: 7, Description: "Patch it",
		ScheduledCompletionDate: 1700000000, CreatedDate: 1600000000,
	}, p.Milestones[0])
}

func TestClient_GetArtifacts(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"filename":"evidence.json","isTemplate":false,"type":"Other",
		 "category":"Evidence","name":"Evidence bundle","description":"HDF package",
		 "controls":"AC-1","signedDate":1600000000}]}`))

	got, err := newClient(t, env(s.server.URL)).GetArtifacts(context.Background(), testSystem)
	require.NoError(t, err)

	assert.Equal(t, "/api/systems/42/artifacts", s.only(t).Path)
	require.Len(t, got, 1)
	assert.Equal(t, emass.Artifact{
		Filename: "evidence.json", IsTemplate: false, Type: "Other", Category: "Evidence",
		Name: "Evidence bundle", Description: "HDF package", Controls: "AC-1",
		SignedDate: 1600000000,
	}, got[0])
}

func TestClient_AddTestResultsSendsOnlyTheFiveWritableFields(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"cci":"CCI-000001","success":true}]}`))

	out, err := newClient(t, env(s.server.URL)).AddTestResults(context.Background(), testSystem,
		[]emass.TestResult{{
			Control: "AC-1", AssessmentProcedure: "AC-1.1", TestedBy: "Smith, Joe",
			TestDate: 1638741660, Description: "Reviewed", ComplianceStatus: "Compliant",
		}})
	require.NoError(t, err)

	req := s.only(t)
	assert.Equal(t, http.MethodPost, req.Method)
	assert.Equal(t, "/api/systems/42/test-results", req.Path)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(req.Body, &sent))
	require.Len(t, sent, 1)
	// control and cci are read-only: eMASS derives them from the assessment
	// procedure, and the write body declares neither.
	assert.Equal(t, map[string]any{
		"assessmentProcedure": "AC-1.1",
		"testedBy":            "Smith, Joe",
		"testDate":            float64(1638741660),
		"description":         "Reviewed",
		"complianceStatus":    "Compliant",
	}, sent[0])

	require.Len(t, out, 1)
	assert.Equal(t, "AC-1/AC-1.1", out[0].Key)
	assert.NoError(t, out[0].Err)
}

func TestClient_AddTestResultsMatchesOutcomesByPosition(t *testing.T) {
	// TestResultsPost carries no control or assessment procedure, so the only
	// correspondence between a submitted result and its outcome is order.
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"success":true},
		{"systemId":42,"success":false,"errors":[{"code":"400","message":"testDate in the future"}]}]}`))

	out, err := newClient(t, env(s.server.URL)).AddTestResults(context.Background(), testSystem,
		[]emass.TestResult{
			{Control: "AC-1", AssessmentProcedure: "AC-1.1"},
			{Control: "AC-2", AssessmentProcedure: "AC-2.1"},
		})
	require.NoError(t, err)

	require.Len(t, out, 2)
	assert.Equal(t, "AC-1/AC-1.1", out[0].Key)
	assert.NoError(t, out[0].Err)
	assert.Equal(t, "AC-2/AC-2.1", out[1].Key)
	require.Error(t, out[1].Err)
	assert.Contains(t, out[1].Err.Error(), "testDate in the future")
}

func TestClient_AddTestResultsRejectsMoreOutcomesThanObjectsSent(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"success":true},{"systemId":42,"success":true}]}`))

	_, err := newClient(t, env(s.server.URL)).AddTestResults(context.Background(), testSystem,
		[]emass.TestResult{{Control: "AC-1", AssessmentProcedure: "AC-1.1"}})
	require.Error(t, err)

	var apiErr *emass.APIError
	require.ErrorAs(t, err, &apiErr)
	assert.Equal(t, emass.FailureResponse, apiErr.Kind)
	assert.Contains(t, err.Error(), "2 outcomes")
}

func TestClient_AddArtifactUploadsTheBytesUnderTheArtifactFilename(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"filename":"evidence.json","systemId":42,"success":true}]}`))

	content := []byte(`{"hdf":"evidence"}`)
	out, err := newClient(t, env(s.server.URL)).AddArtifact(context.Background(), testSystem,
		emass.Artifact{Filename: "evidence.json", Type: "Other", Category: "Evidence"}, content)
	require.NoError(t, err)

	req := s.only(t)
	assert.Equal(t, http.MethodPost, req.Method)
	assert.Equal(t, "/api/systems/42/artifacts", req.Path)

	name, gotBytes, fields := parseMultipart(t, req)
	// The multipart filename is what eMASS enforces uniqueness on, so it must be
	// the artifact's own name and never the path the bytes were staged at.
	assert.Equal(t, "evidence.json", name)
	assert.Equal(t, content, gotBytes)
	assert.Equal(t, "Other", fields["type"])
	assert.Equal(t, "Evidence", fields["category"])
	assert.Equal(t, "false", fields["isTemplate"])

	assert.Equal(t, "evidence.json", out.Key)
	assert.NoError(t, out.Err)
}

func parseMultipart(t *testing.T, req recorded) (filename string, content []byte, fields map[string]string) {
	t.Helper()
	_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	require.NoError(t, err)
	reader := multipart.NewReader(bytes.NewReader(req.Body), params["boundary"])
	fields = map[string]string{}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		body, err := io.ReadAll(part)
		require.NoError(t, err)
		if part.FileName() != "" {
			filename, content = part.FileName(), body
			continue
		}
		fields[part.FormName()] = string(body)
	}
	return filename, content, fields
}

func TestClient_AddPoamsSendsEveryCrosswalkedField(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK,
		`{"meta":{"code":200},"data":[{"poamId":45,"externalUid":"ext-1","success":true}]}`))

	out, err := newClient(t, env(s.server.URL)).AddPoams(context.Background(), testSystem, []emass.Poam{{
		ExternalUID:                    "ext-1",
		Status:                         "Ongoing",
		VulnerabilityDescription:       "a finding",
		SourceIdentifyingVulnerability: "InSpec",
		PocOrganization:                "Org",
		Resources:                      "staff",
		ControlAcronym:                 "AC-1",
		Severity:                       "CAT II",
		RawSeverity:                    "high",
		ScheduledCompletionDate:        4070908800,
		Comments:                       "a comment",
		Milestones: []emass.Milestone{
			{Description: "remediate", ScheduledCompletionDate: 4070908800},
		},
	}})
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.Equal(t, "ext-1", out[0].Key)
	assert.Equal(t, int64(45), out[0].PoamID)
	assert.NoError(t, out[0].Err)

	require.Len(t, s.requests, 1)
	assert.Equal(t, http.MethodPost, s.requests[0].Method)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(s.requests[0].Body, &sent))
	require.Len(t, sent, 1)
	// Every one of these was unreachable while the generated parameter was
	// []PoamRequiredFields. externalUid above all: without it a POA&M this push
	// created could never be matched to its evidence again.
	assert.Equal(t, "ext-1", sent[0]["externalUid"])
	assert.Equal(t, "Ongoing", sent[0]["status"])
	assert.Equal(t, "a finding", sent[0]["vulnerabilityDescription"])
	assert.Equal(t, "InSpec", sent[0]["sourceIdentifyingVulnerability"])
	assert.Equal(t, "Org", sent[0]["pocOrganization"])
	assert.Equal(t, "staff", sent[0]["resources"])
	assert.Equal(t, "AC-1", sent[0]["controlAcronym"])
	assert.Equal(t, "CAT II", sent[0]["severity"])
	assert.Equal(t, "high", sent[0]["rawSeverity"])
	assert.Equal(t, float64(4070908800), sent[0]["scheduledCompletionDate"])
	assert.Equal(t, "a comment", sent[0]["comments"])

	milestones, ok := sent[0]["milestones"].([]any)
	require.True(t, ok, "the milestones array did not reach the body")
	require.Len(t, milestones, 1)
	assert.Equal(t, "remediate", milestones[0].(map[string]any)["description"])
	assert.Equal(t, float64(4070908800), milestones[0].(map[string]any)["scheduledCompletionDate"])
}

// eMASS echoes externalUid on a POA&M write, so outcomes are matched by it
// rather than by position as test results have to be.
func TestClient_AddPoamsMatchesOutcomesByExternalUID(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"poamId":2,"externalUid":"second","success":true},
		{"poamId":1,"externalUid":"first","success":false,"errors":[{"detail":"rejected"}]}
	]}`))

	out, err := newClient(t, env(s.server.URL)).AddPoams(context.Background(), testSystem, []emass.Poam{
		{ExternalUID: "first", Status: "Ongoing"},
		{ExternalUID: "second", Status: "Ongoing"},
	})
	require.NoError(t, err)
	require.Len(t, out, 2)

	byKey := map[string]emass.ObjectOutcome{out[0].Key: out[0], out[1].Key: out[1]}
	assert.Equal(t, int64(1), byKey["first"].PoamID)
	require.Error(t, byKey["first"].Err, "the rejected object must carry its error")
	assert.Contains(t, byKey["first"].Err.Error(), "rejected")
	assert.Equal(t, int64(2), byKey["second"].PoamID)
	assert.NoError(t, byKey["second"].Err)
}

func TestClient_UpdatePoamsSendsTheIdentifierPairAndTheFields(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK,
		`{"meta":{"code":200},"data":[{"poamId":45,"externalUid":"ext-1","success":true}]}`))

	out, err := newClient(t, env(s.server.URL)).UpdatePoams(context.Background(), testSystem, []emass.Poam{{
		PoamID:                   45,
		DisplayPoamID:            100045,
		ExternalUID:              "ext-1",
		Status:                   "Completed",
		VulnerabilityDescription: "a finding",
		CompletionDate:           4070908800,
		Comments:                 "closed out",
		Milestones: []emass.Milestone{
			{Description: "remediate", ScheduledCompletionDate: 4070908800, IsActive: boolPtr(false)},
		},
	}})
	require.NoError(t, err)
	require.Len(t, out, 1)
	assert.NoError(t, out[0].Err)

	require.Len(t, s.requests, 1)
	assert.Equal(t, http.MethodPut, s.requests[0].Method)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(s.requests[0].Body, &sent))
	require.Len(t, sent, 1)
	// The identifier pair is what made this body unsendable before: []PoamIds
	// could carry it and nothing else, so there was no way to say what changed.
	assert.Equal(t, float64(45), sent[0]["poamId"])
	assert.Equal(t, float64(100045), sent[0]["displayPoamId"])
	assert.Equal(t, "Completed", sent[0]["status"])
	assert.Equal(t, float64(4070908800), sent[0]["completionDate"])
	assert.Equal(t, "closed out", sent[0]["comments"])

	milestones, ok := sent[0]["milestones"].([]any)
	require.True(t, ok, "the milestones array did not reach the body")
	require.Len(t, milestones, 1)
	assert.Equal(t, false, milestones[0].(map[string]any)["isActive"],
		"retiring a milestone needs isActive, which only the update body carries")
}

func TestClient_UpdateArtifactSendsTheMetadataFields(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK,
		`{"meta":{"code":200},"data":[{"filename":"evidence.json","success":true}]}`))

	out, err := newClient(t, env(s.server.URL)).UpdateArtifact(context.Background(), testSystem, emass.Artifact{
		Filename:    "evidence.json",
		IsTemplate:  false,
		Type:        "Other",
		Category:    "Evidence",
		Name:        "Assessment evidence",
		Description: "produced by an assessment",
		Controls:    "AC-1",
		SignedDate:  4070908800,
	})
	require.NoError(t, err)
	assert.Equal(t, "evidence.json", out.Key)
	assert.NoError(t, out.Err)

	require.Len(t, s.requests, 1)
	assert.Equal(t, http.MethodPut, s.requests[0].Method)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(s.requests[0].Body, &sent))
	require.Len(t, sent, 1)
	// The four that []ArtifactsRequiredFields could not carry. The PUT replaces
	// every field, so an omitted one is nulled rather than left alone.
	assert.Equal(t, "Assessment evidence", sent[0]["name"])
	assert.Equal(t, "produced by an assessment", sent[0]["description"])
	assert.Equal(t, "AC-1", sent[0]["controls"])
	assert.Equal(t, float64(4070908800), sent[0]["signedDate"])
	assert.Equal(t, "evidence.json", sent[0]["filename"])
	assert.Equal(t, "Other", sent[0]["type"])
	assert.Equal(t, "Evidence", sent[0]["category"])
	assert.Equal(t, false, sent[0]["isTemplate"])
}

func boolPtr(b bool) *bool { return &b }

func TestClient_ResolvesTheInstanceAddressAndCredentialsFromTheEnvironment(t *testing.T) {
	spec := emass.ConfigSpec()
	assert.Equal(t, "EMASSER_HOST_URL", spec.BaseURLVar)
	assert.Equal(t, []string{"EMASSER_API_KEY"}, spec.SecretVars)
	// The certificate, key and CA are paths, not secrets: an operator needs to
	// see which certificate a write was made with. The key material itself is
	// read only into the TLS transport and never enters the Config.
	assert.Equal(t, []string{"EMASSER_USER_UID", "EMASSER_CA_FILE_PATH", "EMASSER_CERT_FILE_PATH", "EMASSER_KEY_FILE_PATH"}, spec.PlainVars)
	assert.Equal(t, spec.BaseURLVar, emass.EnvBaseURL)
	assert.Equal(t, spec.SecretVars[0], emass.EnvAPIKey)
	assert.Equal(t, []string{emass.EnvUserUID, emass.EnvCAPath, emass.EnvCertPath, emass.EnvKeyPath}, spec.PlainVars)
}

func TestClient_HasNoFieldAFlagValueCouldBeAssignedTo(t *testing.T) {
	st := reflect.TypeOf(emass.Client{})
	for i := range st.NumField() {
		assert.False(t, st.Field(i).IsExported(),
			"Client.%s is exported: a credential or address could be assigned to it", st.Field(i).Name)
	}
}

func TestClient_RefusesToBuildWithoutACredentialAndNamesTheVariable(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[]}`))
	for _, missing := range []string{emass.EnvAPIKey, emass.EnvBaseURL} {
		t.Run(missing, func(t *testing.T) {
			pairs := env(s.server.URL)
			delete(pairs, missing)
			_, err := emass.NewClient(lookup(pairs))
			require.Error(t, err)
			assert.Contains(t, err.Error(), missing)
			assert.Empty(t, s.requests, "no request may be issued without %s", missing)
		})
	}
}

func TestClient_RefusesAWriteWithoutTheUserUIDRatherThanSendingOne(t *testing.T) {
	// user-uid is required on every POST, PUT and DELETE and ignored on a GET,
	// so an absent one must fail the write and leave reads working.
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[]}`))
	pairs := env(s.server.URL)
	delete(pairs, emass.EnvUserUID)
	c := newClient(t, pairs)

	_, err := c.GetTestResults(context.Background(), testSystem)
	require.NoError(t, err, "a read needs only the API key")
	require.Len(t, s.requests, 1)

	_, err = c.AddTestResults(context.Background(), testSystem,
		[]emass.TestResult{{Control: "AC-1", AssessmentProcedure: "AC-1.1"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), emass.EnvUserUID)
	assert.Len(t, s.requests, 1, "the write must not reach the instance")
}

func TestClient_RejectsASystemIDThatIsNotAnEMASSRecordNumber(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[]}`))
	c := newClient(t, env(s.server.URL))

	for _, id := range []string{"", "not-a-number", "0", "-1", "99999999999999999999"} {
		t.Run(fmt.Sprintf("%q", id), func(t *testing.T) {
			_, err := c.GetTestResults(context.Background(), id)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "system id")
			assert.Empty(t, s.requests)

			// The resolution is a push's first call, so it is where a malformed
			// identifier is met first.
			_, err = c.GetSystem(context.Background(), id)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "system id")
			assert.Empty(t, s.requests)
		})
	}
}

func TestClient_DistinguishesTransportRemoteAndShapeFailures(t *testing.T) {
	t.Run("transport", func(t *testing.T) {
		// A port nothing is listening on: the request never reaches eMASS.
		closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		addr := closed.URL
		closed.Close()

		_, err := newClient(t, env(addr)).GetTestResults(context.Background(), testSystem)
		require.Error(t, err)
		var apiErr *emass.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, emass.FailureTransport, apiErr.Kind)
		assert.Equal(t, 0, apiErr.Status)
	})

	t.Run("remote", func(t *testing.T) {
		s := newStub(t, serveJSON(http.StatusBadRequest,
			`{"meta":{"code":400,"errors":[{"code":"400","message":"systemId is invalid"}]}}`))

		_, err := newClient(t, env(s.server.URL)).GetTestResults(context.Background(), testSystem)
		require.Error(t, err)
		var apiErr *emass.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, emass.FailureRemote, apiErr.Kind)
		assert.Equal(t, http.StatusBadRequest, apiErr.Status)
		assert.Contains(t, string(apiErr.Body), "systemId is invalid")
	})

	t.Run("shape", func(t *testing.T) {
		// 2xx, but data is an object where the specification declares an array.
		s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":{"poamId":7}}`))

		_, err := newClient(t, env(s.server.URL)).GetPoams(context.Background(), testSystem)
		require.Error(t, err)
		var apiErr *emass.APIError
		require.ErrorAs(t, err, &apiErr)
		assert.Equal(t, emass.FailureResponse, apiErr.Kind)
		assert.Equal(t, http.StatusOK, apiErr.Status)
	})
}

func TestClient_NamesTheOperationInEveryFailure(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusInternalServerError, `{"meta":{"code":500}}`))
	c := newClient(t, env(s.server.URL))

	_, err := c.GetArtifacts(context.Background(), testSystem)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reading artifacts")
}

// Exercising the wrapper against a real address is opt-in, following the
// convention HDF_PUSH_LIVE_PACKAGE uses in internal/push/live_test.go. Point it
// at the specification-driven mock, whose static examples are deterministic:
//
//	npx --yes @stoplight/prism-cli@5 mock docs/eMASSRestOpenApi.yaml -p 4010
//	EMASSER_HOST_URL=http://127.0.0.1:4010 EMASSER_API_KEY=123 \
//	  EMASSER_USER_UID=123 go test ./internal/push/emass/ -run Live -v
func TestLive_ReadAndWriteAgainstTheSpecDrivenMock(t *testing.T) {
	if _, ok := os.LookupEnv(emass.EnvBaseURL); !ok {
		t.Skipf("set %s, %s and %s to run this against a mock or an instance",
			emass.EnvBaseURL, emass.EnvAPIKey, emass.EnvUserUID)
	}

	c, err := emass.NewClient(os.LookupEnv)
	require.NoError(t, err)
	ctx := context.Background()

	results, err := c.GetTestResults(ctx, "123")
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, emass.TestResult{
		Control:             "AC-3",
		AssessmentProcedure: "AC-1.1",
		TestedBy:            "Smith, Joe",
		TestDate:            1638741770,
		Description:         "Test result description",
		ComplianceStatus:    "Compliant",
	}, results[0], "the mock serves the specification's own example")
	t.Logf("read: %+v", results[0])

	outcomes, err := c.AddTestResults(ctx, "123", []emass.TestResult{{
		Control:             "AC-1",
		AssessmentProcedure: "AC-1.1",
		TestedBy:            "Smith, Joe",
		TestDate:            1638741660,
		Description:         "Reviewed the policy",
		ComplianceStatus:    "Compliant",
	}})
	require.NoError(t, err)
	require.Len(t, outcomes, 1)
	assert.Equal(t, "AC-1/AC-1.1", outcomes[0].Key)
	assert.NoError(t, outcomes[0].Err)
	t.Logf("write: %+v", outcomes[0])

	// The POA&M create is what the composed-item fix bought: a body carrying
	// members of four different allOf schemas reaches a server driven by the
	// specification itself. Prism enforces the array shape and the field types,
	// so this pins those; it admits a body missing required fields, so it is not
	// evidence of completeness — the unit tests above are.
	poamOutcomes, err := c.AddPoams(ctx, "123", []emass.Poam{{
		ExternalUID:                    "hdf-push-1",
		Status:                         "Ongoing",
		VulnerabilityDescription:       "Policy not reviewed in the last year",
		SourceIdentifyingVulnerability: "InSpec",
		PocOrganization:                "Example Org",
		Resources:                      "Assessment staff",
		ControlAcronym:                 "AC-1",
		Severity:                       "CAT II",
		ScheduledCompletionDate:        4070908800,
		Comments:                       "Raised by an evidence-package push",
		Milestones: []emass.Milestone{
			{Description: "Review and reissue the policy", ScheduledCompletionDate: 4070908800},
		},
	}})
	require.NoError(t, err)
	require.Len(t, poamOutcomes, 1)
	assert.NoError(t, poamOutcomes[0].Err)
	t.Logf("poam write: %+v", poamOutcomes[0])
}

// eMASS filters some reads by default, and the generated client sends those
// defaults whether or not the caller asked for them. Pinning each one here
// states the adapter's choice and fails if a regenerated client stops sending
// it, which would silently widen or narrow what a push compares against.
func TestClient_StatesTheFiltersItReadsUnder(t *testing.T) {
	t.Run("test results are the latest per assessment procedure", func(t *testing.T) {
		s := newStub(t, serveJSON(http.StatusOK, `{"data":[]}`))
		_, err := newClient(t, env(s.server.URL)).GetTestResults(context.Background(), testSystem)
		require.NoError(t, err)
		require.Len(t, s.requests, 1)
		assert.Equal(t, "true", s.requests[0].Query.Get("latestOnly"))
	})

	t.Run("POA&M items are the system's own", func(t *testing.T) {
		s := newStub(t, serveJSON(http.StatusOK, `{"data":[]}`))
		_, err := newClient(t, env(s.server.URL)).GetPoams(context.Background(), testSystem)
		require.NoError(t, err)
		require.Len(t, s.requests, 1)
		assert.Equal(t, "true", s.requests[0].Query.Get("systemOnly"))
	})

	t.Run("artifacts are the system's own", func(t *testing.T) {
		s := newStub(t, serveJSON(http.StatusOK, `{"data":[]}`))
		_, err := newClient(t, env(s.server.URL)).GetArtifacts(context.Background(), testSystem)
		require.NoError(t, err)
		require.Len(t, s.requests, 1)
		assert.Equal(t, "true", s.requests[0].Query.Get("systemOnly"))
	})
}

// A redirect to another host must not take the credentials with it. Go's client
// copies custom headers onto a redirected request, so an instance address that
// resolves to a redirector would hand the api key to whatever it points at.
func TestClient_DoesNotCarryCredentialsToAnotherHost(t *testing.T) {
	elsewhere := newStub(t, serveJSON(http.StatusOK, `{"data":[]}`))

	redirector := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, elsewhere.server.URL+"/api/systems/123/poams", http.StatusFound)
	})

	_, err := newClient(t, env(redirector.server.URL)).GetPoams(context.Background(), testSystem)
	require.Error(t, err, "a cross-host redirect must fail rather than follow")
	assert.Empty(t, elsewhere.requests, "the second host was contacted at all")

	assert.ErrorIs(t, err, emassapi.ErrCrossHostRedirect)
}

// The generated client dumps whole requests and responses to the standard
// logger when its Debug flag is set, credentials included. Nothing may turn
// that on: an operator troubleshooting a push would write both keys to wherever
// the log goes.
func TestClient_NeverLogsTheCredentials(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	flags := log.Flags()
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	})

	s := newStub(t, serveJSON(http.StatusOK, `{"data":[]}`))
	_, err := newClient(t, env(s.server.URL)).GetPoams(context.Background(), testSystem)
	require.NoError(t, err)
	require.Len(t, s.requests, 1, "the request must have been made, or this proves nothing")
	require.Equal(t, testAPIKey, s.requests[0].Header.Get("api-key"), "the key must have been sent, or this proves nothing")

	assert.NotContains(t, logged.String(), testAPIKey, "the api key reached the log")
	assert.NotContains(t, logged.String(), testUserUID, "the user id reached the log")
}

// isActive is required and non-pointer in the update body, so it always
// serializes: there is no way to say "leave this milestone alone". The adapter
// must therefore default an unspecified milestone to active, because the zero
// value it would otherwise send retires it.
func TestClient_DoesNotRetireAMilestoneItWasNotAskedTo(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK,
		`{"meta":{"code":200},"data":[{"poamId":45,"externalUid":"ext-1","success":true}]}`))

	_, err := newClient(t, env(s.server.URL)).UpdatePoams(context.Background(), testSystem, []emass.Poam{{
		PoamID: 45, DisplayPoamID: 100045, ExternalUID: "ext-1", Status: "Ongoing",
		Milestones: []emass.Milestone{
			{Description: "unspecified", ScheduledCompletionDate: 4070908800},
			{Description: "retired", ScheduledCompletionDate: 4070908800, IsActive: boolPtr(false)},
			{Description: "explicitly active", ScheduledCompletionDate: 4070908800, IsActive: boolPtr(true)},
		},
	}})
	require.NoError(t, err)
	require.Len(t, s.requests, 1)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(s.requests[0].Body, &sent))
	require.Len(t, sent, 1)
	milestones, ok := sent[0]["milestones"].([]any)
	require.True(t, ok)
	require.Len(t, milestones, 3)

	byDescription := map[string]any{}
	for _, m := range milestones {
		entry := m.(map[string]any)
		byDescription[entry["description"].(string)] = entry["isActive"]
	}
	assert.Equal(t, true, byDescription["unspecified"],
		"an unspecified milestone must not be retired by the zero value")
	assert.Equal(t, false, byDescription["retired"])
	assert.Equal(t, true, byDescription["explicitly active"])
}

// An optional field the push never set must be absent, not sent as an empty
// string or a zero date: eMASS reads a sent empty value as "clear this field".
func TestClient_OmitsOptionalFieldsItWasNotGiven(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK,
		`{"meta":{"code":200},"data":[{"poamId":45,"success":true}]}`))

	_, err := newClient(t, env(s.server.URL)).AddPoams(context.Background(), testSystem, []emass.Poam{{
		Status:                         "Ongoing",
		VulnerabilityDescription:       "a finding",
		SourceIdentifyingVulnerability: "InSpec",
		PocOrganization:                "Org",
		Resources:                      "staff",
	}})
	require.NoError(t, err)
	require.Len(t, s.requests, 1)

	var sent []map[string]any
	require.NoError(t, json.Unmarshal(s.requests[0].Body, &sent))
	require.Len(t, sent, 1)
	for _, field := range []string{
		"externalUid", "controlAcronym", "severity", "rawSeverity", "comments",
		"scheduledCompletionDate", "completionDate",
	} {
		assert.NotContains(t, sent[0], field, "%s was not set, so it must not be sent", field)
	}
	// The required five must still be there, or this passes vacuously.
	assert.Equal(t, "Ongoing", sent[0]["status"])
	assert.Equal(t, "staff", sent[0]["resources"])
}

// A reply with more outcomes than the push sent cannot be matched to objects by
// position, and indexing into the sent slice would panic.
func TestClient_RejectsMoreOutcomesThanObjectsSent(t *testing.T) {
	s := newStub(t, serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"poamId":1,"success":true},
		{"poamId":2,"success":true}
	]}`))

	_, err := newClient(t, env(s.server.URL)).AddPoams(context.Background(), testSystem,
		[]emass.Poam{{ExternalUID: "only-one", Status: "Ongoing"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "2 outcomes")
	assert.Contains(t, err.Error(), "1 objects")
}

// mtlsServer is an eMASS instance behind TLS. It records the client
// certificate subject each request presented, and counts the connections it
// accepted so a test can prove a refused configuration never dialed it.
type mtlsServer struct {
	server   *httptest.Server
	subjects []string
	conns    atomic.Int32
}

const testClientName = "emass-push-client"

func newMTLSServer(t *testing.T, pki *httpguardtest.PKI, auth tls.ClientAuthType, respond http.HandlerFunc) *mtlsServer {
	t.Helper()
	m := &mtlsServer{}
	m.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subject := ""
		if len(r.TLS.PeerCertificates) > 0 {
			subject = r.TLS.PeerCertificates[0].Subject.CommonName
		}
		m.subjects = append(m.subjects, subject)
		respond(w, r)
	}))
	m.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.ServerCertificate(t)},
		ClientAuth:   auth,
		ClientCAs:    pki.Pool(),
		MinVersion:   tls.VersionTLS12,
	}
	m.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			m.conns.Add(1)
		}
	}
	m.server.StartTLS()
	t.Cleanup(m.server.Close)
	return m
}

// mtlsEnv points the client at baseURL, trusting pki, presenting the pair given.
func mtlsEnv(t *testing.T, baseURL string, pki *httpguardtest.PKI, certPath, keyPath string) map[string]string {
	t.Helper()
	pairs := env(baseURL)
	pairs[emass.EnvCAPath] = pki.WriteCA(t)
	pairs[emass.EnvCertPath] = certPath
	pairs[emass.EnvKeyPath] = keyPath
	return pairs
}

// readOrWrite answers a GET as a test-results read and anything else as a
// successful test-results write, so one server serves both halves of a test.
func readOrWrite(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
			{"systemId":42,"control":"AC-1","cci":"CCI-000001","assessmentProcedure":"AC-1.1",
			 "testedBy":"Smith, Joe","testDate":1638741660,"description":"Reviewed the policy",
			 "complianceStatus":"Compliant"}]}`)(w, r)
		return
	}
	serveJSON(http.StatusOK, `{"meta":{"code":200},"data":[
		{"systemId":42,"cci":"CCI-000001","success":true}]}`)(w, r)
}

func TestClient_PresentsTheClientCertificateFromTheEnvironment(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	certPath, keyPath := pki.WriteClientPair(t, testClientName)
	m := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, readOrWrite)
	c := newClient(t, mtlsEnv(t, m.server.URL, pki, certPath, keyPath))

	read, err := c.GetTestResults(context.Background(), testSystem)
	require.NoError(t, err, "the handshake must succeed, not merely the config be populated")
	require.Len(t, read, 1)
	assert.Equal(t, "AC-1.1", read[0].AssessmentProcedure)

	written, err := c.AddTestResults(context.Background(), testSystem,
		[]emass.TestResult{{Control: "AC-1", AssessmentProcedure: "AC-1.1", ComplianceStatus: "Compliant"}})
	require.NoError(t, err)
	require.Len(t, written, 1)
	assert.NoError(t, written[0].Err)

	t.Logf("negotiated client certificate subject CN per request: %v", m.subjects)
	t.Logf("converted read: %+v", read)
	t.Logf("converted write outcome: key=%s err=%v", written[0].Key, written[0].Err)
	assert.Equal(t, []string{testClientName, testClientName}, m.subjects,
		"the server must have verified the configured certificate on the read and the write")
}

func TestClient_RefusesAnUnusableCertificateBeforeAnyConnection(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	certPath, keyPath := pki.WriteClientPair(t, testClientName)
	encryptedKey := filepath.Join(t.TempDir(), "encrypted.key")
	require.NoError(t, os.WriteFile(encryptedKey, pem.EncodeToMemory(&pem.Block{
		Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("placeholder ciphertext"),
	}), 0o600))
	absent := filepath.Join(t.TempDir(), "absent.pem")

	// blameless lists the variables the message must not name: an operator told
	// to fix the wrong file is worse off than one told nothing.
	cases := []struct {
		name      string
		set       map[string]string
		unset     string
		variable  string
		says      string
		blameless []string
	}{
		{"the certificate file does not exist", map[string]string{emass.EnvCertPath: absent}, "",
			emass.EnvCertPath, strconv.Quote(absent), []string{emass.EnvKeyPath, emass.EnvCAPath}},
		{"the key file does not exist", map[string]string{emass.EnvKeyPath: absent}, "",
			emass.EnvKeyPath, strconv.Quote(absent), []string{emass.EnvCertPath, emass.EnvCAPath}},
		{"the certificate does not pair with the key", map[string]string{emass.EnvCertPath: pki.WriteCA(t)}, "",
			emass.EnvCertPath, "does not match", []string{emass.EnvCAPath}},
		{"the key is encrypted", map[string]string{emass.EnvKeyPath: encryptedKey}, "",
			emass.EnvKeyPath, "is encrypted", []string{emass.EnvCertPath, emass.EnvCAPath}},
		{"the CA file does not exist", map[string]string{emass.EnvCAPath: absent}, "",
			emass.EnvCAPath, strconv.Quote(absent), []string{emass.EnvCertPath, emass.EnvKeyPath}},
		{"a certificate without a key", nil, emass.EnvKeyPath,
			emass.EnvKeyPath, emass.EnvCertPath, []string{emass.EnvCAPath}},
		{"a key without a certificate", nil, emass.EnvCertPath,
			emass.EnvCertPath, emass.EnvKeyPath, []string{emass.EnvCAPath}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, readOrWrite)
			pairs := mtlsEnv(t, m.server.URL, pki, certPath, keyPath)
			for k, v := range tc.set {
				pairs[k] = v
			}
			if tc.unset != "" {
				delete(pairs, tc.unset)
			}

			_, err := emass.NewClient(lookup(pairs))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.variable, "the message must name the variable to fix")
			assert.Contains(t, err.Error(), tc.says)
			for _, other := range tc.blameless {
				assert.NotContains(t, err.Error(), other, "the message blames a variable that is not at fault")
			}
			assert.Zero(t, m.conns.Load(), "a refused configuration must never dial the instance")
		})
	}

	t.Run("the key file is unreadable", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("file mode bits do not deny a read here")
		}
		unreadable := filepath.Join(t.TempDir(), "unreadable.key")
		key, err := os.ReadFile(keyPath)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(unreadable, key, 0o000))

		m := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, readOrWrite)
		pairs := mtlsEnv(t, m.server.URL, pki, certPath, unreadable)
		_, err = emass.NewClient(lookup(pairs))
		require.Error(t, err)
		assert.Contains(t, err.Error(), emass.EnvKeyPath)
		assert.NotContains(t, err.Error(), emass.EnvCertPath, "only the key is unreadable")
		assert.Contains(t, err.Error(), "permission denied")
		assert.Zero(t, m.conns.Load())
	})
}

func TestClient_WorksWithoutACertificateAgainstAServerThatAsksForNone(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	m := newMTLSServer(t, pki, tls.NoClientCert, readOrWrite)
	pairs := env(m.server.URL)
	pairs[emass.EnvCAPath] = pki.WriteCA(t)

	got, err := newClient(t, pairs).GetTestResults(context.Background(), testSystem)
	require.NoError(t, err, "mTLS is optional: no certificate configured must still connect")
	require.Len(t, got, 1)
	assert.Equal(t, []string{""}, m.subjects, "no certificate was configured, so none may be presented")
}

func TestClient_NeverLeaksTheCertificateOrKey(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	flags := log.Flags()
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(os.Stderr)
		log.SetFlags(flags)
	})

	pki := httpguardtest.NewPKI(t)
	certPath, keyPath := pki.WriteClientPair(t, testClientName)
	m := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, readOrWrite)

	_, err := newClient(t, mtlsEnv(t, m.server.URL, pki, certPath, keyPath)).GetTestResults(context.Background(), testSystem)
	require.NoError(t, err)
	require.Equal(t, []string{testClientName}, m.subjects, "the certificate must have been used, or this proves nothing")

	_, refused := emass.NewClient(lookup(mtlsEnv(t, m.server.URL, pki, pki.WriteCA(t), keyPath)))
	require.Error(t, refused, "a mismatched pair must fail, or this proves nothing about its message")

	for _, path := range []string{certPath, keyPath} {
		material := pemBody(t, path)
		assert.NotContains(t, logged.String(), material, "%s reached the log", filepath.Base(path))
		assert.NotContains(t, refused.Error(), material, "%s reached an error message", filepath.Base(path))
	}
}

// pemBody returns the base64 body of the first PEM block in path, the part a
// leak would carry.
func pemBody(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	lines := strings.Split(strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes}))), "\n")
	require.Greater(t, len(lines), 2)
	return lines[1]
}

func TestClient_RefusesACrossHostRedirectOverMutualTLS(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	certPath, keyPath := pki.WriteClientPair(t, testClientName)
	elsewhere := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, readOrWrite)
	redirector := newMTLSServer(t, pki, tls.RequireAndVerifyClientCert, func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, elsewhere.server.URL+"/api/systems/42/poams", http.StatusFound)
	})

	_, err := newClient(t, mtlsEnv(t, redirector.server.URL, pki, certPath, keyPath)).GetPoams(context.Background(), testSystem)
	require.Error(t, err, "a cross-host redirect must fail rather than follow")
	assert.ErrorIs(t, err, emassapi.ErrCrossHostRedirect)
	assert.Equal(t, []string{testClientName}, redirector.subjects, "the first hop must have been made over mTLS")
	assert.Zero(t, elsewhere.conns.Load(), "the second host was dialed at all")
}

// A replaced default transport is not a *http.Transport, so the TLS settings
// have nothing to be installed on. Building anyway would push without them.
func TestClient_RefusesToBuildOnAReplacedDefaultTransport(t *testing.T) {
	original := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("the replacement must never be used")
	})
	t.Cleanup(func() { http.DefaultTransport = original })

	_, err := emass.NewClient(lookup(env("https://emass.example.invalid")))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "http.DefaultTransport has been replaced")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
