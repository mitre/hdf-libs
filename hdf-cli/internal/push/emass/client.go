package emass

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	emassapi "github.com/mitre/emass_client/src/go_client/v3"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/httpguard"
)

// The variables this target reads, matching emasser's own names so one eMASS
// environment serves both tools.
const (
	EnvBaseURL = "EMASSER_HOST_URL"
	EnvAPIKey  = "EMASSER_API_KEY" //nolint:gosec // the name of a variable, not a key
	EnvUserUID = "EMASSER_USER_UID"
	// The client certificate, its key, and a CA bundle to verify the instance
	// with, all PEM. Each is optional here; a real instance refuses a call that
	// presents no certificate.
	EnvCertPath = "EMASSER_CERT_FILE_PATH"
	EnvKeyPath  = "EMASSER_KEY_FILE_PATH"
	EnvCAPath   = "EMASSER_CA_FILE_PATH"
)

// ConfigSpec declares what eMASS needs from the environment. The API key is a
// secret; the user id is rendered, because an operator needs to see which
// account a write was attributed to.
func ConfigSpec() push.ConfigSpec {
	return push.ConfigSpec{
		BaseURLVar: EnvBaseURL,
		SecretVars: []string{EnvAPIKey},
		PlainVars:  []string{EnvUserUID, EnvCAPath, EnvCertPath, EnvKeyPath},
	}
}

// requestTimeout bounds one eMASS call. Artifacts may be 30MB, so it is
// generous; a push of many objects is many calls, each bounded separately.
const requestTimeout = 2 * time.Minute

// Client implements API over the published mitre/emass_client Go module. It is
// the only file that names a generated type, so a regeneration of that client
// lands here and nowhere else in the push layer.
//
// Every field is unexported and NewClient is the only constructor, so no caller
// can assign an address or a credential onto one.
type Client struct {
	api     *emassapi.APIClient
	apiKey  string
	userUID string
}

// NewClient resolves the instance address and credentials from the environment
// and builds a client over them. lookup is injected so this is testable without
// mutating the process environment; the command layer passes os.LookupEnv.
func NewClient(lookup func(string) (string, bool)) (*Client, error) {
	cfg, err := push.Resolve(ConfigSpec(), lookup)
	if err != nil {
		return nil, err
	}
	transport, err := newTransport(cfg)
	if err != nil {
		return nil, err
	}

	generated := emassapi.NewConfiguration()
	generated.Servers = emassapi.ServerConfigurations{{URL: cfg.BaseURL()}}
	// The client's own configuration supplies an http.Client whose CheckRedirect
	// refuses a redirect to another host, so the credentials cannot be carried
	// there. Replacing it would drop that guard, so only its fields are set.
	if generated.HTTPClient == nil {
		generated.HTTPClient = &http.Client{CheckRedirect: emassapi.RefuseCrossHostRedirect}
	}
	generated.HTTPClient.Timeout = requestTimeout
	generated.HTTPClient.Transport = transport

	return &Client{
		api:     emassapi.NewAPIClient(generated),
		apiKey:  cfg.Secret(EnvAPIKey),
		userUID: cfg.Plain(EnvUserUID),
	}, nil
}

// newTransport copies the default transport and installs the TLS settings the
// environment names on it. Only TLS changes: the redirect guard and the timeout
// live on the client around it.
func newTransport(cfg push.Config) (*http.Transport, error) {
	tlsConfig, err := tlsFromEnvironment(cfg)
	if err != nil {
		return nil, err
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("http.DefaultTransport has been replaced, so the TLS settings cannot be installed on a copy of it")
	}
	transport := base.Clone()
	transport.TLSClientConfig = tlsConfig
	return transport, nil
}

// tlsFromEnvironment builds the TLS configuration, and when it cannot, names the
// variable to fix rather than the field it was copied into.
func tlsFromEnvironment(cfg push.Config) (*tls.Config, error) {
	caPath, certPath, keyPath := cfg.Plain(EnvCAPath), cfg.Plain(EnvCertPath), cfg.Plain(EnvKeyPath)
	switch {
	case certPath != "" && keyPath == "":
		return nil, fmt.Errorf("%s is set but %s is not: a client certificate cannot be presented without its key", EnvCertPath, EnvKeyPath)
	case keyPath != "" && certPath == "":
		return nil, fmt.Errorf("%s is set but %s is not: a key cannot be presented without its client certificate", EnvKeyPath, EnvCertPath)
	}
	// Loaded alone first, so a fault in the CA is never blamed on the pair.
	if caPath != "" {
		if _, err := httpguard.NewTLSConfig(httpguard.TLSOptions{CACertPath: caPath}); err != nil {
			return nil, fmt.Errorf("%s cannot be used: %w", EnvCAPath, err)
		}
	}
	tlsConfig, err := httpguard.NewTLSConfig(httpguard.TLSOptions{
		CACertPath:     caPath,
		ClientCertPath: certPath,
		ClientKeyPath:  keyPath,
	})
	if err != nil {
		return nil, fmt.Errorf("%s cannot be used: %w", pairVariable(err, certPath, keyPath), err)
	}
	return tlsConfig, nil
}

// pairVariable names the half of the pair a load failed on. A file that could
// not be opened, or a key that is encrypted, belongs to one variable; a pair that
// does not match, or a key that cannot be parsed, belongs to both.
func pairVariable(err error, certPath, keyPath string) string {
	if errors.Is(err, httpguard.ErrEncryptedKey) {
		return EnvKeyPath
	}
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		switch pathErr.Path {
		case certPath:
			return EnvCertPath
		case keyPath:
			return EnvKeyPath
		}
	}
	return EnvCertPath + " and " + EnvKeyPath
}

// read carries the API key, which every endpoint requires.
func (c *Client) read(ctx context.Context) context.Context {
	keys := map[string]emassapi.APIKey{"apiKey": {Key: c.apiKey}}
	if c.userUID != "" {
		keys["userId"] = emassapi.APIKey{Key: c.userUID}
	}
	return context.WithValue(ctx, emassapi.ContextAPIKeys, keys)
}

// write carries the API key and the user id, which eMASS requires on every
// POST, PUT and DELETE. An absent user id fails here rather than on the wire.
func (c *Client) write(ctx context.Context) (context.Context, error) {
	if c.userUID == "" {
		return nil, fmt.Errorf("%s is not set: eMASS requires a user id on every write, and it comes from the environment, never from a flag", EnvUserUID)
	}
	return c.read(ctx), nil
}

// systemNumber converts the adapter's system id to the int32 the generated
// client takes. A silent zero would push into the wrong system.
func systemNumber(id string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not an eMASS system id: it is the instance's own positive record number", id)
	}
	return n, nil
}

// FailureKind separates the three ways an eMASS call fails, because they call
// for different responses: a transport failure may be worth retrying, a remote
// rejection is the operator's to fix, and an undescribed body means the
// instance and the specification disagree.
type FailureKind string

const (
	// FailureTransport is a request that never reached eMASS.
	FailureTransport FailureKind = "transport"
	// FailureRemote is a non-2xx response carrying eMASS's own error body.
	FailureRemote FailureKind = "remote"
	// FailureResponse is a 2xx whose body the specification does not describe.
	FailureResponse FailureKind = "response"
)

// APIError is a classified eMASS failure.
type APIError struct {
	// Op names what was being done, in the adapter's terms.
	Op   string
	Kind FailureKind
	// Status is the HTTP status, or zero when there was no response.
	Status int
	// Body is the response body eMASS sent, where there was one.
	Body []byte
	err  error
}

func (e *APIError) Error() string {
	switch e.Kind {
	case FailureTransport:
		return fmt.Sprintf("%s: eMASS was not reached: %v", e.Op, e.err)
	case FailureRemote:
		return fmt.Sprintf("%s: eMASS returned %d: %v", e.Op, e.Status, e.err)
	case FailureResponse:
		return fmt.Sprintf("%s: eMASS returned %d with a body the specification does not describe: %v", e.Op, e.Status, e.err)
	default:
		return fmt.Sprintf("%s: %v", e.Op, e.err)
	}
}

func (e *APIError) Unwrap() error { return e.err }

// classify turns the generated client's (response, error) pair into one of the
// three kinds. The generated code returns a nil response only when the request
// never went out, and reports a decode failure with the 2xx still attached.
func classify(op string, resp *http.Response, err error) error {
	if err == nil {
		return nil
	}
	classified := &APIError{Op: op, err: err}
	switch {
	case resp == nil:
		classified.Kind = FailureTransport
	case resp.StatusCode >= http.StatusMultipleChoices:
		classified.Kind, classified.Status = FailureRemote, resp.StatusCode
	default:
		classified.Kind, classified.Status = FailureResponse, resp.StatusCode
	}

	var generated *emassapi.GenericOpenAPIError
	if errors.As(err, &generated) {
		classified.Body = generated.Body()
	}
	return classified
}

// shapeError reports a 2xx that decoded but does not hold together.
func shapeError(op string, resp *http.Response, reason error) error {
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	return &APIError{Op: op, Kind: FailureResponse, Status: status, err: reason}
}

// GetSystem implements API. The id is in the path, so eMASS answers for one
// system or for none, and only a 404 means none.
func (c *Client) GetSystem(ctx context.Context, systemID string) (System, error) {
	const op = "reading the system"
	id, err := systemNumber(systemID)
	if err != nil {
		return System{}, fmt.Errorf("%s: %w", op, err)
	}

	out, resp, err := c.api.SystemsAPI.GetSystem(c.read(ctx), id).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return System{}, fmt.Errorf("%w: %w", ErrSystemNotFound, failure)
		}
		return System{}, failure
	}

	if out == nil || out.Data == nil {
		return System{}, shapeError(op, resp, errors.New("the response carries no system"))
	}
	if got := out.Data.GetSystemId(); got != id {
		return System{}, shapeError(op, resp, fmt.Errorf("the response is for system %d, not the %d requested", got, id))
	}
	return System{
		ID:      strconv.FormatInt(id, 10),
		Name:    out.Data.GetName(),
		Acronym: out.Data.GetAcronym(),
	}, nil
}

// GetTestResults implements API.
func (c *Client) GetTestResults(ctx context.Context, systemID string) ([]TestResult, error) {
	const op = "reading test results"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	// A push compares against the current result for each assessment procedure,
	// not its history.
	out, resp, err := c.api.TestResultsAPI.GetSystemTestResults(c.read(ctx), id).LatestOnly(true).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}

	results := make([]TestResult, 0, len(out.Data))
	for i := range out.Data {
		r := &out.Data[i]
		results = append(results, TestResult{
			Control:             r.GetControl(),
			AssessmentProcedure: r.GetAssessmentProcedure(),
			TestedBy:            r.GetTestedBy(),
			TestDate:            r.GetTestDate(),
			Description:         r.GetDescription(),
			ComplianceStatus:    r.GetComplianceStatus(),
		})
	}
	return results, nil
}

// GetPoams implements API.
func (c *Client) GetPoams(ctx context.Context, systemID string) ([]Poam, error) {
	const op = "reading POA&M items"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	// eMASS also surfaces POA&M items this system inherits, which a push must
	// not try to write.
	out, resp, err := c.api.POAMAPI.GetSystemPoams(c.read(ctx), id).SystemOnly(true).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}

	poams := make([]Poam, 0, len(out.Data))
	for i := range out.Data {
		poams = append(poams, toPoam(&out.Data[i]))
	}
	return poams, nil
}

func toPoam(p *emassapi.PoamResponseGetSystemsDataInner) Poam {
	poam := Poam{
		PoamID:                         p.GetPoamId(),
		DisplayPoamID:                  p.GetDisplayPoamId(),
		ExternalUID:                    p.GetExternalUid(),
		Status:                         p.GetStatus(),
		VulnerabilityDescription:       p.GetVulnerabilityDescription(),
		SourceIdentifyingVulnerability: p.GetSourceIdentifyingVulnerability(),
		PocOrganization:                p.GetPocOrganization(),
		Resources:                      p.GetResources(),
		ControlAcronym:                 p.GetControlAcronym(),
		Severity:                       p.GetSeverity(),
		RawSeverity:                    p.GetRawSeverity(),
		ScheduledCompletionDate:        p.GetScheduledCompletionDate(),
		CompletionDate:                 p.GetCompletionDate(),
		Comments:                       p.GetComments(),
		CreatedDate:                    p.GetCreatedDate(),
	}
	poam.Milestones = make([]Milestone, 0, len(p.Milestones))
	for i := range p.Milestones {
		m := &p.Milestones[i]
		poam.Milestones = append(poam.Milestones, Milestone{
			MilestoneID:             m.GetMilestoneId(),
			PoamID:                  m.GetPoamId(),
			Description:             m.GetDescription(),
			ScheduledCompletionDate: m.GetScheduledCompletionDate(),
			CreatedDate:             m.GetCreatedDate(),
		})
	}
	if len(poam.Milestones) == 0 {
		poam.Milestones = nil
	}
	return poam
}

// GetArtifacts implements API.
func (c *Client) GetArtifacts(ctx context.Context, systemID string) ([]Artifact, error) {
	const op = "reading artifacts"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	// Scoped to this system's own, as for POA&M items.
	out, resp, err := c.api.ArtifactsAPI.GetSystemArtifacts(c.read(ctx), id).SystemOnly(true).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}

	artifacts := make([]Artifact, 0, len(out.Data))
	for i := range out.Data {
		a := &out.Data[i]
		artifacts = append(artifacts, Artifact{
			Filename:    a.GetFilename(),
			IsTemplate:  a.GetIsTemplate(),
			Type:        a.GetType(),
			Category:    a.GetCategory(),
			Name:        a.GetName(),
			Description: a.GetDescription(),
			Controls:    a.GetControls(),
			SignedDate:  a.GetSignedDate(),
		})
	}
	return artifacts, nil
}

// AddTestResults implements API.
func (c *Client) AddTestResults(ctx context.Context, systemID string, results []TestResult) ([]ObjectOutcome, error) {
	const op = "adding test results"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	authed, err := c.write(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	body := make([]emassapi.TestResultsRequestPostBodyItem, 0, len(results))
	for _, r := range results {
		body = append(body, *emassapi.NewTestResultsRequestPostBodyItem(
			r.TestedBy, r.TestDate, r.Description, r.ComplianceStatus, r.AssessmentProcedure))
	}

	out, resp, err := c.api.TestResultsAPI.AddTestResultsBySystemId(authed, id).
		TestResultsRequestPostBodyItem(body).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}
	if len(out.Data) > len(results) {
		return nil, shapeError(op, resp, fmt.Errorf("eMASS reported %d outcomes for the %d objects it was sent", len(out.Data), len(results)))
	}

	// TestResultsPost carries neither control nor assessment procedure, so an
	// outcome can only be matched to its object by position.
	outcomes := make([]ObjectOutcome, 0, len(out.Data))
	for i := range min(len(out.Data), len(results)) {
		d := &out.Data[i]
		outcomes = append(outcomes, ObjectOutcome{
			Key: TestResultKey(results[i].Control, results[i].AssessmentProcedure),
			Err: outcomeError(d.GetSuccess(), d.Errors),
		})
	}
	return outcomes, nil
}

// AddPoams implements API.
func (c *Client) AddPoams(ctx context.Context, systemID string, poams []Poam) ([]ObjectOutcome, error) {
	const op = "adding POA&M items"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	authed, err := c.write(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	body := make([]emassapi.PoamRequestPostBodyItem, 0, len(poams))
	for i := range poams {
		body = append(body, newPoamCreate(&poams[i]))
	}

	out, resp, err := c.api.POAMAPI.AddPoamBySystemId(authed, id).PoamRequestPostBodyItem(body).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}
	return poamOutcomes(op, resp, poams, out)
}

// newPoamCreate fills the create body. Fields eMASS derives or rejects on a
// create are left out: poamId and displayPoamId are assigned by the instance,
// and createdDate is read-only.
func newPoamCreate(p *Poam) emassapi.PoamRequestPostBodyItem {
	var item emassapi.PoamRequestPostBodyItem
	item.SetStatus(p.Status)
	item.SetVulnerabilityDescription(p.VulnerabilityDescription)
	item.SetSourceIdentifyingVulnerability(p.SourceIdentifyingVulnerability)
	item.SetPocOrganization(p.PocOrganization)
	item.SetResources(p.Resources)
	setIfPresent(p.ExternalUID, item.SetExternalUid)
	setIfPresent(p.ControlAcronym, item.SetControlAcronym)
	setIfPresent(p.Severity, item.SetSeverity)
	setIfPresent(p.RawSeverity, item.SetRawSeverity)
	setIfPresent(p.Comments, item.SetComments)
	setIfPresent(p.ScheduledCompletionDate, item.SetScheduledCompletionDate)
	setIfPresent(p.CompletionDate, item.SetCompletionDate)

	for _, m := range p.Milestones {
		var inner emassapi.MilestonesRequiredPostMilestonesInner
		inner.SetDescription(m.Description)
		inner.SetScheduledCompletionDate(m.ScheduledCompletionDate)
		item.Milestones = append(item.Milestones, inner)
	}
	return item
}

// UpdatePoams implements API.
func (c *Client) UpdatePoams(ctx context.Context, systemID string, poams []Poam) ([]ObjectOutcome, error) {
	const op = "updating POA&M items"
	id, err := systemNumber(systemID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	authed, err := c.write(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}

	body := make([]emassapi.PoamRequestPutBodyItem, 0, len(poams))
	for i := range poams {
		body = append(body, newPoamUpdate(&poams[i]))
	}

	out, resp, err := c.api.POAMAPI.UpdatePoamBySystemId(authed, id).PoamRequestPutBodyItem(body).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return nil, failure
	}
	return poamOutcomes(op, resp, poams, out)
}

// newPoamUpdate fills the update body, which replaces every field rather than
// merging, so a caller must send the whole POA&M and not only what changed.
// Milestones carry no identifier here: the body's milestone items declare
// description, scheduled date and isActive alone, so eMASS matches them by
// description and a retiral is isActive=false with the date echoed. isActive is
// required and not a pointer, so it cannot be omitted and its zero value
// retires the milestone — an unspecified one is therefore sent as active.
func newPoamUpdate(p *Poam) emassapi.PoamRequestPutBodyItem {
	var item emassapi.PoamRequestPutBodyItem
	item.SetPoamId(p.PoamID)
	item.SetDisplayPoamId(p.DisplayPoamID)
	item.SetStatus(p.Status)
	item.SetVulnerabilityDescription(p.VulnerabilityDescription)
	item.SetSourceIdentifyingVulnerability(p.SourceIdentifyingVulnerability)
	item.SetPocOrganization(p.PocOrganization)
	item.SetResources(p.Resources)
	setIfPresent(p.ExternalUID, item.SetExternalUid)
	setIfPresent(p.ControlAcronym, item.SetControlAcronym)
	setIfPresent(p.Severity, item.SetSeverity)
	setIfPresent(p.RawSeverity, item.SetRawSeverity)
	setIfPresent(p.Comments, item.SetComments)
	setIfPresent(p.ScheduledCompletionDate, item.SetScheduledCompletionDate)
	setIfPresent(p.CompletionDate, item.SetCompletionDate)

	for _, m := range p.Milestones {
		var inner emassapi.MilestonesRequiredPutMilestonesInner
		inner.SetDescription(m.Description)
		inner.SetScheduledCompletionDate(m.ScheduledCompletionDate)
		inner.SetIsActive(m.IsActive == nil || *m.IsActive)
		item.Milestones = append(item.Milestones, inner)
	}
	return item
}

// poamOutcomes keys each outcome by the externalUid eMASS echoes back, falling
// back to position when it echoes none — which happens for a POA&M the push did
// not give one, and would otherwise lose the outcome entirely.
func poamOutcomes(op string, resp *http.Response, sent []Poam, out *emassapi.PoamResponsePostPutDelete) ([]ObjectOutcome, error) {
	if len(out.Data) > len(sent) {
		return nil, shapeError(op, resp, fmt.Errorf("eMASS reported %d outcomes for the %d objects it was sent", len(out.Data), len(sent)))
	}
	outcomes := make([]ObjectOutcome, 0, len(out.Data))
	for i := range out.Data {
		d := &out.Data[i]
		key := d.GetExternalUid()
		if key == "" {
			key = sent[i].ExternalUID
		}
		outcomes = append(outcomes, ObjectOutcome{
			Key:    key,
			PoamID: d.GetPoamId(),
			Err:    outcomeError(d.GetSuccess(), d.Errors),
		})
	}
	return outcomes, nil
}

// UpdateArtifact implements API.
func (c *Client) UpdateArtifact(ctx context.Context, systemID string, artifact Artifact) (ObjectOutcome, error) {
	const op = "updating an artifact"
	id, err := systemNumber(systemID)
	if err != nil {
		return ObjectOutcome{}, fmt.Errorf("%s: %w", op, err)
	}
	authed, err := c.write(ctx)
	if err != nil {
		return ObjectOutcome{}, fmt.Errorf("%s: %w", op, err)
	}

	// The PUT replaces every field, so one left out is nulled rather than left
	// alone: the whole artifact goes in the body, not only what changed.
	var item emassapi.ArtifactsRequestPutBodyItem
	item.SetFilename(artifact.Filename)
	item.SetIsTemplate(artifact.IsTemplate)
	item.SetType(artifact.Type)
	item.SetCategory(artifact.Category)
	setIfPresent(artifact.Name, item.SetName)
	setIfPresent(artifact.Description, item.SetDescription)
	setIfPresent(artifact.Controls, item.SetControls)
	setIfPresent(artifact.SignedDate, item.SetSignedDate)

	out, resp, err := c.api.ArtifactsAPI.UpdateArtifactBySystemId(authed, id).
		ArtifactsRequestPutBodyItem([]emassapi.ArtifactsRequestPutBodyItem{item}).Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return ObjectOutcome{}, failure
	}
	return singleArtifactOutcome(op, resp, artifact.Filename, out)
}

// setIfPresent calls the setter only for a non-zero value, so an unset optional
// field is omitted from the body rather than sent as an empty string or a zero
// date. eMASS reads a sent empty value as an instruction to clear the field.
func setIfPresent[T comparable](value T, set func(T)) {
	var zero T
	if value != zero {
		set(value)
	}
}

// AddArtifact implements API. The bytes go as multipart, so they are staged in
// a temporary file: the generated client takes an *os.File and sends its base
// name, which is the name eMASS enforces uniqueness on.
func (c *Client) AddArtifact(ctx context.Context, systemID string, a Artifact, content []byte) (ObjectOutcome, error) {
	const op = "adding an artifact"
	id, err := systemNumber(systemID)
	if err != nil {
		return ObjectOutcome{}, fmt.Errorf("%s: %w", op, err)
	}
	authed, err := c.write(ctx)
	if err != nil {
		return ObjectOutcome{}, fmt.Errorf("%s: %w", op, err)
	}

	file, cleanup, err := stageArtifact(a.Filename, content)
	if err != nil {
		return ObjectOutcome{}, fmt.Errorf("%s: %w", op, err)
	}
	defer cleanup()

	out, resp, err := c.api.ArtifactsAPI.AddArtifactsBySystemId(authed, id).
		Filename(file).
		IsTemplate(a.IsTemplate).
		Type_(a.Type).
		Category(a.Category).
		Execute()
	if resp != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if failure := classify(op, resp, err); failure != nil {
		return ObjectOutcome{}, failure
	}
	return singleArtifactOutcome(op, resp, a.Filename, out)
}

func singleArtifactOutcome(op string, resp *http.Response, filename string, out *emassapi.ArtifactsResponsePutPost) (ObjectOutcome, error) {
	if len(out.Data) != 1 {
		return ObjectOutcome{}, shapeError(op, resp, fmt.Errorf("eMASS reported %d outcomes for one artifact", len(out.Data)))
	}
	d := &out.Data[0]
	key := d.GetFilename()
	if key == "" {
		key = filename
	}
	return ObjectOutcome{Key: key, Err: outcomeError(d.GetSuccess(), d.Errors)}, nil
}

// stageArtifact writes content where the generated client can open it. The
// filename must be bare: it becomes a path here and the name eMASS stores.
func stageArtifact(filename string, content []byte) (*os.File, func(), error) {
	noop := func() {}
	if filename == "" || filepath.Base(filename) != filename {
		return nil, noop, fmt.Errorf("artifact filename %q must be a bare file name", filename)
	}

	dir, err := os.MkdirTemp("", "hdf-push-artifact-")
	if err != nil {
		return nil, noop, fmt.Errorf("staging the artifact: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		cleanup()
		return nil, noop, fmt.Errorf("staging the artifact: %w", err)
	}
	file, err := os.Open(path)
	if err != nil {
		cleanup()
		return nil, noop, fmt.Errorf("staging the artifact: %w", err)
	}
	return file, cleanup, nil
}

// outcomeError renders eMASS's per-object verdict. An absent success flag is
// read as a rejection: reporting a write as having landed when eMASS did not
// say so would leave the receipt claiming something it cannot support.
func outcomeError(success bool, raw []interface{}) error {
	if success {
		return nil
	}
	if len(raw) == 0 {
		return errors.New("eMASS rejected the object without reporting why")
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("eMASS rejected the object and its reason could not be read: %w", err)
	}
	return errors.New("eMASS rejected the object: " + string(encoded))
}
