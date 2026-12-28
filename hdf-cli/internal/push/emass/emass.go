// Package emass adapts an HDF evidence package to the eMASS REST API, as the
// crosswalk at site/docs/guides/emass-crosswalk.md maps it. It implements
// push.Target and holds every eMASS-specific name; the reconciler, the receipt
// and the conflict policy stay in the parent package.
package emass

import (
	"context"
	"errors"
)

// API is the subset of eMASS this adapter uses, in this package's own types.
//
// The adapter speaks to this rather than to a generated client so that a change
// to the generated surface lands in the one wrapper that implements it. The
// types below carry only the fields the crosswalk maps, not a mirror of the API.
type API interface {
	// GetSystem reads the system a push targets. A push resolves it before
	// anything else, so an identifier eMASS does not hold fails before a write.
	GetSystem(ctx context.Context, systemID string) (System, error)

	GetTestResults(ctx context.Context, systemID string) ([]TestResult, error)
	GetPoams(ctx context.Context, systemID string) ([]Poam, error)
	GetArtifacts(ctx context.Context, systemID string) ([]Artifact, error)

	// AddTestResults is a batch: eMASS accepts several per request and reports
	// an outcome per object.
	AddTestResults(ctx context.Context, systemID string, results []TestResult) ([]ObjectOutcome, error)
	AddPoams(ctx context.Context, systemID string, poams []Poam) ([]ObjectOutcome, error)
	UpdatePoams(ctx context.Context, systemID string, poams []Poam) ([]ObjectOutcome, error)
	AddArtifact(ctx context.Context, systemID string, a Artifact, content []byte) (ObjectOutcome, error)
	UpdateArtifact(ctx context.Context, systemID string, a Artifact) (ObjectOutcome, error)
}

// ErrSystemNotFound reports a system id eMASS holds no record for, as distinct
// from a read that failed to find out.
var ErrSystemNotFound = errors.New("eMASS holds no system with that id")

// System is the eMASS system a push writes to, carrying what an operator
// recognizes it by.
type System struct {
	ID      string
	Name    string
	Acronym string
}

// ObjectOutcome is eMASS's per-object result within a request. eMASS reports
// these individually, so one rejected entity does not invalidate the others.
type ObjectOutcome struct {
	// Key identifies which submitted entity this outcome belongs to, in the
	// adapter's own natural-key terms.
	Key string
	// PoamID and MilestoneID are the identifiers eMASS assigned, where it
	// assigns one.
	PoamID      int64
	MilestoneID int64
	Err         error
}

// TestResult is eMASS's test result. The write body carries exactly five fields
// and nothing else; control and cci are read-only and derived by eMASS from the
// assessment procedure.
type TestResult struct {
	Control             string `json:"control,omitempty"`
	AssessmentProcedure string `json:"assessmentProcedure"`
	TestedBy            string `json:"testedBy"`
	TestDate            int64  `json:"testDate"`
	Description         string `json:"description"`
	ComplianceStatus    string `json:"complianceStatus"`
}

// Poam is eMASS's POA&M item, restricted to what the crosswalk maps.
//
// ExternalUID carries the HDF requirement id. eMASS documents it as "for use
// with associating POA&Ms", and it is the only handle a push has: a POA&M has no
// natural key, so one eMASS did not receive from us cannot be correlated.
type Poam struct {
	PoamID                         int64  `json:"poamId,omitempty"`
	DisplayPoamID                  int64  `json:"displayPoamId,omitempty"`
	ExternalUID                    string `json:"externalUid,omitempty"`
	Status                         string `json:"status"`
	VulnerabilityDescription       string `json:"vulnerabilityDescription"`
	SourceIdentifyingVulnerability string `json:"sourceIdentifyingVulnerability"`
	PocOrganization                string `json:"pocOrganization"`
	Resources                      string `json:"resources"`
	ControlAcronym                 string `json:"controlAcronym,omitempty"`
	Severity                       string `json:"severity,omitempty"`
	RawSeverity                    string `json:"rawSeverity,omitempty"`
	ScheduledCompletionDate        int64  `json:"scheduledCompletionDate,omitempty"`
	CompletionDate                 int64  `json:"completionDate,omitempty"`
	Comments                       string `json:"comments,omitempty"`

	// Milestones ride in the POA&M body: both POA&M write bodies compose the
	// milestones array, while the standalone endpoint needs a {poamId} in its path
	// that a POA&M created in this same push does not have yet.
	Milestones []Milestone `json:"milestones,omitempty"`

	// CreatedDate is read-only and feeds conflict layer 2.
	CreatedDate int64 `json:"createdDate,omitempty"`
}

// Milestone is eMASS's milestone, carried inside a Poam. IsActive is required on
// the milestones array of a POA&M PUT and keeps a re-push from duplicating them.
type Milestone struct {
	MilestoneID             int64  `json:"milestoneId,omitempty"`
	PoamID                  int64  `json:"poamId,omitempty"`
	Description             string `json:"description"`
	ScheduledCompletionDate int64  `json:"scheduledCompletionDate"`
	IsActive                *bool  `json:"isActive,omitempty"`

	CreatedDate int64 `json:"createdDate,omitempty"`
}

// Artifact is eMASS's artifact metadata. The file itself goes as multipart on a
// POST; a PUT updates the metadata and replaces every field it does not carry.
type Artifact struct {
	Filename    string `json:"filename"`
	IsTemplate  bool   `json:"isTemplate"`
	Type        string `json:"type"`
	Category    string `json:"category"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	Controls    string `json:"controls,omitempty"`
	SignedDate  int64  `json:"signedDate,omitempty"`
}
