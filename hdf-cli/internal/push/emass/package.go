package emass

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
)

// Scheme is the identifierScheme under which hdf-system.identifier is read as an
// eMASS system id. It is this tool's rule, as the crosswalk records.
const Scheme = "https://emass.mil"

// SystemID reads the eMASS system id from an HDF system document's identifier.
func SystemID(identifier, scheme string) (string, error) {
	switch {
	case scheme == "":
		return "", fmt.Errorf("the hdf-system document carries no identifierScheme; set it to %s to name an eMASS system", Scheme)
	case scheme != Scheme:
		return "", fmt.Errorf("the hdf-system identifierScheme is %q, so its identifier was not issued by eMASS; an eMASS push needs %s", scheme, Scheme)
	case strings.TrimSpace(identifier) == "":
		return "", errors.New("the hdf-system document carries no identifier to push to")
	}
	return identifier, nil
}

// The variables that may supply an operator input value in place of the file.
// The procedure map has no variable: it is a mapping, not a value.
const (
	EnvPocOrganization = "HDF_EMASS_POC_ORGANIZATION"
	EnvResources       = "HDF_EMASS_RESOURCES"
	EnvTestedBy        = "HDF_EMASS_TESTED_BY"
)

// operatorFile is the operator input file's shape.
type operatorFile struct {
	PocOrganization      string            `json:"pocOrganization"`
	Resources            string            `json:"resources"`
	TestedBy             string            `json:"testedBy"`
	AssessmentProcedures map[string]string `json:"assessmentProcedures"`
}

// ReadOperatorInput combines the operator input file, which may be nil, with the
// environment. A value both supply must agree.
func ReadOperatorInput(file []byte, lookup func(string) (string, bool)) (OperatorInput, error) {
	var parsed operatorFile
	if file != nil {
		decoder := json.NewDecoder(bytes.NewReader(file))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&parsed); err != nil {
			return OperatorInput{}, fmt.Errorf("reading the operator input file: %w", err)
		}
	}

	input := OperatorInput{AssessmentProcedure: parsed.AssessmentProcedures}
	for _, field := range []struct {
		key, variable, fromFile string
		into                    *string
	}{
		{"pocOrganization", EnvPocOrganization, parsed.PocOrganization, &input.PocOrganization},
		{"resources", EnvResources, parsed.Resources, &input.Resources},
		{"testedBy", EnvTestedBy, parsed.TestedBy, &input.TestedBy},
	} {
		fromEnv, _ := lookup(field.variable)
		if field.fromFile != "" && fromEnv != "" && field.fromFile != fromEnv {
			return OperatorInput{}, fmt.Errorf(
				"%s is %q in the operator input file and %q in %s; set it in one place", field.key, field.fromFile, fromEnv, field.variable)
		}
		*field.into = field.fromFile
		if *field.into == "" {
			*field.into = fromEnv
		}
	}
	return input, nil
}

// Document is one HDF document of an evidence package, already read and parsed:
// its package-relative URI and the items a derivation reads from it.
type Document struct {
	URI   string
	Items []map[string]any
}

// Documents is an evidence package's content as this adapter reads it.
type Documents struct {
	// Results carry each results document's requirements, across its baselines.
	Results []Document
	// Amendments carry each amendments document's overrides.
	Amendments []Document
	// Evidence is the package's externalEvidence[].
	Evidence []map[string]any
}

// Prepared is what a package yields for a push: the entities to reconcile, those
// the push will not write, and notices about what it writes imperfectly.
type Prepared struct {
	Entities []push.Entity
	Withheld []push.Withheld
	Notices  []string
}

// Prepare derives every entity a package carries. Sources name the document an
// entity came from, so a receipt entry traces back to it.
func Prepare(docs Documents, input OperatorInput) (Prepared, error) {
	var prepared Prepared
	for _, doc := range docs.Results {
		derived, err := DeriveTestResults(doc.Items, input)
		if err != nil {
			return Prepared{}, fmt.Errorf("%s: %w", doc.URI, err)
		}
		prepared.Entities = append(prepared.Entities, sourced(doc.URI, derived.Entities)...)
		prepared.withhold(doc.URI, push.KindTestResult, push.OutcomeSkippedUnverifiable, derived.Unverifiable)
		prepared.withhold(doc.URI, push.KindTestResult, push.OutcomeFailed, derived.Unmapped)
		for _, s := range derived.Truncated {
			prepared.Notices = append(prepared.Notices, fmt.Sprintf("%s: %s", s.RequirementID, s.Reason))
		}
	}
	for _, doc := range docs.Amendments {
		derived, err := DerivePoams(doc.Items, input)
		if err != nil {
			return Prepared{}, fmt.Errorf("%s: %w", doc.URI, err)
		}
		prepared.Entities = append(prepared.Entities, sourced(doc.URI, derived.Entities)...)
		prepared.withhold(doc.URI, push.KindPOAM, push.OutcomeFailed, derived.Unmapped)
	}
	artifacts, err := DeriveArtifacts(docs.Evidence, input)
	if err != nil {
		return Prepared{}, err
	}
	prepared.Entities = append(prepared.Entities, artifacts...)
	return prepared, nil
}

func sourced(uri string, entities []push.Entity) []push.Entity {
	for i := range entities {
		entities[i].Source = uri + "#" + entities[i].Source
	}
	return entities
}

// withhold records requirements by id: one the push did not write has no
// natural key of the entity it would have become.
func (p *Prepared) withhold(uri string, kind push.EntityKind, outcome push.Outcome, skipped []Skipped) {
	label := "requirements"
	if kind == push.KindPOAM {
		label = "overrides"
	}
	for _, s := range skipped {
		p.Withheld = append(p.Withheld, push.Withheld{
			Kind: kind, Key: s.RequirementID, Outcome: outcome, Reason: s.Reason,
			Source: fmt.Sprintf("%s#%s[%s]", uri, label, s.RequirementID),
		})
	}
}
