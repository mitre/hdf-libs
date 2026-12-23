package amend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// ErrNoInForceOverrides is returned when the results hold no override to extract.
var ErrNoInForceOverrides = errors.New("the results carry no inline override in force at their timestamp")

// ErrExpiredOverrides is returned when an inline override's own deadline has passed
// without a later decision revoking it: a lapse to review, never something to drop.
var ErrExpiredOverrides = errors.New("inline overrides expired without being revoked")

// amendmentFields are the requirement fields an amendment writes or derives.
var amendmentFields = []string{
	"statusOverrides", "disposition", "effectiveStatus", "effectiveImpact", "effectiveChecksum",
}

// ExtractOptions selects how ExtractOverrides writes its document.
type ExtractOptions struct {
	// Draft marks the document _draft and leaves it unchained, for an untrusted source.
	Draft bool
}

// ExtractResult is the extracted amendments document and what went into it.
type ExtractResult struct {
	Output    []byte
	Extracted int
	// Revoked counts the inline overrides a later decision ended by Reference, left out.
	Revoked int
	// Reference is the instant expiry was judged at: the results timestamp when it has one.
	Reference string
	// KeptChain reports that the overrides' own verified chain was written unchanged.
	KeptChain bool
}

// overrideSource locates one inline override, so a refusal can name it.
type overrideSource struct {
	baseline, requirement string
	index                 int
}

func (s overrideSource) String() string {
	return fmt.Sprintf("requirement %q in baseline %q, statusOverrides[%d]", s.requirement, s.baseline, s.index)
}

// ExtractOverrides is the inverse of buildStatusOverride: every inline statusOverrides
// entry in force at the results timestamp becomes a Standalone_Override carrying its
// fields unchanged plus requirementId and baselineRef, in document order. The derived
// fields are never copied; apply recomputes them. The document is chained unless
// opts.Draft, and an override that cannot form a valid Standalone_Override is refused.
func ExtractOverrides(results []byte, opts ExtractOptions) (ExtractResult, error) {
	doc, err := decodePreservingNumbers(results)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("failed to parse results JSON: %w", err)
	}
	reference, err := referenceInstant(doc)
	if err != nil {
		return ExtractResult{}, err
	}
	collected, err := collectInForce(doc, hdfutil.ParseTimestamp(reference))
	if err != nil {
		return ExtractResult{}, err
	}
	if len(collected.expired) > 0 {
		return ExtractResult{}, fmt.Errorf("%w at %s; review each at its source before extracting:\n  %s",
			ErrExpiredOverrides, reference, strings.Join(collected.expired, "\n  "))
	}
	overrides, sources, revoked := collected.overrides, collected.sources, collected.revoked
	if len(overrides) == 0 {
		return ExtractResult{Revoked: revoked, Reference: reference},
			fmt.Errorf("%w (%d revoked by %s)", ErrNoInForceOverrides, revoked, reference)
	}
	kept := false
	if !opts.Draft {
		if kept, err = chainExtracted(overrides, sources); err != nil {
			return ExtractResult{}, err
		}
	}
	amendments := map[string]interface{}{
		"name":        extractedName(doc),
		"description": "Inline statusOverrides in force at " + reference + ", extracted from HDF results",
		"overrides":   overrides,
	}
	if err := refuseUnformable(amendments, sources); err != nil {
		return ExtractResult{}, err
	}
	if opts.Draft {
		amendments["_draft"] = true
	}
	out, err := json.MarshalIndent(amendments, "", "  ")
	if err != nil {
		return ExtractResult{}, fmt.Errorf("failed to serialize amendments: %w", err)
	}
	return ExtractResult{Output: out, Extracted: len(overrides), Revoked: revoked, Reference: reference,
		KeptChain: kept}, nil
}

// chainExtracted chains the overrides, or keeps the chain they already carry when it
// verifies, reporting which. A signed override is refused: a chain would invalidate it.
func chainExtracted(overrides []map[string]interface{}, sources []overrideSource) (bool, error) {
	var signed []string
	linked := false
	for i, ov := range overrides {
		if _, present := ov["signature"]; present {
			signed = append(signed, fmt.Sprintf("%s (%v) carries signature", sources[i], ov["type"]))
		}
		_, hasLink := ov["previousChecksum"]
		linked = linked || hasLink
	}
	if len(signed) > 0 {
		return false, fmt.Errorf("cannot chain over a signature; extract as a draft "+
			"to carry it unchanged:\n  %s", strings.Join(signed, "\n  "))
	}
	if !linked {
		return false, ChainOverrides(overrides)
	}
	return true, verifyExistingChain(overrides, sources)
}

// verifyExistingChain checks the links the overrides carry with the verifier
// `hdf amend verify` uses, plus that the first links to nothing left out.
func verifyExistingChain(overrides []map[string]interface{}, sources []overrideSource) error {
	const refusal = "the existing chain does not verify, so it can be neither kept nor rewritten: "
	if _, dangling := overrides[0]["previousChecksum"]; dangling {
		return errors.New(refusal + sources[0].String() + " links to an override this document does not carry")
	}
	list := make([]interface{}, len(overrides))
	for i, ov := range overrides {
		list[i] = ov
	}
	if status := verifyOverrideChain(list); !status.Valid {
		return errors.New(refusal + status.Breaks[0])
	}
	return nil
}

// StripOverrides returns the results with every amendment field and the checksums
// describing the amended posture removed, so the scan reads as the tool reported it.
func StripOverrides(results []byte) ([]byte, error) {
	doc, err := decodePreservingNumbers(results)
	if err != nil {
		return nil, fmt.Errorf("failed to parse results JSON: %w", err)
	}
	delete(doc, "preAmendmentChecksum")
	_ = eachRequirement(doc, func(_ map[string]interface{}, _ int, req map[string]interface{}) error {
		for _, field := range amendmentFields {
			delete(req, field)
		}
		return nil
	})
	return json.MarshalIndent(doc, "", "  ")
}

// decodePreservingNumbers decodes one JSON object keeping each number as written.
func decodePreservingNumbers(data []byte) (map[string]interface{}, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]interface{}
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the top-level value")
	}
	return doc, nil
}

// eachRequirement calls fn for every requirement object, stopping at its first error.
func eachRequirement(doc map[string]interface{}, fn func(baseline map[string]interface{}, index int, req map[string]interface{}) error) error {
	baselines, _ := doc["baselines"].([]interface{})
	for i, baselineRaw := range baselines {
		baseline, _ := baselineRaw.(map[string]interface{})
		reqs, _ := baseline["requirements"].([]interface{})
		for _, reqRaw := range reqs {
			req, isObject := reqRaw.(map[string]interface{})
			if !isObject {
				continue
			}
			if err := fn(baseline, i, req); err != nil {
				return err
			}
		}
	}
	return nil
}

// inForceOverrides is what collectInForce found: the overrides in force with their
// sources, how many were revoked, and a description of each that expired unrevoked.
type inForceOverrides struct {
	overrides []map[string]interface{}
	sources   []overrideSource
	revoked   int
	expired   []string
}

// collectInForce gathers the standalone form of every inline override in force at ref.
func collectInForce(doc map[string]interface{}, ref time.Time) (inForceOverrides, error) {
	var out inForceOverrides
	err := eachRequirement(doc, func(baseline map[string]interface{}, index int, req map[string]interface{}) error {
		name, _ := baseline["name"].(string)
		id, _ := req["id"].(string)
		inline, _ := req["statusOverrides"].([]interface{})
		if name == "" && len(inline) > 0 {
			return fmt.Errorf("baseline %d has no name, so its overrides cannot carry a baselineRef", index)
		}
		for i, ovRaw := range inline {
			ov, _ := ovRaw.(map[string]interface{})
			out.add(ov, overrideSource{baseline: name, requirement: id, index: i}, ref)
		}
		return nil
	})
	return out, err
}

// add files one inline override by the ladder's verdict at ref.
func (c *inForceOverrides) add(ov map[string]interface{}, src overrideSource, ref time.Time) {
	window := inlineWindow(ov)
	switch {
	case hdfutil.OverrideRevoked(window, ref):
		c.revoked++
	case hdfutil.OverrideExpired(window, ref):
		c.expired = append(c.expired, fmt.Sprintf("%s (%v) expired at %s", src, ov["type"], ov["expiresAt"]))
	default:
		c.overrides = append(c.overrides, standaloneOverride(ov, src.requirement, src.baseline))
		c.sources = append(c.sources, src)
	}
}

// inlineWindow is the inline override's in-force window in the ladder's shape.
func inlineWindow(ov map[string]interface{}) hdfutil.StatusOverrideInput {
	at := func(key string) time.Time {
		value, _ := ov[key].(string)
		return hdfutil.ParseTimestamp(value)
	}
	return hdfutil.StatusOverrideInput{ExpiresAt: at("expiresAt"), RevokedAt: at("revokedAt")}
}

// standaloneOverride copies every inline field and adds where the override applies.
func standaloneOverride(ov map[string]interface{}, requirementID, baselineName string) map[string]interface{} {
	out := make(map[string]interface{}, len(ov)+2)
	for key, value := range ov {
		out[key] = value
	}
	out["requirementId"] = requirementID
	out["baselineRef"] = baselineName
	return out
}

// refuseUnformable validates the document and names each source override that broke it.
func refuseUnformable(amendments map[string]interface{}, sources []overrideSource) error {
	raw, err := json.Marshal(amendments)
	if err != nil {
		return fmt.Errorf("failed to serialize amendments: %w", err)
	}
	result := validators.ValidateAmendments(raw)
	if result.Valid {
		return nil
	}
	problems := make([]string, 0, len(result.Errors))
	for _, e := range result.Errors {
		if i, ok := overrideIndex(e.Field); ok && i < len(sources) {
			problems = append(problems, sources[i].String()+": "+e.Description)
			continue
		}
		problems = append(problems, formatSchemaError(e))
	}
	return fmt.Errorf("cannot form a valid Standalone_Override from every inline override:\n  %s",
		strings.Join(problems, "\n  "))
}

// extractedName names the document after the one component, else the tool.
func extractedName(doc map[string]interface{}) string {
	subject := "HDF results"
	if tool, _ := doc["tool"].(map[string]interface{}); tool != nil {
		if name, _ := tool["name"].(string); name != "" {
			subject = name
		}
	}
	if components, _ := doc["components"].([]interface{}); len(components) == 1 {
		component, _ := components[0].(map[string]interface{})
		if name, _ := component["name"].(string); name != "" {
			subject = name
		}
	}
	return "Inline overrides from " + subject
}
