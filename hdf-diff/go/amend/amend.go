// Package amend provides operations for merging HDF amendments into results.
package amend

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	diff "github.com/mitre/hdf-libs/hdf-diff/go/v3"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// MergeResult is the outcome of MergeAmendments: the merged document plus how
// many overrides applied out of how many the amendments carried. Applied < Total
// is a legitimate outcome — a fleet amendments file need not match every host —
// so callers report the ratio rather than treating a shortfall as an error.
type MergeResult struct {
	Output  []byte
	Applied int
	Total   int
	// Unmatched names the overrides that matched no requirement, in document
	// order, so a caller that expected them to land can say which did not.
	Unmatched []string
}

// MergeAmendments applies amendments to an HDF results document.
// It operates on map[string]interface{} to preserve extra fields.
// The original results bytes are not modified; the returned bytes are a new document.
//
// The results input is assumed to be a schema-valid HDF v3 results document;
// the document type and schema are gated by the caller at its boundary (the CLI
// and MCP entry points) before this is invoked.
//
// The cached effective fields and effectiveChecksum are judged at the results
// document's own timestamp, or at the time of the merge when it records none.
func MergeAmendments(results, amendments []byte) (MergeResult, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(results, &doc); err != nil {
		return MergeResult{}, fmt.Errorf("failed to parse results JSON: %w", err)
	}

	var amendDoc map[string]interface{}
	if err := json.Unmarshal(amendments, &amendDoc); err != nil {
		return MergeResult{}, fmt.Errorf("failed to parse amendments JSON: %w", err)
	}

	if err := refuseDraft(amendDoc); err != nil {
		return MergeResult{}, err
	}

	overridesRaw, ok := amendDoc["overrides"]
	if !ok {
		// No overrides — return results unchanged.
		out, err := json.MarshalIndent(doc, "", "  ")
		return MergeResult{Output: out}, err
	}

	overrides, ok := overridesRaw.([]interface{})
	if !ok {
		return MergeResult{}, fmt.Errorf("amendments overrides field is not an array")
	}

	if err := refuseInvalidOverrideStatus(overrides); err != nil {
		return MergeResult{}, err
	}

	total := len(overrides)
	if total == 0 {
		out, err := json.MarshalIndent(doc, "", "  ")
		return MergeResult{Output: out}, err
	}

	// Hash the results exactly as they were read, before any modification.
	checksum := computeSHA256(results)

	// Resolved once so the cached fields and the checksum cannot disagree.
	reference, err := referenceInstant(doc)
	if err != nil {
		return MergeResult{}, err
	}

	// Apply each override to matching requirements.
	applied := 0
	var unmatched []string
	for _, ovRaw := range overrides {
		ov, ok := ovRaw.(map[string]interface{})
		if !ok {
			continue
		}
		reqID, _ := ov["requirementId"].(string)
		if reqID == "" {
			continue
		}
		baselineRef, _ := ov["baselineRef"].(string)
		matched, err := applyOverrideToDoc(doc, ov, reqID, baselineRef, reference)
		if err != nil {
			return MergeResult{}, err
		}
		if matched {
			applied++
		} else {
			unmatched = append(unmatched, reqID)
		}
	}

	// Nothing matched: return the document as it came in. Re-stamping checksums
	// or recording a pre-amendment hash here would rewrite a document that was
	// never amended — one amendments file may cover a fleet and be applied to a
	// host it does not mention.
	if applied == 0 {
		out, err := json.MarshalIndent(doc, "", "  ")
		return MergeResult{Output: out, Total: total, Unmatched: unmatched}, err
	}

	// Resolve the cached effective fields on every requirement that has overrides or
	// a cache, not just the amended ones: the stamp below covers the whole document,
	// so a requirement nothing amended would otherwise keep a stale effectiveStatus
	// beside a checksum hashing the recomputed one.
	resolveCachedEffectiveFields(doc, reference)

	// Re-stamp per-requirement effective checksums: overrides change the
	// effective posture the checksum hashes. Both this and the cached fields
	// use the one reference instant, so they cannot disagree about expiry.
	if err := diff.StampEffectiveChecksums(doc, reference); err != nil {
		return MergeResult{}, fmt.Errorf("failed to stamp effective checksums: %w", err)
	}

	// Record what this document was amended from. Named to stay distinct from
	// the override-level previousChecksum, which chains amendments to each other.
	doc["preAmendmentChecksum"] = map[string]interface{}{
		"algorithm": "sha256",
		"value":     checksum,
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	return MergeResult{Output: out, Applied: applied, Total: total, Unmatched: unmatched}, err
}

// referenceInstant is the instant the cached effective fields are judged at:
// the document's own timestamp, or the time of the merge when it records none.
// Nothing is written back, since timestamp records when the assessment ran.
func referenceInstant(doc map[string]interface{}) (string, error) {
	raw := doc["timestamp"]
	if raw == nil { // absent and JSON null both mean undated, as the typed readers decode them
		return hdfutil.NormalizeTimestamp(time.Now()).Format(time.RFC3339Nano), nil
	}
	ts, isString := raw.(string)
	if !isString || hdfutil.ParseTimestamp(ts).IsZero() {
		return "", fmt.Errorf("the results timestamp %s is not an RFC 3339 date-time, so override expiry cannot be judged against it", strconv.Quote(fmt.Sprint(raw)))
	}
	return ts, nil
}

// applyOverrideToDoc finds the matching requirement across all baselines and
// applies the override.
// applyOverrideToDoc reports whether it found a requirement to apply to. The
// caller needs that answer: an amendments document may legitimately cover a
// fleet and be applied per host, so "matched nothing here" is normal, but it
// must leave the document alone rather than half-stamping it.
func applyOverrideToDoc(doc, override map[string]interface{}, reqID, baselineRef, referenceTimestamp string) (bool, error) {
	baselinesRaw, ok := doc["baselines"]
	if !ok {
		return false, nil
	}
	baselines, ok := baselinesRaw.([]interface{})
	if !ok {
		return false, nil
	}

	matched := false
	for _, bRaw := range baselines {
		baseline, ok := bRaw.(map[string]interface{})
		if !ok {
			continue
		}

		// If baselineRef is specified, only apply to that baseline.
		if baselineRef != "" {
			name, _ := baseline["name"].(string)
			if name != baselineRef {
				continue
			}
		}

		requirementsRaw, ok := baseline["requirements"]
		if !ok {
			continue
		}
		requirements, ok := requirementsRaw.([]interface{})
		if !ok {
			continue
		}

		for _, rRaw := range requirements {
			req, ok := rRaw.(map[string]interface{})
			if !ok {
				continue
			}
			id, _ := req["id"].(string)
			if id != reqID {
				continue
			}

			if err := applyOverrideToReq(req, override, referenceTimestamp); err != nil {
				return false, fmt.Errorf("requirement %s: %w", reqID, err)
			}
			matched = true
		}
	}
	return matched, nil
}

// applyOverrideToReq records the override on the requirement, then resolves the
// cached effective fields from every override it now carries.
func applyOverrideToReq(req, override map[string]interface{}, referenceTimestamp string) error {
	existing, _ := req["statusOverrides"].([]interface{})
	req["statusOverrides"] = append(existing, buildStatusOverride(override))
	return resolveEffectiveFields(req, referenceTimestamp)
}

// validOverrideStatuses is the Result_Status vocabulary an override may name.
var validOverrideStatuses = map[hdf.ResultStatus]bool{
	hdf.Passed: true, hdf.Failed: true, hdf.NotApplicable: true, hdf.NotReviewed: true, hdf.Error: true,
}

// refuseInvalidOverrideStatus rejects an override naming a status outside the
// Result_Status vocabulary. Neither thing that could be written is valid:
// keeping the value emits a document off its own enum, and dropping it leaves a
// status-only override carrying neither a status nor an impact, which
// Status_Override's anyOf forbids. Both entry points schema-gate the amendments
// document before reaching this, so in practice it guards direct library use.
func refuseInvalidOverrideStatus(overrides []interface{}) error {
	for i, ovRaw := range overrides {
		ov, isObject := ovRaw.(map[string]interface{})
		if !isObject {
			continue
		}
		raw, present := ov["status"]
		if !present {
			continue
		}
		status, isString := raw.(string)
		if !isString || !validOverrideStatuses[hdf.ResultStatus(status)] {
			return fmt.Errorf("overrides.%d: status must be one of passed, failed, notApplicable, notReviewed or error", i)
		}
	}
	return nil
}

// resolveEffectiveFields brings the cached effective fields in line with the
// ladder, which resolves them from the governing (most recently applied,
// non-expired) override rather than the one applied last. Every field is
// written from the same helpers the effectiveChecksum is stamped from, so the
// cache and the checksum cannot describe different outcomes. A requirement that
// cannot be typed is an error rather than a stale cache beside a new override.
func resolveEffectiveFields(req map[string]interface{}, referenceTimestamp string) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("cannot resolve its effective fields: %w", err)
	}
	var typed hdf.EvaluatedRequirement
	if err := json.Unmarshal(raw, &typed); err != nil {
		return fmt.Errorf("cannot resolve its effective fields: %w", err)
	}

	req["effectiveStatus"] = diff.ComputeEffectiveStatus(typed, referenceTimestamp)
	req["effectiveImpact"] = diff.ComputeEffectiveImpact(typed, referenceTimestamp)
	if disposition := diff.ComputeDisposition(typed, referenceTimestamp); disposition != nil {
		req["disposition"] = string(*disposition)
	} else {
		delete(req, "disposition")
	}
	return nil
}

// resolveCachedEffectiveFields resolves the cached effective fields on every
// requirement StampEffectiveChecksums will stamp, so no requirement leaves the
// merge with a checksum its own cached fields contradict. One with neither
// overrides nor a cache has nothing to contradict and gains no fields, matching
// what the importers write. A requirement too
// malformed to type is skipped rather than failing the merge, because the stamp
// skips it too: with no fresh checksum written there is nothing to disagree
// with. The amended path keeps treating that as an error, where a new override
// really would be landing beside a stale cache.
func resolveCachedEffectiveFields(doc map[string]interface{}, referenceTimestamp string) {
	baselines, isArray := doc["baselines"].([]interface{})
	if !isArray {
		return
	}
	for _, baselineRaw := range baselines {
		baseline, isObject := baselineRaw.(map[string]interface{})
		if !isObject {
			continue
		}
		reqs, isArray := baseline["requirements"].([]interface{})
		if !isArray {
			continue
		}
		for _, reqRaw := range reqs {
			req, isObject := reqRaw.(map[string]interface{})
			if !isObject || !carriesEffectiveState(req) {
				continue
			}
			_ = resolveEffectiveFields(req, referenceTimestamp)
		}
	}
}

// carriesEffectiveState reports whether req has overrides or any cached effective field.
func carriesEffectiveState(req map[string]interface{}) bool {
	if overrides, isArray := req["statusOverrides"].([]interface{}); isArray && len(overrides) > 0 {
		return true
	}
	for _, key := range []string{"effectiveStatus", "effectiveImpact", "disposition"} {
		if _, present := req[key]; present {
			return true
		}
	}
	return false
}

// buildStatusOverride creates a statusOverride map from a standalone override.
func buildStatusOverride(override map[string]interface{}) map[string]interface{} {
	so := make(map[string]interface{})

	// Every field the inline Status_Override defines and the standalone override
	// can carry. The two define these identically, so the value copies as-is;
	// the inline type closes unevaluatedProperties, so a field it does not
	// define (affectedPackages, baselineRef, componentRef, inheritedFrom,
	// milestones, requirementId) must stay out or the document is invalid.
	for _, key := range []string{
		"type", "status", "impact", "reason", "appliedAt", "appliedBy", "expiresAt",
		"evidence", "previousChecksum", "signature",
		"justification", "cvss", "externalReferences",
	} {
		if v, ok := override[key]; ok {
			so[key] = v
		}
	}

	return so
}

// computeSHA256 returns the hex-encoded SHA-256 checksum of the data.
func computeSHA256(data []byte) string {
	return hdfutil.SHA256Hex(data)
}

// ParsedOverride holds a parsed standalone override for display purposes.
type ParsedOverride struct {
	RequirementID string   `json:"requirementId"`
	Type          string   `json:"type"`
	Status        string   `json:"status,omitempty"`
	Impact        *float64 `json:"impact,omitempty"`
	Reason        string   `json:"reason"`
	ExpiresAt     *string  `json:"expiresAt,omitempty"`
	AppliedAt     *string  `json:"appliedAt,omitempty"`
	BaselineRef   *string  `json:"baselineRef,omitempty"`
}

// ListOverrides parses an amendments document and returns the overrides for display.
func ListOverrides(amendments []byte) (name, systemRef string, overrides []ParsedOverride, err error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(amendments, &doc); err != nil {
		return "", "", nil, fmt.Errorf("failed to parse amendments JSON: %w", err)
	}

	name, _ = doc["name"].(string)
	systemRef, _ = doc["systemRef"].(string)

	overridesRaw, ok := doc["overrides"]
	if !ok {
		return name, systemRef, nil, nil
	}

	ovList, ok := overridesRaw.([]interface{})
	if !ok {
		return "", "", nil, fmt.Errorf("overrides field is not an array")
	}

	parsed := make([]ParsedOverride, 0, len(ovList))
	for _, ovRaw := range ovList {
		ov, ok := ovRaw.(map[string]interface{})
		if !ok {
			continue
		}
		p := ParsedOverride{}
		p.RequirementID, _ = ov["requirementId"].(string)
		p.Type, _ = ov["type"].(string)
		p.Status, _ = ov["status"].(string)
		if impactObj, ok := ov["impact"].(map[string]interface{}); ok {
			if val, ok := impactObj["value"].(float64); ok {
				p.Impact = &val
			}
		}
		p.Reason, _ = ov["reason"].(string)
		if v, ok := ov["expiresAt"].(string); ok {
			p.ExpiresAt = &v
		}
		if v, ok := ov["appliedAt"].(string); ok {
			p.AppliedAt = &v
		}
		if v, ok := ov["baselineRef"].(string); ok {
			p.BaselineRef = &v
		}
		parsed = append(parsed, p)
	}

	return name, systemRef, parsed, nil
}

// ChainVerifyResult holds the result of verifying an amendments document
// against the results it claims to amend: the document's own checks, plus
// whether every override names a requirement those results contain.
//
// It deliberately carries no verdict on a results hash recorded by the
// amendments document. One amendments document may be applied to many results
// files, so it cannot hold a single results hash; the application chain lives
// on the results document instead, as its root preAmendmentChecksum.
type ChainVerifyResult struct {
	ExpirationResult *VerifyResult `json:"expiration"`
	MissingReqIDs    []string      `json:"missingRequirementIds,omitempty"`
}

// VerifyChain performs full amendment verification: the document's own
// structure, expiry and amendment-to-amendment chain, plus requirementId
// existence in the supplied results.
func VerifyChain(resultsData, amendmentsData []byte) (*ChainVerifyResult, error) {
	// Step 1: Expiration check
	expResult, err := VerifyAmendments(amendmentsData)
	if err != nil {
		return nil, err
	}

	result := &ChainVerifyResult{ExpirationResult: expResult}

	// Check requirementIds exist in results
	var resultsDoc map[string]interface{}
	if err := json.Unmarshal(resultsData, &resultsDoc); err != nil {
		return nil, fmt.Errorf("failed to parse results: %w", err)
	}

	reqIDs := make(map[string]bool)
	baselines, _ := resultsDoc["baselines"].([]interface{})
	for _, bRaw := range baselines {
		b, ok := bRaw.(map[string]interface{})
		if !ok {
			continue
		}
		reqs, _ := b["requirements"].([]interface{})
		for _, rRaw := range reqs {
			r, ok := rRaw.(map[string]interface{})
			if !ok {
				continue
			}
			if id, ok := r["id"].(string); ok {
				reqIDs[id] = true
			}
		}
	}

	var amendDoc map[string]interface{}
	if err := json.Unmarshal(amendmentsData, &amendDoc); err != nil {
		return nil, fmt.Errorf("failed to parse amendments: %w", err)
	}

	overrides, _ := amendDoc["overrides"].([]interface{})
	for _, ovRaw := range overrides {
		ov, ok := ovRaw.(map[string]interface{})
		if !ok {
			continue
		}
		reqID, ok := ov["requirementId"].(string)
		if !ok {
			continue
		}
		if !reqIDs[reqID] {
			result.MissingReqIDs = append(result.MissingReqIDs, reqID)
		}
	}

	return result, nil
}

// ChainStatus reports on the previousChecksum links between consecutive
// overrides. Valid is only meaningful when Established: a document that never
// populates previousChecksum has no chain to contradict, which is not a failure.
type ChainStatus struct {
	Established bool     `json:"established"`
	Valid       bool     `json:"valid"`
	Breaks      []string `json:"breaks,omitempty"`
}

// VerifyResult holds the verification status of an amendments document.
// ValidOverrides, ExpiredCount and InvalidCount partition TotalOverrides, so a
// summary built from them can never silently drop an amendment.
type VerifyResult struct {
	TotalOverrides int         `json:"totalOverrides"`
	ValidOverrides int         `json:"validOverrides"`
	ExpiredCount   int         `json:"expiredOverrides"`
	InvalidCount   int         `json:"invalidOverrides"`
	SchemaErrors   []string    `json:"schemaErrors,omitempty"`
	Chain          ChainStatus `json:"chain"`
	HasErrors      bool        `json:"hasErrors"`
}

// VerifyAmendments checks an amendments document three ways: it validates
// against the hdf-amendments schema, classifies every override as valid,
// expired or structurally invalid, and verifies the previousChecksum chain.
func VerifyAmendments(amendments []byte) (*VerifyResult, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(amendments, &doc); err != nil {
		return nil, fmt.Errorf("failed to parse amendments JSON: %w", err)
	}

	result := &VerifyResult{}

	// Structural validity is delegated to the schema rather than a required-field
	// list kept here, which would drift the moment hdf-amendments changes.
	invalid := make(map[int]bool)
	for _, e := range validators.ValidateAmendments(amendments).Errors {
		result.SchemaErrors = append(result.SchemaErrors, formatSchemaError(e))
		if i, ok := overrideIndex(e.Field); ok {
			invalid[i] = true
		}
	}

	overridesRaw, ok := doc["overrides"]
	if !ok {
		result.HasErrors = len(result.SchemaErrors) > 0
		return result, nil
	}

	ovList, ok := overridesRaw.([]interface{})
	if !ok {
		return nil, fmt.Errorf("overrides field is not an array")
	}

	result.TotalOverrides = len(ovList)
	now := time.Now()

	for i, ovRaw := range ovList {
		ov, isObject := ovRaw.(map[string]interface{})
		if !isObject {
			invalid[i] = true
			continue
		}
		if invalid[i] {
			continue
		}

		// Schema validation normally marks a missing or malformed expiresAt
		// invalid before this point. These two checks are the fallback for when
		// it could not run at all (an unloadable schema yields one unattributed
		// error), so expiry is never silently skipped.
		expiresStr, hasExpiry := ov["expiresAt"].(string)
		if !hasExpiry {
			invalid[i] = true
			continue
		}

		// ParseTimestamp accepts zone-less values as UTC (repo timestamp
		// convention); zero means unparseable.
		expiresAt := hdfutil.ParseTimestamp(expiresStr)
		if expiresAt.IsZero() {
			invalid[i] = true
			continue
		}

		if expiresAt.Before(now) {
			result.ExpiredCount++
		} else {
			result.ValidOverrides++
		}
	}

	result.InvalidCount = len(invalid)
	result.Chain = verifyOverrideChain(ovList)
	result.HasErrors = result.ExpiredCount > 0 || result.InvalidCount > 0 ||
		len(result.SchemaErrors) > 0 || (result.Chain.Established && !result.Chain.Valid)

	return result, nil
}

// FailureSummary names every failing dimension of a verification result, so a
// caller's error message says what to fix rather than only that something is
// wrong. Empty when the document verifies.
func (r *VerifyResult) FailureSummary() string {
	var reasons []string
	if r.ExpiredCount > 0 {
		reasons = append(reasons, fmt.Sprintf("%d expired", r.ExpiredCount))
	}
	if r.InvalidCount > 0 {
		reasons = append(reasons, fmt.Sprintf("%d invalid", r.InvalidCount))
	}
	if len(r.SchemaErrors) > 0 && r.InvalidCount == 0 {
		reasons = append(reasons, "document is invalid")
	}
	if r.Chain.Established && !r.Chain.Valid {
		reasons = append(reasons, "amendment chain is broken")
	}
	return strings.Join(reasons, ", ")
}

// refuseDraft rejects a document still carrying the _draft marker.
func refuseDraft(doc map[string]interface{}) error {
	if draft, _ := doc["_draft"].(bool); draft {
		return fmt.Errorf("amendments document is an incomplete draft: complete the override stubs and remove the \"_draft\" marker before applying")
	}
	return nil
}

// RefuseUnverified returns an error when an amendments document must not be
// applied. Its scope is the document itself — structure, expiry and chain — so
// apply refuses everything a one-argument `hdf amend verify` refuses.
//
// It deliberately does NOT include the results-pair checks the two-argument
// verify adds. An override naming a requirement absent from these particular
// results is normal: one amendments document may cover a fleet and be applied
// per host, and MergeAmendments skips what it does not match.
//
// An expired amendment is refused rather than warned about: applying one
// re-creates the thing amendments exist to replace, a suppression with no end
// date. A broken chain is refused because the document was edited after it was
// written, and a structurally invalid one because it is not an amendments
// document. The remedy in every case is to fix the document, not to bypass this.
func RefuseUnverified(amendments []byte) error {
	var doc map[string]interface{}
	if err := json.Unmarshal(amendments, &doc); err != nil {
		return fmt.Errorf("failed to parse amendments JSON: %w", err)
	}
	// Ahead of the verify verdict: a draft's stubs are deliberately incomplete,
	// so its own remedy is more useful than the schema errors they produce.
	if err := refuseDraft(doc); err != nil {
		return err
	}

	result, err := VerifyAmendments(amendments)
	if err != nil {
		return err
	}
	if !result.HasErrors {
		return nil
	}
	summary := result.FailureSummary()
	if len(result.Chain.Breaks) > 0 {
		summary += " (" + strings.Join(result.Chain.Breaks, "; ") + ")"
	}
	for _, schemaErr := range result.SchemaErrors {
		summary += "\n  " + schemaErr
	}
	return fmt.Errorf("amendments document does not verify: %s", summary)
}

// verifyOverrideChain recomputes each override's checksum and compares it with
// the next override's recorded previousChecksum.
//
// What this proves: no amendment was edited in place after the chain was
// written. What it does not prove: an editor who recomputes every downstream
// link, or who drops trailing amendments, leaves an intact chain. Detecting
// either needs a signature or an externally anchored head.
func verifyOverrideChain(ovList []interface{}) ChainStatus {
	status := ChainStatus{Valid: true}

	for i := 1; i < len(ovList); i++ {
		if _, present := recordedPreviousChecksum(ovList[i]); present {
			status.Established = true
			break
		}
	}
	if !status.Established {
		return status
	}

	for i := 1; i < len(ovList); i++ {
		prev, isObject := ovList[i-1].(map[string]interface{})
		if !isObject {
			continue
		}
		recorded, present := recordedPreviousChecksum(ovList[i])
		switch {
		case !present:
			status.Valid = false
			status.Breaks = append(status.Breaks, fmt.Sprintf(
				"%s: no previousChecksum, but the document establishes a chain", overrideLabel(ovList[i], i)))
		case recorded != ChecksumOverride(prev):
			status.Valid = false
			status.Breaks = append(status.Breaks, fmt.Sprintf(
				"%s: previousChecksum does not match %s", overrideLabel(ovList[i], i), overrideLabel(ovList[i-1], i-1)))
		}
	}

	return status
}

// recordedPreviousChecksum returns the previousChecksum value an override
// carries. A null or malformed value reads as absent; the schema types this
// field as an object, so an explicit null is reported as a structural error
// rather than treated as a broken link.
func recordedPreviousChecksum(ovRaw interface{}) (string, bool) {
	ov, isObject := ovRaw.(map[string]interface{})
	if !isObject {
		return "", false
	}
	checksum, isObject := ov["previousChecksum"].(map[string]interface{})
	if !isObject {
		return "", false
	}
	value, isString := checksum["value"].(string)
	return value, isString && value != ""
}

// overrideLabel names an override for an operator: its position plus the
// requirement it adjudicates.
func overrideLabel(ovRaw interface{}, index int) string {
	label := fmt.Sprintf("override %d", index+1)
	if ov, isObject := ovRaw.(map[string]interface{}); isObject {
		if reqID, _ := ov["requirementId"].(string); reqID != "" {
			return fmt.Sprintf("%s (%s)", label, reqID)
		}
	}
	return label
}

// ChainOverrides stamps previousChecksum across overrides in document order,
// linking each to the one before it and leaving the first unlinked. Every
// authoring route calls this, so whether a document carries tamper-evidence does
// not depend on which command happened to write it.
func ChainOverrides(overrides []map[string]interface{}) error {
	prev := ""
	for i, ov := range overrides {
		if prev == "" {
			delete(ov, "previousChecksum")
		} else {
			ov["previousChecksum"] = map[string]interface{}{"algorithm": "sha256", "value": prev}
		}
		// Fails closed: an unhashable override must abort, not silently leave
		// the rest of the document unchained.
		sum, err := hdfutil.ChecksumJSON(ov)
		if err != nil {
			return fmt.Errorf("chaining override %d: %w", i, err)
		}
		prev = sum
	}
	return nil
}

// ChecksumOverride returns the canonical checksum of an override. This is the
// one definition of the amendment chain's hash: every authoring route writes it
// and `hdf amend verify` recomputes it, so the two cannot drift into a check
// that always passes.
//
// The canonical form lives in hdf-utilities so the converters, which cannot
// depend on hdf-diff, hash identically — see hdfutil.CanonicalJSON for the
// contract and its TypeScript counterpart.
func ChecksumOverride(override map[string]interface{}) string {
	sum, err := hdfutil.ChecksumJSON(override)
	if err != nil {
		return ""
	}
	return sum
}

// overrideIndex extracts N from a schema error field path like "overrides.2" or
// "overrides.2.expiresAt".
func overrideIndex(field string) (int, bool) {
	rest, found := strings.CutPrefix(field, "overrides.")
	if !found {
		return 0, false
	}
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		rest = rest[:dot]
	}
	i, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return i, true
}

// formatSchemaError renders one validation error the way ValidationResult does,
// minus the root-path noise.
func formatSchemaError(e validators.ValidationError) string {
	if e.Field == "" || e.Field == "(root)" {
		return e.Description
	}
	return e.Field + ": " + e.Description
}
