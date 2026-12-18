package hdfdoc

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"

	"github.com/google/uuid"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// The externalIds schemes a supplied identity is recorded under.
const (
	ExternalIDSystemUUID = "systemUUID"
	ExternalIDUUIDIssuer = "uuidIssuer"
)

// IDOptions are the identity options, each already normalized: SystemID and
// ComponentID by IDNames.ParseID, Issuer by hdfutil.CanonicalIssuer.
type IDOptions struct {
	SystemID    string
	ComponentID string
	Issuer      string
	Generate    bool
	RandomV4    bool
	// SystemIDVersion and ComponentIDVersion are the RFC 9562 versions of the
	// supplied ids, 0 when not supplied.
	SystemIDVersion    int
	ComponentIDVersion int
	// ManyDocuments marks a run that writes several documents, so ComponentID
	// never names just one component and always salts.
	ManyDocuments bool
	// Names name the options in refusals and warnings; unset means the CLI's.
	Names IDNames
}

// IDNames are what a surface calls the identity options, so a refusal names the
// flag or argument the caller actually gave.
type IDNames struct {
	SystemID, ComponentID, Issuer, RandomV4 string
}

// CLIIDNames are the hdf CLI's identity flags.
var CLIIDNames = IDNames{SystemID: "--system-id", ComponentID: "--component-id", Issuer: "--uuid-issuer", RandomV4: "--uuid-v4"}

func (o IDOptions) names() IDNames {
	if o.Names == (IDNames{}) {
		return CLIIDNames
	}
	return o.Names
}

// IDInput is the identity options as a caller gave them, before validation.
type IDInput struct {
	SystemID, ComponentID, Issuer string
	Generate, RandomV4            bool
}

// Options validates and normalizes in, naming each option as n does.
func (n IDNames) Options(in IDInput) (IDOptions, error) {
	opts := IDOptions{Generate: in.Generate, RandomV4: in.RandomV4, Names: n}
	var err error
	if in.SystemID != "" {
		if opts.SystemID, opts.SystemIDVersion, err = n.ParseID(n.SystemID, in.SystemID); err != nil {
			return opts, err
		}
	}
	if in.ComponentID != "" {
		if opts.ComponentID, opts.ComponentIDVersion, err = n.ParseID(n.ComponentID, in.ComponentID); err != nil {
			return opts, err
		}
	}
	if in.Issuer != "" {
		if opts.Issuer, err = hdfutil.CanonicalIssuer(in.Issuer); err != nil {
			return opts, fmt.Errorf("invalid %s: %w", n.Issuer, err)
		}
	}
	return opts, nil
}

// ParseID validates a UUID given as option name and returns it normalized with
// its RFC 9562 version. A value that looks like a host or URL is pointed at the
// issuer option, the one that takes one.
func (n IDNames) ParseID(name, value string) (string, int, error) {
	id, version, err := hdfutil.ParseUUID(value)
	if err == nil {
		return id, version, nil
	}
	if strings.Contains(value, "://") || strings.Contains(value, ".") {
		return "", 0, fmt.Errorf("invalid %s: %w; to seed ids from an issuer such as emass.usaf.gov, use %s", name, err, n.Issuer)
	}
	return "", 0, fmt.Errorf("invalid %s: %w", name, err)
}

// RefuseLoneRandomV4 refuses RandomV4 when nothing asks for an id, since it only
// says how to create them; asks names the options that would.
func (o IDOptions) RefuseLoneRandomV4(asks []string) error {
	if !o.RandomV4 || o.Requested() {
		return nil
	}
	return fmt.Errorf("%s says how to create componentIds; also give one of %s", o.names().RandomV4, strings.Join(asks, ", "))
}

// ForManyDocuments marks a run that writes one document per unit, so ComponentID
// salts every document's ids, and refuses what that rules out.
func (o IDOptions) ForManyDocuments(run, unit string) (IDOptions, error) {
	if o.ComponentID == "" {
		return o, nil
	}
	n := o.names()
	switch {
	case o.SystemID != "" || o.Issuer != "":
		return o, fmt.Errorf("%s names one component, but %s writes one document per %s; their componentIds are derived from %s or %s, so drop %s",
			n.ComponentID, run, unit, n.SystemID, n.Issuer, n.ComponentID)
	case o.RandomV4:
		return o, fmt.Errorf("%s would salt each %s's componentIds, but %s asks for random ones; give one of them",
			n.ComponentID, unit, n.RandomV4)
	}
	o.ManyDocuments = true
	return o, nil
}

// Requested reports whether the options ask for any componentId at all.
func (o IDOptions) Requested() bool {
	return o.SystemID != "" || o.ComponentID != "" || o.Issuer != "" || o.Generate
}

// NewSystemID returns the supplied system id, else a fresh one: v4 under RandomV4,
// otherwise v5 of a random name under the issuer's namespace or the default one.
func NewSystemID(o IDOptions) (string, error) {
	if o.SystemID != "" {
		return o.SystemID, nil
	}
	if o.RandomV4 {
		return uuid.NewString(), nil
	}
	namespace := hdfutil.DefaultIdentityNamespace
	if o.Issuer != "" {
		ns, err := hdfutil.IssuerNamespace(o.Issuer)
		if err != nil {
			return "", err
		}
		namespace = ns
	}
	return hdfutil.DeriveUUIDv5(namespace, uuid.NewString())
}

// AssignComponentIDs gives each component without a componentId the id the
// options ask for, and records a supplied system UUID and issuer in externalIds.
// An existing componentId is never replaced. Every conflict is found before
// anything is written, so a refused assignment leaves the components untouched.
// It returns warnings for the caller to print.
func AssignComponentIDs(components []map[string]any, o IDOptions) ([]string, error) {
	return AssignAddedComponentIDs(components, nil, o)
}

// AssignDocumentComponentIDs is AssignComponentIDs on an HDF JSON document's
// components. With nothing requested the input comes back unchanged; a document
// with no component to assign to is ErrNoComponents.
func AssignDocumentComponentIDs(data []byte, o IDOptions) ([]byte, []string, error) {
	if !o.Requested() {
		return data, nil, nil
	}
	doc, components, err := parseComponents(data)
	if err != nil {
		return nil, nil, err
	}
	if len(components) == 0 {
		return nil, nil, fmt.Errorf("%w to set componentId on", ErrNoComponents)
	}
	warnings, err := AssignComponentIDs(components, o)
	if err != nil {
		return nil, nil, err
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	return out, warnings, err
}

// AssignAddedComponentIDs is AssignComponentIDs for components being added to a
// document that already holds existing ones: only added is written, and no
// added component may take an id an existing one holds.
func AssignAddedComponentIDs(components, existing []map[string]any, o IDOptions) ([]string, error) {
	if !o.Requested() || len(components) == 0 {
		return nil, nil
	}
	ids, warnings, err := planComponentIDs(components, existing, o)
	if err != nil {
		return nil, err
	}
	recorded, err := planRecordedIdentity(components, o)
	if err != nil {
		return nil, err
	}
	for i, id := range ids {
		if id != "" {
			components[i]["componentId"] = id
		}
	}
	for i, ext := range recorded {
		if ext != nil {
			components[i]["externalIds"] = ext
		}
	}
	return warnings, nil
}

func planComponentIDs(components, existing []map[string]any, o IDOptions) ([]string, []string, error) {
	if o.ComponentID != "" && len(components) == 1 && !o.ManyDocuments {
		if have, _ := components[0]["componentId"].(string); have != "" && have != o.ComponentID {
			return nil, nil, fmt.Errorf("%s %s would replace the component's existing componentId %s", o.names().ComponentID, o.ComponentID, have)
		}
		return []string{o.ComponentID}, nil, nil
	}
	seed, warnings, err := componentSeed(len(components), o)
	if err != nil {
		return nil, nil, err
	}
	holder := map[string]any{}
	for _, c := range append(append([]map[string]any{}, existing...), components...) {
		if have, _ := c["componentId"].(string); have != "" {
			holder[have] = c["name"]
		}
	}
	ids := make([]string, len(components))
	for i, c := range components {
		if have, _ := c["componentId"].(string); have != "" {
			continue
		}
		id, ok, err := newComponentID(seed, c, o.RandomV4)
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			warnings = append(warnings, fmt.Sprintf("component %q (%v) has none of its type's identity fields; no componentId was derived", c["name"], c["type"]))
			continue
		}
		if other, taken := holder[id]; taken {
			return nil, nil, fmt.Errorf("components %q and %q have the same identity, so both would get componentId %s", other, c["name"], id)
		}
		holder[id] = c["name"]
		ids[i] = id
	}
	return ids, warnings, nil
}

func componentSeed(count int, o IDOptions) (string, []string, error) {
	n := o.names()
	switch {
	case o.ComponentID != "" && (o.SystemID != "" || o.Issuer != ""):
		return "", nil, fmt.Errorf("%s names one component, but the output has %d components; "+
			"each one's id is derived from %s or %s, so drop %s", n.ComponentID, count, n.SystemID, n.Issuer, n.ComponentID)
	case o.ComponentID != "" && o.RandomV4:
		return "", nil, fmt.Errorf("%s would salt the ids of %d components, but %s asks for random ones; give one of them",
			n.ComponentID, count, n.RandomV4)
	case o.RandomV4:
		return "", nil, nil
	case o.ComponentID != "":
		return o.ComponentID, nil, nil
	case o.SystemID != "":
		return o.SystemID, nil, nil
	case o.Issuer != "":
		ns, err := hdfutil.IssuerNamespace(o.Issuer)
		return ns, nil, err
	}
	return hdfutil.DefaultIdentityNamespace, []string{fmt.Sprintf("componentIds were derived without %s or %s, "+
		"so anyone else doing the same gets the same id for the same asset", n.SystemID, n.Issuer)}, nil
}

func newComponentID(seed string, c map[string]any, randomV4 bool) (string, bool, error) {
	if randomV4 {
		return uuid.NewString(), true, nil
	}
	return hdfutil.ComponentUUID(seed, c)
}

// planRecordedIdentity returns, per component, its externalIds with the supplied
// system UUID and issuer merged in, or nil when nothing is recorded on it.
func planRecordedIdentity(components []map[string]any, o IDOptions) ([]map[string]any, error) {
	want := map[string]string{}
	if o.SystemID != "" {
		want[ExternalIDSystemUUID] = o.SystemID
	}
	if o.Issuer != "" {
		want[ExternalIDUUIDIssuer] = o.Issuer
	}
	if len(want) == 0 {
		return nil, nil
	}
	out := make([]map[string]any, len(components))
	for i, c := range components {
		existing, _ := c["externalIds"].(map[string]any)
		merged := make(map[string]any, len(existing)+len(want))
		maps.Copy(merged, existing)
		for scheme, value := range want {
			if have, ok := merged[scheme]; ok && have != value {
				return nil, fmt.Errorf("component %q already records externalIds.%s %v, not %s", c["name"], scheme, have, value)
			}
			merged[scheme] = value
		}
		out[i] = merged
	}
	return out, nil
}
