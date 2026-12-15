package hdfutil

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// The RFC 9562 §6.6 namespaces this package hashes names under.
const (
	NamespaceDNS = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	NamespaceURL = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"
)

// DefaultIdentityNamespace seeds component ids when no system UUID or issuer is
// given: v5(NamespaceURL, "https://mitre.github.io/hdf-libs/hdf-cli"). Changing it
// re-identifies every component derived without a seed.
const DefaultIdentityNamespace = "d2bc4859-08fe-56ed-8e64-ab29ead9f28f"

var rxUUIDShape = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// ParseUUID accepts an RFC 9562 UUID of any version 1–8 with the RFC variant, with
// or without a urn:uuid: prefix and in either case, and returns it lowercased with
// its version. The Nil and Max UUIDs are refused: they identify nothing.
func ParseUUID(s string) (string, int, error) {
	v := s
	if len(v) > 9 && strings.EqualFold(v[:9], "urn:uuid:") {
		v = v[9:]
	}
	if !rxUUIDShape.MatchString(v) {
		return "", 0, fmt.Errorf("%q is not a UUID (8-4-4-4-12 hexadecimal digits)", s)
	}
	v = strings.ToLower(v)
	switch v {
	case "00000000-0000-0000-0000-000000000000":
		return "", 0, fmt.Errorf("%q is the Nil UUID, which identifies nothing", s)
	case "ffffffff-ffff-ffff-ffff-ffffffffffff":
		return "", 0, fmt.Errorf("%q is the Max UUID, which identifies nothing", s)
	}
	if variant := variantName(hexDigit(v[19])); variant != "" {
		return "", 0, fmt.Errorf("%q carries the %s, not the RFC 9562 variant (10xx)", s, variant)
	}
	version := int(hexDigit(v[14]))
	if version < 1 || version > 8 {
		return "", 0, fmt.Errorf("%q has version %d, which RFC 9562 does not define", s, version)
	}
	return v, version, nil
}

// variantName names the variant whose leading bits d carries, or "" for RFC 9562's 10xx.
func variantName(d byte) string {
	switch {
	case d&0x8 == 0:
		return "NCS variant (0xxx)"
	case d&0xC == 0x8:
		return ""
	case d&0xE == 0xC:
		return "Microsoft variant (110x)"
	}
	return "reserved variant (111x)"
}

func hexDigit(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	default:
		return c - '0'
	}
}

// DeriveUUIDv5 is RFC 9562 §5.5: v5 of name (its UTF-8 bytes) under namespace.
func DeriveUUIDv5(namespace, name string) (string, error) {
	ns, _, err := ParseUUID(namespace)
	if err != nil {
		return "", fmt.Errorf("namespace: %w", err)
	}
	return uuid.NewSHA1(uuid.MustParse(ns), []byte(name)).String(), nil
}

var rxHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// CanonicalIssuer reduces an issuer to a bare lowercase host: a leading http:// or
// https:// and a trailing "/" or "." are dropped, and anything else that is not a
// host (a path, port, query or userinfo) is refused.
func CanonicalIssuer(s string) (string, error) {
	h := s
	for _, scheme := range []string{"https://", "http://"} {
		if len(h) >= len(scheme) && strings.EqualFold(h[:len(scheme)], scheme) {
			h = h[len(scheme):]
			break
		}
	}
	h = strings.TrimSuffix(strings.TrimSuffix(h, "/"), ".")
	h = strings.ToLower(h)
	if h == "" || len(h) > 253 {
		return "", issuerError(s)
	}
	for label := range strings.SplitSeq(h, ".") {
		if !rxHostLabel.MatchString(label) {
			return "", issuerError(s)
		}
	}
	return h, nil
}

func issuerError(s string) error {
	return fmt.Errorf("issuer %q is not a bare host; give it as emass.usaf.gov, without a path, port or query", s)
}

// IssuerNamespace is v5(NamespaceDNS, the canonical issuer host): the namespace a
// target is hashed under when ids are seeded by an issuer.
func IssuerNamespace(issuer string) (string, error) {
	host, err := CanonicalIssuer(issuer)
	if err != nil {
		return "", err
	}
	return DeriveUUIDv5(NamespaceDNS, host)
}

// ComponentUUID derives a component's id as v5(seed, its identity key). ok is false
// when the component carries none of its type's identity fields; a name alone never
// derives an id.
func ComponentUUID(seed string, component map[string]any) (string, bool, error) {
	if _, _, err := ParseUUID(seed); err != nil {
		return "", false, fmt.Errorf("seed: %w", err)
	}
	key, ok := ComponentIdentityKey(component)
	if !ok {
		return "", false, nil
	}
	id, err := DeriveUUIDv5(seed, key)
	return id, err == nil, err
}

type identityPair struct{ field, value string }

// identityRules lists, per component type, the ways to identify it, most specific
// first. The first that yields every field it needs is the key.
var identityRules = map[string][]func(map[string]any) ([]identityPair, bool){
	"host": {
		fields(norm("fqdn", hostName)), fields(norm("hostname", hostName)), fields(norm("ipAddress", canonicalIP)),
	},
	"containerImage":    {fields(norm("imageId", strings.ToLower)), imageReference, externalPURL},
	"containerInstance": {fields(norm("containerId", strings.ToLower))},
	"cloudAccount":      {fields(norm("provider", strings.ToLower), norm("accountId", same))},
	"cloudResource": {
		fields(norm("arn", same)), fields(norm("provider", strings.ToLower), norm("resourceId", same)),
	},
	"repository":        {fields(norm("url", func(s string) string { return canonicalURL(s, true) }))},
	"application":       {fields(norm("url", func(s string) string { return canonicalURL(s, false) }))},
	"artifact":          {fields(norm("packageManager", strings.ToLower), norm("packageName", same), norm("version", same))},
	"database":          {fields(norm("host", hostName), port, norm("engine", strings.ToLower))},
	"network":           {fields(norm("cidr", canonicalPrefix))},
	"aiModel":           {fields(norm("modelId", same), norm("version", same))},
	"dataset":           {fields(norm("datasetId", same), norm("version", same))},
	"containerPlatform": {fields(norm("clusterName", same), norm("namespace", same))},
}

// ComponentIdentityKey is the name a component's id is derived from:
// <type>:<field>=<value>, fields joined by "&", values with %, & and = escaped.
func ComponentIdentityKey(component map[string]any) (string, bool) {
	kind, _ := component["type"].(string)
	for _, rule := range identityRules[kind] {
		pairs, ok := rule(component)
		if !ok {
			continue
		}
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = p.field + "=" + escapeIdentityValue(p.value)
		}
		return kind + ":" + strings.Join(parts, "&"), true
	}
	return "", false
}

type fieldRule func(map[string]any) (identityPair, bool)

func fields(rules ...fieldRule) func(map[string]any) ([]identityPair, bool) {
	return func(c map[string]any) ([]identityPair, bool) {
		pairs := make([]identityPair, 0, len(rules))
		for _, r := range rules {
			p, ok := r(c)
			if !ok {
				return nil, false
			}
			pairs = append(pairs, p)
		}
		return pairs, true
	}
}

// norm reads a non-empty string field and normalizes it; a normalizer returning ""
// means the value does not identify anything.
func norm(field string, normalize func(string) string) fieldRule {
	return func(c map[string]any) (identityPair, bool) {
		s, ok := c[field].(string)
		if !ok || s == "" {
			return identityPair{}, false
		}
		v := normalize(s)
		return identityPair{field, v}, v != ""
	}
}

func same(s string) string { return s }

func hostName(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }

func port(c map[string]any) (identityPair, bool) {
	switch v := c["port"].(type) {
	case float64:
		if v >= 0 && v == float64(int64(v)) {
			return identityPair{"port", strconv.FormatInt(int64(v), 10)}, true
		}
	case int:
		return identityPair{"port", strconv.Itoa(v)}, v >= 0
	}
	return identityPair{}, false
}

// externalPURL keys an image by externalIds.purl, verbatim: an SBOM names an image
// by its purl when it records neither the image id nor a repository.
func externalPURL(c map[string]any) ([]identityPair, bool) {
	ext, _ := c["externalIds"].(map[string]any)
	purl, _ := ext["purl"].(string)
	return []identityPair{{"purl", purl}}, purl != ""
}

func imageReference(c map[string]any) ([]identityPair, bool) {
	repo, _ := c["repository"].(string)
	if repo == "" {
		return nil, false
	}
	registry, _ := c["registry"].(string)
	registry = strings.ToLower(registry)
	if registry == "" {
		registry = "docker.io"
	}
	if registry == "docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	tag, _ := c["tag"].(string)
	if tag == "" {
		tag = "latest"
	}
	return []identityPair{{"registry", registry}, {"repository", repo}, {"tag", tag}}, true
}

// canonicalIP is the RFC 5952 form of an address; a zone or a malformed address
// identifies nothing.
func canonicalIP(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.String()
}

func canonicalPrefix(s string) string {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return ""
	}
	return p.Masked().String()
}

var (
	rxURLParts   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.\-]*)://([^/?#]*)(.*)$`)
	defaultPorts = map[string]string{"http": "80", "https": "443", "ssh": "22", "git": "9418"}
)

// canonicalURL lowercases the scheme and host, drops a default port and a trailing
// slash, and for a repository a trailing .git. A value that is not scheme://… (an
// scp-style git address) is kept as given.
func canonicalURL(s string, repository bool) string {
	m := rxURLParts.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	scheme, authority, rest := strings.ToLower(m[1]), m[2], m[3]
	hostport := authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		hostport = authority[i+1:]
	}
	host, p := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		if j := strings.Index(hostport, "]"); j >= 0 {
			host = hostport[:j+1]
			p = strings.TrimPrefix(hostport[j+1:], ":")
		}
	} else if k := strings.LastIndex(hostport, ":"); k >= 0 {
		host, p = hostport[:k], hostport[k+1:]
	}
	host = strings.ToLower(host)
	if p != "" && p != defaultPorts[scheme] {
		host += ":" + p
	}
	if !strings.ContainsAny(rest, "?#") {
		rest = strings.TrimSuffix(rest, "/")
		if repository {
			rest = strings.TrimSuffix(rest, ".git")
		}
	}
	return scheme + "://" + host + rest
}

var identityEscaper = strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D")

func escapeIdentityValue(s string) string { return identityEscaper.Replace(s) }
