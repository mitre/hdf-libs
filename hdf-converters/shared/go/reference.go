package shared

import (
	"regexp"
	"strings"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
)

// ajvURIPattern is ajv-formats 3.0.1's full-mode "uri" regex (dist/formats.js, URI),
// copied verbatim so Go decides exactly as the TypeScript validator does.
const ajvURIPattern = `^(?:[a-z][a-z0-9+\-.]*:)(?:\/?\/(?:(?:[a-z0-9\-._~!$&'()*+,;=:]|%[0-9a-f]{2})*@)?(?:\[(?:(?:(?:(?:[0-9a-f]{1,4}:){6}|::(?:[0-9a-f]{1,4}:){5}|(?:[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){4}|(?:(?:[0-9a-f]{1,4}:){0,1}[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){3}|(?:(?:[0-9a-f]{1,4}:){0,2}[0-9a-f]{1,4})?::(?:[0-9a-f]{1,4}:){2}|(?:(?:[0-9a-f]{1,4}:){0,3}[0-9a-f]{1,4})?::[0-9a-f]{1,4}:|(?:(?:[0-9a-f]{1,4}:){0,4}[0-9a-f]{1,4})?::)(?:[0-9a-f]{1,4}:[0-9a-f]{1,4}|(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?))|(?:(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4})?::[0-9a-f]{1,4}|(?:(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4})?::)|[Vv][0-9a-f]+\.[a-z0-9\-._~!$&'()*+,;=:]+)\]|(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|(?:[a-z0-9\-._~!$&'()*+,;=]|%[0-9a-f]{2})*)(?::\d*)?(?:\/(?:[a-z0-9\-._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*|\/(?:(?:[a-z0-9\-._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[a-z0-9\-._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)?|(?:[a-z0-9\-._~!$&'()*+,;=:@]|%[0-9a-f]{2})+(?:\/(?:[a-z0-9\-._~!$&'()*+,;=:@]|%[0-9a-f]{2})*)*)(?:\?(?:[a-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?(?:#(?:[a-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9a-f]{2})*)?$`

var ajvURIRe = regexp.MustCompile("(?i)" + ajvURIPattern)

// ReferenceFor carries one source-tool reference string as a Reference: in url
// when IsAbsoluteURI accepts it, otherwise verbatim in ref. The value is never
// trimmed, prefixed or dropped; callers keep their own empty and duplicate checks.
func ReferenceFor(value string) hdf.Reference {
	v := value
	if IsAbsoluteURI(value) {
		return hdf.Reference{URL: &v}
	}
	return hdf.Reference{Ref: &hdf.Ref{String: &v}}
}

// IsAbsoluteURI reports whether value passes format "uri" in both shipped
// validators: ajv-formats (TypeScript) and santhosh-tekuri/jsonschema, which
// applies Go's net/url (Go). It errs towards false, which only routes to ref.
func IsAbsoluteURI(value string) bool {
	return strings.ContainsAny(value, "/:") && ajvURIRe.MatchString(value) &&
		netURLAcceptsHost(value)
}

// netURLAcceptsHost applies the host rules net/url and santhosh-tekuri add on
// top of the RFC 3986 grammar the regex has already checked.
func netURLAcceptsHost(value string) bool {
	_, rest, _ := strings.Cut(value, ":")
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	authority, ok := strings.CutPrefix(rest, "//")
	if !ok {
		return true
	}
	authority, _, _ = strings.Cut(authority, "/")
	host := authority[strings.LastIndex(authority, "@")+1:]
	if strings.Contains(host, "%") {
		return false
	}
	if strings.HasPrefix(host, "[") {
		return bracketedHostOK(host)
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if !portOK(host[i:]) {
			return false
		}
		host = host[:i]
	}
	return !strings.Contains(host, ":")
}

// bracketedHostOK handles an IP literal, which net/url parses with net/netip:
// that rejects every IPvFuture literal and any IPv4 octet with a leading zero.
func bracketedHostOK(host string) bool {
	end := strings.LastIndex(host, "]")
	if end < 0 || !portOK(host[end+1:]) {
		return false
	}
	literal := host[1:end]
	if strings.HasPrefix(literal, "v") || strings.HasPrefix(literal, "V") {
		return false
	}
	ipv4 := literal[strings.LastIndex(literal, ":")+1:]
	if !strings.Contains(ipv4, ".") {
		return true
	}
	for _, octet := range strings.Split(ipv4, ".") {
		if len(octet) > 1 && octet[0] == '0' {
			return false
		}
	}
	return true
}

func portOK(colonPort string) bool {
	if colonPort == "" {
		return true
	}
	if colonPort[0] != ':' {
		return false
	}
	for _, c := range colonPort[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
