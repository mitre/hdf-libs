package hdfvalidators

import (
	"regexp"
	"strconv"
	"strings"
)

// The RFC 3986 Appendix A grammar, assembled rule by rule so each piece can be
// read against the ABNF. typescript/uri.ts builds the same expressions; both are
// pinned by ../testdata/shipped-format-cases.json.
var rxURI, rxURIReference = buildRFC3986()

func buildRFC3986() (uri, reference *regexp.Regexp) {
	const (
		unreserved = `A-Za-z0-9\-._~`
		subDelims  = `!$&'()*+,;=`
		pctEncoded = `%[0-9A-Fa-f]{2}`
		hexdig     = `[0-9A-Fa-f]`
	)
	pchar := `(?:[` + unreserved + subDelims + `:@]|` + pctEncoded + `)`
	segment := pchar + `*`
	segmentNZ := pchar + `+`
	segmentNZNC := `(?:[` + unreserved + subDelims + `@]|` + pctEncoded + `)+`
	queryOrFragment := `(?:[` + unreserved + subDelims + `:@/?]|` + pctEncoded + `)*`

	scheme := `[A-Za-z][A-Za-z0-9+\-.]*`
	userinfo := `(?:[` + unreserved + subDelims + `:]|` + pctEncoded + `)*`
	regName := `(?:[` + unreserved + subDelims + `]|` + pctEncoded + `)*`
	ipLiteral := `\[(?:` + ipv6Address(hexdig) + `|[vV]` + hexdig + `+\.[` + unreserved + subDelims + `:]+)\]`
	// An IPv4address is also a reg-name, so host needs no separate IPv4 branch.
	authority := `(?:` + userinfo + `@)?(?:` + ipLiteral + `|` + regName + `)(?::[0-9]*)?`

	pathAbempty := `(?:/` + segment + `)*`
	pathAbsolute := `/(?:` + segmentNZ + `(?:/` + segment + `)*)?`
	pathNoscheme := segmentNZNC + `(?:/` + segment + `)*`
	pathRootless := segmentNZ + `(?:/` + segment + `)*`
	tail := `(?:\?` + queryOrFragment + `)?(?:#` + queryOrFragment + `)?`

	hierPart := `(?://` + authority + pathAbempty + `|` + pathAbsolute + `|` + pathRootless + `|)`
	relativePart := `(?://` + authority + pathAbempty + `|` + pathAbsolute + `|` + pathNoscheme + `|)`

	absolute := scheme + `:` + hierPart + tail
	relative := relativePart + tail
	return regexp.MustCompile(`^` + absolute + `$`),
		regexp.MustCompile(`^(?:` + absolute + `|` + relative + `)$`)
}

// ipv6Address is RFC 3986 §3.2.2's IPv6address: nine alternatives that differ in
// how many h16 groups precede and follow the "::".
func ipv6Address(hexdig string) string {
	h16 := hexdig + `{1,4}`
	decOctet := `(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])`
	ipv4 := decOctet + `(?:\.` + decOctet + `){3}`
	ls32 := `(?:` + h16 + `:` + h16 + `|` + ipv4 + `)`
	groups := func(n int) string { return strings.Repeat(h16+`:`, n) }
	upTo := func(n int) string { return `(?:(?:` + h16 + `:){0,` + strconv.Itoa(n) + `}` + h16 + `)?` }
	alternatives := []string{
		groups(6) + ls32,
		`::` + groups(5) + ls32,
		upTo(0) + `::` + groups(4) + ls32,
		upTo(1) + `::` + groups(3) + ls32,
		upTo(2) + `::` + groups(2) + ls32,
		upTo(3) + `::` + h16 + `:` + ls32,
		upTo(4) + `::` + ls32,
		upTo(5) + `::` + h16,
		upTo(6) + `::`,
	}
	return `(?:` + strings.Join(alternatives, `|`) + `)`
}

// IsURI reports whether s is an RFC 3986 URI (§3), the schemas' `format: uri`.
func IsURI(s string) bool { return rxURI.MatchString(s) }

// IsURIReference reports whether s is an RFC 3986 URI-reference (§4.1), the
// schemas' `format: uri-reference`.
func IsURIReference(s string) bool { return rxURIReference.MatchString(s) }

type rfc3986URIChecker struct{}

func (rfc3986URIChecker) IsFormat(input any) bool {
	s, ok := input.(string)
	return ok && IsURI(s)
}

type rfc3986ReferenceChecker struct{}

func (rfc3986ReferenceChecker) IsFormat(input any) bool {
	s, ok := input.(string)
	return ok && IsURIReference(s)
}

// EscapeFirstSegmentColon percent-encodes any colon in a relative reference's first
// path segment, which RFC 3986 §4.2 bars: path-noscheme's segment-nz-nc excludes ":",
// so a bare colon there reads as a malformed scheme and IsURIReference refuses the
// whole value. Later segments are pchar, which admits it, and a leading "/" or "./"
// lifts the restriction, so only the head is rewritten.
//
// A correct percent-encoder is not enough on its own — net/url's EscapedPath leaves
// this colon in place. Both languages are pinned by
// ../testdata/first-segment-colon-cases.json.
func EscapeFirstSegmentColon(reference string) string {
	head, tail := reference, ""
	if slash := strings.IndexByte(reference, '/'); slash >= 0 {
		head, tail = reference[:slash], reference[slash:]
	}
	return strings.ReplaceAll(head, ":", "%3A") + tail
}
