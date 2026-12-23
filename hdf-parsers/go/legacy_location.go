package hdfparsers

import (
	"fmt"
	"regexp"
	"strings"
)

// A legacy dependency location is a plain string, and HDF declares a
// uri-reference: the rewriting that bridges the two is shared so the converter
// and hdf-diff cannot disagree about what a given legacy value becomes.

// uriUnsafe matches one character a URI reference may not carry. '%' is unsafe:
// only a real %XX escape survives, because a bare '%' is itself illegal.
var uriUnsafe = regexp.MustCompile(`[^A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]`)

var driveLetterPath = regexp.MustCompile(`^[A-Za-z]:/`)

// scpLike matches a `[user@]dotted.host:path` git remote. A single-letter prefix
// is a Windows drive, not a host, so it cannot match here.
var scpLike = regexp.MustCompile(`^(?:[A-Za-z0-9_.\-]+@)?[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)+:`)

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func percentEncode(value string) string {
	var b strings.Builder
	runes := []rune(value)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// An existing escape is kept; a bare '%' is itself illegal and becomes %25.
		if r == '%' && i+2 < len(runes) && isHexDigit(runes[i+1]) && isHexDigit(runes[i+2]) {
			b.WriteRune(r)
			b.WriteRune(runes[i+1])
			b.WriteRune(runes[i+2])
			i += 2
			continue
		}
		if uriUnsafe.MatchString(string(r)) {
			for _, by := range []byte(string(r)) {
				fmt.Fprintf(&b, "%%%02X", by)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// LegacyDependencyLocation makes a legacy dependency location expressible as the
// uri-reference HDF declares. Legacy carries it as a plain string and InSpec
// accepts a local path, but a Windows path is not a URI reference at all: a
// backslash is not legal in one, nor is a space. A value already expressible —
// every remote URL, an scp-style remote, any POSIX path — is returned unchanged.
func LegacyDependencyLocation(value string) string {
	if !strings.Contains(value, `\`) && !uriUnsafe.MatchString(value) {
		return value
	}
	slashed := strings.ReplaceAll(value, `\`, "/")

	// A drive-letter or UNC path takes the RFC 8089 file form rather than a bare
	// separator swap: 'C:/x' validates only by reading 'C' as a scheme.
	switch {
	case strings.HasPrefix(slashed, "//"):
		return "file:" + percentEncode(slashed)
	case driveLetterPath.MatchString(slashed):
		return "file:///" + percentEncode(slashed)
	default:
		return percentEncode(slashed)
	}
}

// LegacyGitLocation adds scp handling to LegacyDependencyLocation. scp syntax is
// not a URI reference at all: RFC 3986 forbids a colon in a relative reference's
// first segment, and the two validators disagree about it. ssh:// is git's
// equivalent and both accept that. Only 'git' gets this: scp syntax is
// meaningless for 'url', where it would mangle a host:port.
func LegacyGitLocation(value string) string {
	if scpLike.MatchString(value) {
		host, path, _ := strings.Cut(value, ":")
		return "ssh://" + host + "/" + percentEncode(strings.TrimLeft(path, "/"))
	}
	return LegacyDependencyLocation(value)
}
