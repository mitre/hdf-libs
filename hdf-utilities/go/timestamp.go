package hdfutil

import (
	"regexp"
	"strconv"
	"time"
)

// NormalizeTimestamp converts a parsed time to HDF's canonical form: UTC at
// millisecond precision. Apply it to the result of any custom time.Parse (for
// a vendor-specific layout ParseTimestamp does not cover) so converter output
// is UTC and byte-identical to the TypeScript converters, regardless of the
// source offset or sub-millisecond precision. The zero time is returned
// unchanged.
func NormalizeTimestamp(t time.Time) time.Time {
	return t.UTC().Truncate(time.Millisecond)
}

// ParseTimestamp tries multiple common timestamp formats and returns the first
// successful parse, normalized to HDF's canonical form: UTC at millisecond
// precision. Returns zero time if none match.
//
// Normalizing to UTC (rather than preserving the source offset) gives a single
// deterministic rendering when marshaled as RFC3339Nano, byte-identical to the
// TypeScript converters. Millisecond truncation matches JavaScript's Date
// resolution so the two languages cannot diverge on sub-millisecond fractions.
//
// Supported formats: RFC3339Nano, RFC3339, RFC1123Z, RFC1123, bare ISO 8601,
// InSpec ("2006-01-02 15:04:05 -0700" and "2006-01-02 15:04:05"),
// and the Nessus-specific "Mon Jan 02 15:04:05 2006" format.
func ParseTimestamp(s string) time.Time {
	if s == "" {
		return time.Time{}
	}

	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		time.RFC1123Z,
		time.RFC1123,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05 -0700",
		"2006-01-02 15:04:05",
		"Mon Jan 02 15:04:05 2006",
	}

	for _, format := range formats {
		if t, err := time.Parse(format, s); err == nil {
			return NormalizeTimestamp(t)
		}
	}

	return time.Time{}
}

// bareISOTimestamp matches a JSON string whose entire value is an ISO-8601
// date-time with no zone designator (e.g. "2026-03-25T22:56:27.736808").
var bareISOTimestamp = regexp.MustCompile(`"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?)"`)

// NormalizeHDFTimestamps rewrites zone-less timestamps in an HDF document to
// HDF's canonical trimmed-UTC RFC3339 form, in place, before the document is
// decoded.
//
// Real HDF carries them: InSpec emits startTime with no offset, and the schema's
// Go types decode date-time fields into time.Time, whose encoding/json decoder
// demands an offset and hard-fails on a bare value — so every Go consumer
// rejected documents TypeScript happily read. Rewriting them here means both
// languages ingest the same real-world files, and both read a zone-less value as
// UTC (what ParseTimestamp and its TypeScript twin already do) rather than
// silently disagreeing about which wall clock it belonged to.
func NormalizeHDFTimestamps(data []byte) []byte {
	data = canonicalizeDesignatorCase(data)
	return bareISOTimestamp.ReplaceAllFunc(data, func(match []byte) []byte {
		t := ParseTimestamp(string(match[1 : len(match)-1]))
		if t.IsZero() {
			return match
		}
		return []byte(`"` + t.Format(time.RFC3339Nano) + `"`)
	})
}

// rfc3339DateTimeInJSON matches a JSON string whose entire value has the SHAPE
// of an RFC 3339 date-time, in either designator case. Shape only: the captured
// fields are range-checked before anything is rewritten.
var rfc3339DateTimeInJSON = regexp.MustCompile(`"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))?"`)

// canonicalizeDesignatorCase uppercases the t and z designators RFC 3339 §5.6
// permits in lowercase. The schema's date-time format accepts them, but the
// encoding/json time.Time decoder every typed Go converter relies on does not,
// so a document hdf validate called valid failed to convert.
//
// The rewrite is textual rather than a parse and re-emit: re-emitting would
// convert an explicit offset to UTC and truncate sub-millisecond precision in
// documents that were already canonical, changing output this fix has no
// business touching. Only the later zone-less pass changes an instant.
func canonicalizeDesignatorCase(data []byte) []byte {
	return rfc3339DateTimeInJSON.ReplaceAllFunc(data, func(match []byte) []byte {
		if !realRFC3339(rfc3339DateTimeInJSON.FindSubmatch(match)) {
			return match
		}
		out := make([]byte, len(match))
		copy(out, match)
		for i, b := range out {
			switch b {
			case 't':
				out[i] = 'T'
			case 'z':
				out[i] = 'Z'
			}
		}
		return out
	})
}

// realRFC3339 range-checks the captured fields, so a value that only looks like
// a date-time is left alone exactly as prose is. The arithmetic is written out
// rather than delegated to time.Parse because the TypeScript twin must apply the
// identical rule, and Date rolls an impossible date over instead of refusing it.
func realRFC3339(f [][]byte) bool {
	if f == nil {
		return false
	}
	num := func(b []byte) int { n, _ := strconv.Atoi(string(b)); return n }
	year, month, day := num(f[1]), num(f[2]), num(f[3])
	if month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) {
		return false
	}
	if num(f[4]) > 23 || num(f[5]) > 59 || num(f[6]) > 59 {
		return false
	}
	return len(f[7]) == 0 || (num(f[7]) <= 23 && num(f[8]) <= 59)
}

func daysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	}
	return 0
}
