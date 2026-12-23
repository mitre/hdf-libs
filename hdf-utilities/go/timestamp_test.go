package hdfutil

import (
	"testing"
	"time"
)

// NormalizeTimestamp is the single canonical normalizer (UTC, millisecond
// precision) shared by ParseTimestamp and the converters' custom-layout parses.
func TestNormalizeTimestamp(t *testing.T) {
	cases := []struct {
		name  string
		input time.Time
		want  string // RFC3339Nano marshaling of the normalized time
	}{
		{
			"offset is converted to UTC",
			time.Date(2026, 2, 22, 15, 57, 6, 0, time.FixedZone("EST", -5*3600)),
			"2026-02-22T20:57:06Z",
		},
		{
			"sub-millisecond is truncated to ms",
			time.Date(2024, 1, 1, 0, 0, 0, 123456789, time.UTC),
			"2024-01-01T00:00:00.123Z",
		},
		{
			"trailing fractional zeros trimmed by RFC3339Nano",
			time.Date(2024, 1, 1, 0, 0, 0, 120000000, time.UTC),
			"2024-01-01T00:00:00.12Z",
		},
		{
			"already canonical is unchanged",
			time.Date(2024, 11, 15, 10, 30, 0, 0, time.UTC),
			"2024-11-15T10:30:00Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := NormalizeTimestamp(tc.input)
			if got.Location() != time.UTC {
				t.Errorf("location = %v, want UTC", got.Location())
			}
			if marshaled := got.Format(time.RFC3339Nano); marshaled != tc.want {
				t.Errorf("NormalizeTimestamp(%v) = %q, want %q", tc.input, marshaled, tc.want)
			}
		})
	}

	if got := NormalizeTimestamp(time.Time{}); !got.IsZero() {
		t.Errorf("NormalizeTimestamp(zero) = %v, want zero", got)
	}
}

// ParseTimestamp must return a UTC, millisecond-precision instant for every
// recognized format. HDF's canonical timestamp form is trimmed-UTC RFC3339;
// marshaling the returned time.Time as RFC3339Nano must reproduce it exactly
// (and identically to the TypeScript converters).
func TestParseTimestampNormalizesToUTC(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string // RFC3339Nano marshaling of the parsed time
	}{
		{"zone-less ISO is treated as UTC", "2012-12-10T13:47:29", "2012-12-10T13:47:29Z"},
		{"explicit Z is preserved", "2024-11-15T10:30:00Z", "2024-11-15T10:30:00Z"},
		{"explicit offset is converted to UTC", "2026-02-22T15:57:06-05:00", "2026-02-22T20:57:06Z"},
		{"InSpec space format with offset converts to UTC", "2006-01-02 15:04:05 -0700", "2006-01-02T22:04:05Z"},
		{"InSpec space format zone-less is UTC", "2006-01-02 15:04:05", "2006-01-02T15:04:05Z"},
		{"fractional trailing zeros trimmed", "2024-01-01T00:00:00.120Z", "2024-01-01T00:00:00.12Z"},
		{"sub-millisecond truncated to ms", "2024-01-01T00:00:00.123456789Z", "2024-01-01T00:00:00.123Z"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseTimestamp(tc.input)
			if got.Location() != time.UTC {
				t.Errorf("location = %v, want UTC", got.Location())
			}
			if marshaled := got.Format(time.RFC3339Nano); marshaled != tc.want {
				t.Errorf("ParseTimestamp(%q) marshaled = %q, want %q", tc.input, marshaled, tc.want)
			}
		})
	}
}

func TestParseTimestampZeroOnUnparseable(t *testing.T) {
	for _, in := range []string{"", "   ", "not a timestamp"} {
		if got := ParseTimestamp(in); !got.IsZero() {
			t.Errorf("ParseTimestamp(%q) = %v, want zero time", in, got)
		}
	}
}

// RFC 3339 §5.6 admits a lowercase t and z, and the schema's date-time format
// accepts them, but encoding/json's time.Time decoder does not — so Go rejected
// documents hdf validate had just called valid. The case fix is textual on
// purpose: rewriting the instant here would convert offsets to UTC and truncate
// sub-millisecond precision in documents that were already canonical.
func TestNormalizeHDFTimestampsCanonicalizesDesignatorCase(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			"lowercase t and z are uppercased",
			`{"startTime":"2024-03-01t10:00:00z"}`,
			`{"startTime":"2024-03-01T10:00:00Z"}`,
		},
		{
			"lowercase z alone is uppercased",
			`{"startTime":"2024-03-01T10:00:00z"}`,
			`{"startTime":"2024-03-01T10:00:00Z"}`,
		},
		{
			"lowercase t alone is uppercased",
			`{"startTime":"2024-03-01t10:00:00Z"}`,
			`{"startTime":"2024-03-01T10:00:00Z"}`,
		},
		{
			"a numeric offset is preserved, not converted to UTC",
			`{"startTime":"2024-03-01t10:00:00+05:00"}`,
			`{"startTime":"2024-03-01T10:00:00+05:00"}`,
		},
		{
			"sub-millisecond precision is preserved",
			`{"startTime":"2024-03-01t10:00:00.123456789z"}`,
			`{"startTime":"2024-03-01T10:00:00.123456789Z"}`,
		},
		{
			"an impossible date is left alone, not rolled over",
			`{"startTime":"2023-02-29t00:00:00z"}`,
			`{"startTime":"2023-02-29t00:00:00z"}`,
		},
		{
			"a leap day in a leap year is canonicalized",
			`{"startTime":"2024-02-29t00:00:00z"}`,
			`{"startTime":"2024-02-29T00:00:00Z"}`,
		},
		{
			"an out-of-range hour is left alone",
			`{"startTime":"2024-03-01t25:00:00z"}`,
			`{"startTime":"2024-03-01t25:00:00z"}`,
		},
		{
			"a month of 13 is left alone",
			`{"startTime":"2024-13-01t00:00:00z"}`,
			`{"startTime":"2024-13-01t00:00:00z"}`,
		},
		{
			"a day its month does not have is left alone",
			`{"startTime":"2024-04-31t00:00:00z"}`,
			`{"startTime":"2024-04-31t00:00:00z"}`,
		},
		{
			"an out-of-range offset hour is left alone",
			`{"startTime":"2024-03-01t10:00:00+24:00"}`,
			`{"startTime":"2024-03-01t10:00:00+24:00"}`,
		},
		{
			"a century that is not a leap year has no February 29",
			`{"startTime":"0100-02-29t00:00:00z"}`,
			`{"startTime":"0100-02-29t00:00:00z"}`,
		},
		{
			"a colon-less +0000 offset is not an RFC 3339 zone and is left alone",
			`{"startTime":"2024-03-01t10:00:00+0000"}`,
			`{"startTime":"2024-03-01t10:00:00+0000"}`,
		},
		{
			"an already canonical value is untouched",
			`{"startTime":"2024-03-01T10:00:00Z"}`,
			`{"startTime":"2024-03-01T10:00:00Z"}`,
		},
		{
			"an already canonical offset is untouched",
			`{"startTime":"2026-02-22T15:57:06-05:00"}`,
			`{"startTime":"2026-02-22T15:57:06-05:00"}`,
		},
		{
			"a zone-less value is still normalized to UTC",
			`{"startTime":"2012-12-10T13:47:29"}`,
			`{"startTime":"2012-12-10T13:47:29Z"}`,
		},
		{
			"prose carrying a date-time is not rewritten",
			`{"desc":"the scan ran at 2024-03-01t10:00:00z"}`,
			`{"desc":"the scan ran at 2024-03-01t10:00:00z"}`,
		},
		{
			"a trailing letter means the value is not a date-time",
			`{"startTime":"2024-03-01T10:00:00zz"}`,
			`{"startTime":"2024-03-01T10:00:00zz"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(NormalizeHDFTimestamps([]byte(tc.in))); got != tc.want {
				t.Errorf("NormalizeHDFTimestamps(%s) = %s, want %s", tc.in, got, tc.want)
			}
		})
	}
}
