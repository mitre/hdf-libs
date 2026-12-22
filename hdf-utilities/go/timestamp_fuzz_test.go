package hdfutil

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
)

// FuzzParseTimestamp checks ParseTimestamp's contract on arbitrary input:
// it never panics, and any non-zero result is canonical (UTC, millisecond
// precision) and survives a format/re-parse round trip unchanged.
func FuzzParseTimestamp(f *testing.F) {
	// One seed per documented format, plus adversarial shapes.
	seeds := []string{
		"2026-03-25T22:56:27.736808Z",                           // RFC3339Nano
		"2026-03-25T22:56:27Z",                                  // RFC3339
		"Wed, 25 Mar 2026 22:56:27 -0700",                       // RFC1123Z
		"Wed, 25 Mar 2026 22:56:27 MST",                         // RFC1123
		"2026-03-25T22:56:27",                                   // bare ISO 8601
		"2026-03-25 22:56:27 -0700",                             // InSpec with offset
		"2026-03-25 22:56:27",                                   // InSpec without offset
		"Wed Mar 25 22:56:27 2026",                              // Nessus
		"",                                                      // empty
		"not a timestamp",                                       // garbage
		"0001-01-01T00:00:00Z",                                  // parses to the zero time
		"9999-12-31T23:59:59.999999999Z",                        // max 4-digit year, max fraction
		"2026-03-25T22:56:27+99:99",                             // absurd offset
		"2026-03-25T22:56:27.\x00Z",                             // NUL byte
		"２０２６-03-25T22:56:27Z",                                  // full-width digits
		"2026-03-25T22:56:27." + strings.Repeat("9", 100) + "Z", // huge fraction
		strings.Repeat("2026-03-25T22:56:27Z", 50),              // repeated
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		got := ParseTimestamp(s)
		if got.IsZero() {
			return
		}
		if got.Location() != time.UTC {
			t.Errorf("ParseTimestamp(%q) location = %v, want UTC", s, got.Location())
		}
		if !got.Equal(got.Truncate(time.Millisecond)) {
			t.Errorf("ParseTimestamp(%q) = %v, not millisecond-truncated", s, got)
		}
		// Canonical form must round-trip: rendering and re-parsing cannot
		// change the instant, or the two languages could disagree.
		rendered := got.Format(time.RFC3339Nano)
		reparsed := ParseTimestamp(rendered)
		if !reparsed.Equal(got) {
			t.Errorf("round trip: ParseTimestamp(%q) = %v, but re-parsing its rendering %q = %v", s, got, rendered, reparsed)
		}
	})
}

// FuzzNormalizeHDFTimestamps checks the contract the designator rewrite rests
// on: whatever the pass rewrites, Go's typed decode must then accept, and one
// pass must be enough. Values carrying an escaped quote are skipped — the
// rewrite is byte-level, so a date-time behind a \" inside a prose value is
// rewritten there too, which the zone-less pass has always done as well.
// Field widths only, no ranges: the ranges are what the oracle must not borrow.
var zForm = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?[Zz]$`)

func FuzzNormalizeHDFTimestamps(f *testing.F) {
	seeds := []string{
		"2024-03-01t10:00:00z",                 // the bug: both designators lowercase
		"2024-03-01T10:00:00z",                 // z alone
		"2024-03-01t10:00:00Z",                 // t alone
		"2024-03-01T10:00:00Z",                 // already canonical
		"2024-03-01t10:00:00+05:00",            // offset that must survive
		"2024-03-01t10:00:00.123456789z",       // sub-millisecond precision
		"2012-12-10T13:47:29",                  // zone-less, the pre-existing pass
		"2012-12-10t13:47:29",                  // zone-less and lowercase, both passes
		"2023-02-29t00:00:00z",                 // a day February did not have
		"0100-02-29t00:00:00z",                 // century that is not a leap year
		"2024-03-01t10:00:00+24:00",            // offset hour out of range
		"2024-13-01t00:00:00z",                 // month out of range
		"the scan ran at 2024-03-01t10:00:00z", // prose, not a whole value
		"2024-03-01T10:00:00zz",                // trailing letter
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if strings.ContainsAny(raw, `"\`) {
			t.Skip()
		}
		quoted, err := json.Marshal(raw)
		if err != nil {
			t.Skip()
		}
		doc := []byte(`{"startTime":` + string(quoted) + `}`)

		// Read the value back out of the input rather than reusing raw: Marshal
		// substitutes U+FFFD for invalid UTF-8, and that is not the pass's doing.
		var before map[string]string
		if err := json.Unmarshal(doc, &before); err != nil {
			t.Skip()
		}

		got := NormalizeHDFTimestamps(append([]byte(nil), doc...))

		var decoded map[string]string
		if err := json.Unmarshal(got, &decoded); err != nil {
			t.Fatalf("NormalizeHDFTimestamps(%s) produced invalid JSON: %v", doc, err)
		}
		if again := NormalizeHDFTimestamps(append([]byte(nil), got...)); !bytes.Equal(again, got) {
			t.Errorf("not idempotent for %q: %s then %s", raw, got, again)
		}
		// Completeness, oracled by field widths plus time.Parse — independent of
		// the ranges in the pattern under test. Both halves are needed: Z-form
		// only, because the two disagree on an offset's range, and the width
		// check because time.Parse alone accepts an unpadded hour.
		if zForm.MatchString(raw) {
			upper := strings.NewReplacer("t", "T", "z", "Z").Replace(raw)
			if _, err := time.Parse(time.RFC3339, upper); err == nil {
				if strings.ContainsAny(decoded["startTime"], "tz") {
					t.Errorf("left a designator lowercase in %q: %q", raw, decoded["startTime"])
				}
			}
		}

		// A rewrite that leaves the value undecodable has no reason to happen.
		if decoded["startTime"] != before["startTime"] {
			var typed struct {
				StartTime time.Time `json:"startTime"`
			}
			if err := json.Unmarshal(got, &typed); err != nil {
				t.Errorf("rewrote %q to %q, which still fails typed decode: %v",
					before["startTime"], decoded["startTime"], err)
			}
		}
	})
}
