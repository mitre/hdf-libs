package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
)

// A converter's own input guard must honor the configured process default (set by
// the CLI from --max-size), for both JSON and XML converters — the #334 fix. Before
// it, the guard passed a literal 0 = the built-in default no matter the flag.
// Exercised directly at the converter (no CLI, no giant fixture): lower the
// configured default and hand each converter a tiny over-limit input.
func TestConverterGuardHonorsConfiguredDefault(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	hdfutil.SetDefaultMaxInputSize(1024)

	for _, from := range []string{"grype" /* JSON */, "nessus" /* XML */} {
		t.Run(from, func(t *testing.T) {
			conv, err := GetConverter(from, "hdf")
			if err != nil {
				t.Fatalf("GetConverter(%s): %v", from, err)
			}
			// 2 KiB > the 1 KiB configured default; the size guard runs before any
			// parse, so the bytes need not be valid input.
			if _, err := conv.Convert(make([]byte, 2048)); err == nil ||
				!strings.Contains(err.Error(), "exceeds maximum") {
				t.Fatalf("%s converter should reject input over the configured default; got %v", from, err)
			}
		})
	}
}

// The CLI threads --max-size into the convert read path: a file over a small
// --max-size is rejected, so the flag actually governs convert input.
func TestConvertCommand_MaxSizeCapsRead(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	path := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(path, make([]byte, 2*1024*1024), 0o600); err != nil { // 2 MB
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "o.json")
	_, stderr, err := executeCommand("convert", "--from", "grype", path, "--max-size", "1", "-o", out)
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("convert should reject a 2 MB input under --max-size 1; err=%v stderr=%s", err, stderr)
	}
}

// A size refusal must not read like an unrecognized format. Detection now shares
// the pre-read's ceiling, so an input large enough for detection to refuse has
// already been refused by the pre-read, which names the size and the flag; the
// auto-detect wording is left to an input that is genuinely unrecognizable.
func TestConvertCommand_SizeRefusalReadsDifferentlyFromFormatRefusal(t *testing.T) {
	t.Cleanup(func() { hdfutil.SetDefaultMaxInputSize(0) })
	dir := t.TempDir()

	big := filepath.Join(dir, "big.xml")
	if err := os.WriteFile(big, make([]byte, 2*1024*1024), 0o600); err != nil { // 2 MB
		t.Fatal(err)
	}
	_, _, sizeErr := executeCommand("convert", big, "--max-size", "1", "-o", filepath.Join(dir, "a.json"))
	if sizeErr == nil {
		t.Fatal("a 2 MB input under --max-size 1 must be refused")
	}
	for _, want := range []string{"too large", "--max-size"} {
		if !strings.Contains(sizeErr.Error(), want) {
			t.Errorf("size refusal %q missing %q", sizeErr, want)
		}
	}
	if strings.Contains(sizeErr.Error(), "auto-detect") {
		t.Errorf("size refusal %q must not read as a format refusal", sizeErr)
	}

	junk := filepath.Join(dir, "junk.txt")
	if err := os.WriteFile(junk, []byte("not any tool's output"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, formatErr := executeCommand("convert", junk, "-o", filepath.Join(dir, "b.json"))
	if formatErr == nil {
		t.Fatal("an unrecognizable input must be refused")
	}
	if !strings.Contains(formatErr.Error(), "could not auto-detect input format") {
		t.Errorf("format refusal %q must name auto-detection", formatErr)
	}
	if strings.Contains(formatErr.Error(), "too large") {
		t.Errorf("format refusal %q must not read as a size refusal", formatErr)
	}
}

// outputSizeWarning fires only when output exceeds the default read limit, and
// names the --max-size a downstream read will need. Pure function → no giant
// conversion needed to exercise it.
func TestOutputSizeWarning(t *testing.T) {
	if got := outputSizeWarning(hdfutil.DefaultMaxInputSize); got != "" {
		t.Errorf("no warning expected at/below the default; got %q", got)
	}
	if got := outputSizeWarning(1024); got != "" {
		t.Errorf("no warning for small output; got %q", got)
	}
	over := hdfutil.DefaultMaxInputSize + 5*1024*1024
	got := outputSizeWarning(over)
	if got == "" {
		t.Fatal("expected a warning for output over the default read limit")
	}
	for _, want := range []string{"default read limit", "downstream", "--max-size"} {
		if !strings.Contains(got, want) {
			t.Errorf("warning %q missing %q", got, want)
		}
	}
}
