package shared_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
)

// Provenance convention for converter reference data.
//
// A directory holding schemas or fixtures records where they came from, so a
// developer debugging a converter years from now can find the reference it was
// built against:
//
//   - provenance.json — the machine-checkable part: every file vendored from
//     upstream (a schema, or reference data such as a required-members
//     extract), with its source URL and the SHA-256 of the file as vendored.
//   - provenance.txt  — the prose part: where the fixtures came from, what each
//     says about the tool and version that produced it, and where the format's
//     schema lives if it is vendored elsewhere or does not exist. Content is
//     not asserted: the file's existence is the signal.
//
// A fixtures directory whose format publishes a schema carries BOTH; one whose
// format does not carries only the prose, which says so.
//
// WHAT THIS DOES NOT VERIFY: everything inside a provenance.txt. Prose is
// trusted by construction. Do not read a green run as evidence that those
// descriptions are accurate or current.

type provenanceEntry struct {
	File           string `json:"file"`
	Source         string `json:"source"`
	SHA256         string `json:"sha256"`
	Retrieved      string `json:"retrieved"`
	Modified       string `json:"modified,omitempty"`
	UpstreamSHA256 string `json:"upstream_sha256,omitempty"`
	// ArchiveMember is set when Source names a zip: the path of this file
	// inside it. ArchiveSHA256 is then the hash of the zip as retrieved.
	ArchiveMember string `json:"archive_member,omitempty"`
	ArchiveSHA256 string `json:"archive_sha256,omitempty"`
}

// archiveFieldsProblem reports an entry that names an archive member without
// the archive's hash, or the hash without a member; "" when the pair is whole.
func archiveFieldsProblem(e provenanceEntry) string {
	switch {
	case e.ArchiveMember != "" && e.ArchiveSHA256 == "":
		return "archive_member is set but archive_sha256 is not"
	case e.ArchiveMember == "" && e.ArchiveSHA256 != "":
		return "archive_sha256 is set but archive_member is not"
	}
	return ""
}

// maxArchiveMemberBytes bounds how much of one zip member is read. The largest
// member of NIST's XCCDF 1.1.4 bundle is far below it.
const maxArchiveMemberBytes = 8 << 20

// verifyArchiveEntry checks a retrieved archive against an entry: the archive
// must hash to archive_sha256 and its member to want.
func verifyArchiveEntry(archive []byte, e provenanceEntry, want string) error {
	if got := fmt.Sprintf("%x", sha256.Sum256(archive)); got != e.ArchiveSHA256 {
		return fmt.Errorf("archive hashes to %s, archive_sha256 records %s", got, e.ArchiveSHA256)
	}
	got, err := archiveMemberSHA256(archive, e.ArchiveMember)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("archive member %s hashes to %s, provenance records %s", e.ArchiveMember, got, want)
	}
	return nil
}

// archiveMemberSHA256 returns the SHA-256 of one member of a zip.
func archiveMemberSHA256(archive []byte, member string) (string, error) {
	r, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return "", fmt.Errorf("reading the archive: %w", err)
	}
	f, err := r.Open(member)
	if err != nil {
		return "", fmt.Errorf("archive member %s: %w", member, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.CopyN(h, f, maxArchiveMemberBytes+1)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("archive member %s: %w", member, err)
	}
	if n > maxArchiveMemberBytes {
		return "", fmt.Errorf("archive member %s exceeds %d bytes", member, maxArchiveMemberBytes)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func zipOf(t *testing.T, members map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range members {
		f, err := w.Create(name)
		require.NoError(t, err)
		_, err = f.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// A vendored file that came out of an archive is checked against the archive:
// the member's bytes must hash to what was recorded, a member the archive does
// not hold is an error, and bytes that are not a zip are an error.
func TestSchemaLoadArchiveMemberHash(t *testing.T) {
	archive := zipOf(t, map[string]string{"a.xsd": "alpha", "b.dtd": "beta"})

	got, err := archiveMemberSHA256(archive, "a.xsd")
	require.NoError(t, err)
	assert.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("alpha"))), got)

	other, err := archiveMemberSHA256(archive, "b.dtd")
	require.NoError(t, err)
	assert.NotEqual(t, got, other, "each member hashes its own bytes")

	_, err = archiveMemberSHA256(archive, "absent.xsd")
	require.ErrorContains(t, err, "absent.xsd")

	_, err = archiveMemberSHA256([]byte("not a zip"), "a.xsd")
	require.Error(t, err)
}

// A member larger than the read bound is refused rather than hashed.
func TestSchemaLoadArchiveMemberOverLimit(t *testing.T) {
	archive := zipOf(t, map[string]string{"big.xsd": strings.Repeat("x", maxArchiveMemberBytes+1)})
	_, err := archiveMemberSHA256(archive, "big.xsd")
	require.ErrorContains(t, err, "exceeds")
}

// A retrieved archive is accepted only when both recorded hashes match and the
// member exists.
func TestSchemaLoadArchiveEntryVerification(t *testing.T) {
	archive := zipOf(t, map[string]string{"a.xsd": "alpha"})
	archiveHash := fmt.Sprintf("%x", sha256.Sum256(archive))
	memberHash := fmt.Sprintf("%x", sha256.Sum256([]byte("alpha")))
	wrong := strings.Repeat("0", 64)
	entry := provenanceEntry{File: "a.xsd", ArchiveMember: "a.xsd", ArchiveSHA256: archiveHash}

	require.NoError(t, verifyArchiveEntry(archive, entry, memberHash))

	badArchive := entry
	badArchive.ArchiveSHA256 = wrong
	require.ErrorContains(t, verifyArchiveEntry(archive, badArchive, memberHash), "archive_sha256")

	require.ErrorContains(t, verifyArchiveEntry(archive, entry, wrong), "member a.xsd")

	missing := entry
	missing.ArchiveMember = "absent.xsd"
	require.ErrorContains(t, verifyArchiveEntry(archive, missing, memberHash), "absent.xsd")
}

// The two archive fields travel together: a member with no archive hash leaves
// the archive unverified, and an archive hash with no member names nothing.
func TestSchemaLoadArchiveFieldsTravelTogether(t *testing.T) {
	assert.Empty(t, archiveFieldsProblem(provenanceEntry{File: "plain.xsd"}))
	assert.Empty(t, archiveFieldsProblem(provenanceEntry{File: "m.xsd", ArchiveMember: "m.xsd", ArchiveSHA256: "ab"}))
	assert.Contains(t, archiveFieldsProblem(provenanceEntry{File: "m.xsd", ArchiveMember: "m.xsd"}), "archive_sha256")
	assert.Contains(t, archiveFieldsProblem(provenanceEntry{File: "m.xsd", ArchiveSHA256: "ab"}), "archive_member")
}

type provenanceDoc struct {
	Schemas []provenanceEntry `json:"schemas"`
}

// schemaBearingDirs returns every directory under converters/ that holds a
// vendored schema, found by content rather than by directory name — a schema
// parked in fixtures/ is still a schema, and scoping the walk to schemas/ would
// under-report while still reporting green.
//
// One location IS excluded: fixtures/expected/, which holds this repo's own
// converter output rather than anything vendored. A schema placed there would
// not be covered.
func schemaBearingDirs(t *testing.T) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	root := shared.GetConvertersDir()
	require.NoError(t, filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		name := info.Name()
		if name == "provenance.json" || strings.Contains(path, string(filepath.Separator)+"expected"+string(filepath.Separator)) {
			return nil
		}
		switch {
		case strings.HasSuffix(name, ".xsd"):
		case strings.HasSuffix(name, ".json"):
			raw, readErr := os.ReadFile(path) // #nosec G304 -- repo-relative reference data
			if readErr != nil {
				// A file the walk can see but cannot read is a broken tree, not a
				// non-schema; failing here beats silently narrowing the sweep.
				return fmt.Errorf("reading %s: %w", path, readErr)
			}
			if !declaresJSONSchema(raw) {
				return nil
			}
		default:
			return nil
		}
		dir := filepath.Dir(path)
		found[dir] = append(found[dir], name)
		return nil
	}))
	return found
}

// vendoredKind separates the two things this repo vendors from upstream. Not
// every vendored file is a schema: asff-required-members.json is an extract of
// AWS's Security Hub service model, authoritative reference data with a real
// source and hash that no schema compiler can load. The distinction is named
// here rather than left implicit in a "$schema" probe, because only one kind
// may be handed to a compiler while BOTH kinds must be hash-checked.
type vendoredKind int

const (
	referenceData vendoredKind = iota // hash-checked only
	jsonSchema                        // hash-checked, and must compile
	xmlSchema                         // hash-checked; libxml2 compiles it in the xccdf tests
)

func classifyVendored(name string, raw []byte) vendoredKind {
	switch {
	case strings.HasSuffix(name, ".xsd"):
		return xmlSchema
	case strings.HasSuffix(name, ".json") && declaresJSONSchema(raw):
		return jsonSchema
	default:
		return referenceData
	}
}

// declaresJSONSchema reports whether raw is a JSON object carrying a top-level
// "$schema". Unparseable JSON is simply not a schema: several converters vendor
// deliberately malformed fixtures to exercise error paths, and those must not
// fail the sweep.
func declaresJSONSchema(raw []byte) bool {
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) != nil {
		return false
	}
	_, ok := probe["$schema"]
	return ok
}

// provenanceDirs returns every directory under converters/ holding a
// provenance.json, found by walking for the file itself. Discovery cannot be
// driven by the schemas it happens to sit beside: an entry naming a file that
// is not a schema would never be reached that way, which is exactly how a
// recorded hash went unchecked.
func provenanceDirs(t *testing.T) []string {
	t.Helper()
	var dirs []string
	require.NoError(t, filepath.Walk(shared.GetConvertersDir(), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if info.Name() == "provenance.json" {
			dirs = append(dirs, filepath.Dir(path))
		}
		return nil
	}))
	sort.Strings(dirs)
	return dirs
}

func readProvenance(t *testing.T, dir string) (provenanceDoc, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "provenance.json")) // #nosec G304 -- repo-relative
	if err != nil {
		return provenanceDoc{}, false
	}
	var doc provenanceDoc
	require.NoError(t, json.Unmarshal(raw, &doc), "provenance.json is not valid JSON")
	return doc, true
}

// Every directory holding a vendored schema declares where it came from, and
// every schema it lists still hashes to what was recorded. That is what makes
// the file load-bearing rather than decorative: swapping a schema, editing one
// in place, adding one with no entry, or typing a hash wrong all fail here.
//
// The recorded hash is of the file AS VENDORED, not upstream. Two XCCDF XSDs are
// modified on purpose so libxml2 resolves them offline; they carry the upstream
// hash separately and stay tamper-evident locally.
func TestSchemaLoadProvenanceCoversEveryVendoredSchema(t *testing.T) {
	dirs := schemaBearingDirs(t)
	require.NotEmpty(t, dirs, "no vendored schemas found — the walk is broken, not the tree")

	checked := 0
	for dir, files := range dirs {
		label := filepath.Base(filepath.Dir(dir)) + "/" + filepath.Base(dir)
		doc, hasJSON := readProvenance(t, dir)
		if !hasJSON {
			t.Errorf("%s holds %d vendored schema(s) but has no provenance.json: %v", label, len(files), files)
			continue
		}

		recorded := map[string]provenanceEntry{}
		for _, e := range doc.Schemas {
			recorded[e.File] = e
		}
		for _, f := range files {
			t.Run(label+"/"+f, func(t *testing.T) {
				e, listed := recorded[f]
				require.True(t, listed, "vendored schema is not listed in provenance.json")
				require.NotEmpty(t, e.Source, "no source URL recorded")
				_ = e // the hash itself is asserted by the entry-driven test below
			})
			checked++
		}
	}
	assert.Greater(t, checked, 3, "too few schemas checked for this to be meaningful")
}

// Every file a provenance.json names still hashes to what was recorded —
// whether or not that file is itself a schema. Driving this from the ENTRIES
// rather than from discovered schemas is the whole point: asff-required-members
// .json is vendored reference data with no "$schema" key, so a discovery-driven
// check never visited it and its recorded hash sat unverified.
//
// The recorded hash is of the file AS VENDORED, not upstream. Two XCCDF XSDs are
// modified on purpose so libxml2 resolves them offline; they carry the upstream
// hash separately and stay tamper-evident locally.
func TestSchemaLoadEveryProvenanceEntryHashesAsRecorded(t *testing.T) {
	dirs := provenanceDirs(t)
	require.NotEmpty(t, dirs, "no provenance.json found — the walk is broken, not the tree")

	checked := 0
	for _, dir := range dirs {
		doc, ok := readProvenance(t, dir)
		require.True(t, ok, "%s: provenance.json found by the walk but unreadable", dir)
		label := filepath.Base(filepath.Dir(dir)) + "/" + filepath.Base(dir)
		require.NotEmpty(t, doc.Schemas, "%s: provenance.json lists nothing", label)

		for _, e := range doc.Schemas {
			t.Run(label+"/"+e.File, func(t *testing.T) {
				require.NotEmpty(t, e.Source, "no source URL recorded")
				require.Empty(t, archiveFieldsProblem(e))
				raw, err := os.ReadFile(filepath.Join(dir, e.File)) // #nosec G304 -- repo-relative
				require.NoError(t, err, "provenance.json names a file that is not there")
				assert.Equal(t, e.SHA256, fmt.Sprintf("%x", sha256.Sum256(raw)),
					"file does not match the SHA-256 recorded in provenance.json")
			})
			checked++
		}
	}
	assert.Greater(t, checked, 3, "too few entries checked for this to be meaningful")
}

// The hash sweep above covers reference data as well as schemas; this pins that
// at least one entry really is non-schema reference data, so a future change
// that quietly narrowed the walk back to "$schema"-bearing files would fail
// here rather than going unnoticed until a hash drifted.
func TestSchemaLoadProvenanceCoversNonSchemaReferenceData(t *testing.T) {
	nonSchema := 0
	for _, dir := range provenanceDirs(t) {
		doc, ok := readProvenance(t, dir)
		require.True(t, ok)
		for _, e := range doc.Schemas {
			raw, err := os.ReadFile(filepath.Join(dir, e.File)) // #nosec G304 -- repo-relative
			require.NoError(t, err)
			if classifyVendored(e.File, raw) == referenceData {
				nonSchema++
			}
		}
	}
	assert.Positive(t, nonSchema,
		"no vendored reference data found; if the last of it was removed, this test has outlived its purpose")
}

// Every converter fixture directory records where its fixtures came from:
// provenance.json where the source format has a machine-readable schema,
// provenance.txt otherwise. The backfill closed this gap for every directory;
// this keeps it closed, so a new converter cannot land fixtures with no record
// of what tool version produced them or where they were obtained.
func TestSchemaLoadEveryFixtureDirectoryRecordsProvenance(t *testing.T) {
	root := shared.GetConvertersDir()
	entries, err := os.ReadDir(root)
	require.NoError(t, err)

	checked := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name(), "fixtures")
		if info, statErr := os.Stat(dir); statErr != nil || !info.IsDir() {
			continue
		}
		checked++
		t.Run(e.Name(), func(t *testing.T) {
			for _, name := range []string{"provenance.txt", "provenance.json"} {
				if info, statErr := os.Stat(filepath.Join(dir, name)); statErr == nil {
					assert.Positive(t, info.Size(), "%s is empty — an empty record is no record", name)
					return
				}
			}
			assert.Fail(t, "fixtures/ has neither provenance.txt nor provenance.json",
				"record where these fixtures came from: provenance.json when the format has a schema, prose in provenance.txt otherwise")
		})
	}
	assert.Greater(t, checked, 50, "too few fixture directories found for this to be meaningful")
}

// goCannotCompile pins the vendored schemas gojsonschema rejects for reasons of
// its own, not the schema's: each is compiled by the TypeScript sweep (ajv)
// instead. Pinned as an exact set so the exclusion cannot quietly widen; a
// listed schema that starts compiling fails here too, so the list cannot rot.
var goCannotCompile = map[string]string{
	"spdx-vex-to-hdf/spdx-json-schema-3.0.1.json": "uses ECMAScript regex syntax that Go's RE2 rejects (\"pattern must be a valid regex\")",
}

// A schema nobody can compile is not ground truth. Kept separate from provenance
// because ajv and gojsonschema do not accept exactly the same documents, so the
// TypeScript peer asserts the same property over the same tree -- minus the
// draft-04 family, which ajv 8 cannot load at all and which this side therefore
// covers alone, and plus goCannotCompile, which ajv covers alone.

// compileVendored compiles one vendored schema with every reference it makes
// outside its own document registered from the file beside it, through the same
// draft-07 path the package's schema validator uses. A schema declaring an
// absolute $id turns even a relative $ref into a URL, so without this a compile
// fetches it and the test measures the network rather than the vendored bytes.
// A reference whose companion is not beside it fails here, naming both.
func compileVendored(t *testing.T, dir string, raw []byte) (*gojsonschema.Schema, error) {
	t.Helper()
	companions := map[string]string{}
	base, refs := schemaBaseAndRefs(raw)
	for _, ref := range refs {
		// A compiler registers a companion by document URL, so the fragment comes
		// off either way. Without an absolute $id there is nothing to resolve
		// against, and the reference's own path is the key.
		var key string
		if base != nil {
			target, err := base.Parse(ref)
			require.NoError(t, err, "resolve %s against %s", ref, base)
			target.Fragment, target.RawFragment = "", ""
			key = target.String()
		} else {
			key = strings.SplitN(ref, "#", 2)[0]
		}
		companion := filepath.Join(dir, filepath.Base(key))
		_, statErr := os.Stat(companion)
		require.NoErrorf(t, statErr, "a reference to %s is not vendored beside the schema in %s", key, dir)
		companions[key] = companion
	}
	return shared.CompileDraft07(raw, companions)
}

// schemaBaseAndRefs reports a schema's absolute $id, when it declares one, and
// every reference it makes outside its own document. A reference is resolved
// locally whether or not there is a base: an absolute $id makes a relative $ref
// a network URL, and without one an absolute $ref is a network URL by itself.
func schemaBaseAndRefs(raw []byte) (*url.URL, []string) {
	var doc struct {
		ID string `json:"$id"`
	}
	var base *url.URL
	if json.Unmarshal(raw, &doc) == nil && doc.ID != "" {
		if parsed, err := url.Parse(doc.ID); err == nil && parsed.IsAbs() {
			base = parsed
		}
	}
	seen := map[string]bool{}
	refs := []string{}
	for _, m := range refPattern.FindAllSubmatch(raw, -1) {
		ref := string(m[1])
		if strings.HasPrefix(ref, "#") || seen[ref] {
			continue
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	return base, refs
}

var refPattern = regexp.MustCompile(`"\$ref"\s*:\s*"([^"]+)"`)

// A schema with no $id still has its external references resolved locally: an
// absolute $ref is a network URL on its own, so returning no references here
// would send the compile to the host it names.
func TestSchemaBaseAndRefsResolvesWithoutAnID(t *testing.T) {
	withID := []byte(`{"$id":"http://example.test/a.json","properties":{"x":{"$ref":"b.json#/definitions/y"}}}`)
	base, refs := schemaBaseAndRefs(withID)
	require.NotNil(t, base)
	assert.Equal(t, []string{"b.json#/definitions/y"}, refs)

	noID := []byte(`{"properties":{"x":{"$ref":"https://example.invalid/absent.json"}}}`)
	base, refs = schemaBaseAndRefs(noID)
	assert.Nil(t, base, "no absolute $id, so nothing to resolve against")
	assert.Equal(t, []string{"https://example.invalid/absent.json"}, refs,
		"the reference must still be reported, or the compile fetches it")

	_, refs = schemaBaseAndRefs([]byte(`{"$id":"http://example.test/a.json","x":{"$ref":"#/definitions/local"}}`))
	assert.Empty(t, refs, "a fragment reference stays inside the document")
}

func TestSchemaLoadEveryVendoredSchemaCompiles(t *testing.T) {
	seen := map[string]bool{}
	for dir, files := range schemaBearingDirs(t) {
		for _, f := range files {
			raw, err := os.ReadFile(filepath.Join(dir, f)) // #nosec G304 -- repo-relative
			require.NoError(t, err)
			// Only actual JSON Schemas go to a compiler. An XSD is libxml2's job in
			// the xccdf tests, and vendored reference data is not a schema at all —
			// feeding either to gojsonschema would fail for the wrong reason.
			if classifyVendored(f, raw) != jsonSchema {
				continue
			}
			label := filepath.Base(filepath.Dir(dir)) + "/" + f
			t.Run(label, func(t *testing.T) {
				_, schemaErr := compileVendored(t, dir, raw)
				if why, listed := goCannotCompile[label]; listed {
					seen[label] = true
					require.Error(t, schemaErr, "listed as uncompilable in Go (%s) but it compiled — remove it from goCannotCompile", why)
					return
				}
				require.NoError(t, schemaErr, "vendored schema does not compile")
			})
		}
	}
	for label := range goCannotCompile {
		assert.True(t, seen[label], "goCannotCompile names %s, which the walk did not find", label)
	}
}

// Link rot and upstream rewriting a published schema in place are real, but
// checking them needs the network, which would make every local run flaky and
// every offline run fail. Opt in with HDF_PROVENANCE_NETWORK=1 (a scheduled job,
// not the PR gate) to re-fetch each source and compare it to what was recorded.
func TestSchemaLoadProvenanceSourcesStillResolve(t *testing.T) {
	if os.Getenv("HDF_PROVENANCE_NETWORK") != "1" {
		t.Skip("set HDF_PROVENANCE_NETWORK=1 to check source URLs against the network")
	}
	client := &http.Client{Timeout: 90 * time.Second}
	for dir := range schemaBearingDirs(t) {
		doc, ok := readProvenance(t, dir)
		if !ok {
			continue
		}
		for _, e := range doc.Schemas {
			t.Run(filepath.Base(filepath.Dir(dir))+"/"+e.File, func(t *testing.T) {
				want := e.SHA256
				if e.Modified != "" {
					want = e.UpstreamSHA256
					require.NotEmpty(t, want, "a locally modified schema must record upstream_sha256")
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, e.Source, nil)
				require.NoError(t, err)
				// Per file type, not blanket: schema.ocsf.io serves HTML unless
				// asked for JSON, while csrc.nist.gov serves an EMPTY body for an
				// .xsd requested as application/json -- which hashes to the
				// empty-string digest and reads as upstream drift rather than a
				// bad request.
				if strings.HasSuffix(e.File, ".json") {
					req.Header.Set("Accept", "application/json")
				}
				resp, err := client.Do(req)
				require.NoError(t, err, "source URL did not resolve")
				defer func() { _ = resp.Body.Close() }()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				if e.ArchiveMember != "" {
					require.NoError(t, verifyArchiveEntry(body, e, want),
						"upstream no longer serves the archive recorded in provenance.json")
					return
				}
				assert.Equal(t, want, fmt.Sprintf("%x", sha256.Sum256(body)),
					"upstream no longer serves the bytes recorded in provenance.json")
			})
		}
	}
}
