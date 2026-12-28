package cmd

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push"
	"github.com/mitre/hdf-libs/hdf-cli/v3/internal/push/emass"
	validators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pushTestAPIKey = "push-test-api-key-0123456789" //nolint:gosec // a test credential, never a real one
	pushTestUser   = "push-test-user"
)

// emassStub is an eMASS instance holding one system, 36, and nothing else. It
// records every request so a test asserts what reached the instance.
type emassStub struct {
	server     *httptest.Server
	mu         sync.Mutex
	requests   []string
	bodies     map[string]string
	systemCode int
}

func newEmassStub(t *testing.T) *emassStub {
	t.Helper()
	s := &emassStub{bodies: map[string]string{}, systemCode: http.StatusOK}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		s.bodies[r.Method+" "+r.URL.Path] = string(body)
		systemCode := s.systemCode
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/systems/36" && systemCode != http.StatusOK:
			w.WriteHeader(systemCode)
			_, _ = io.WriteString(w, `{"meta":{"code":`+strconv.Itoa(systemCode)+`}}`)
		case r.URL.Path == "/api/systems/36":
			_, _ = io.WriteString(w, `{"meta":{"code":200},"data":{"systemId":36,"name":"Test System","acronym":"TS"}}`)
		case !strings.HasPrefix(r.URL.Path, "/api/systems/36/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"meta":{"code":404}}`)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"meta":{"code":200},"data":[]}`)
		default:
			_, _ = io.WriteString(w, `{"meta":{"code":200},"data":[{"systemId":36,"success":true}]}`)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *emassStub) writes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.requests {
		if !strings.HasPrefix(r, http.MethodGet) {
			out = append(out, r)
		}
	}
	return out
}

func (s *emassStub) env(t *testing.T) {
	t.Setenv(emass.EnvBaseURL, s.server.URL)
	t.Setenv(emass.EnvAPIKey, pushTestAPIKey)
	t.Setenv(emass.EnvUserUID, pushTestUser)
	t.Setenv(emass.EnvTestedBy, "Smith, Joe")
}

// writeJSONFile marshals v into dir/name, after validate accepts it: a test
// package must be one the schema admits, or it proves nothing about real input.
func writeJSONFile(t *testing.T, dir, name string, v any, validate func([]byte) validators.ValidationResult) {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	if validate != nil {
		result := validate(data)
		require.True(t, result.Valid, "%s is not valid HDF: %s", name, result.Error())
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
}

// emassPackage writes an evidence package naming a system under scheme, with
// one passed requirement, and returns the package path and the operator file.
func emassPackage(t *testing.T, scheme string) (pkgPath, operatorPath string) {
	t.Helper()
	dir := t.TempDir()
	writeJSONFile(t, dir, "system.json", map[string]any{
		"name":             "Test System",
		"identifier":       "36",
		"identifierScheme": scheme,
		"components": []any{map[string]any{
			"name": "WebTier", "type": "application", "componentId": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		}},
	}, validators.ValidateSystem)
	writeJSONFile(t, dir, "results.json", map[string]any{
		"timestamp": "2026-01-15T12:00:00Z",
		"generator": map[string]any{"name": "hdf-cli test", "version": "0.0.0"},
		"baselines": []any{map[string]any{
			"name": "synthetic baseline",
			"requirements": []any{map[string]any{
				"id": "V-230221", "impact": 0.5,
				"tags":         map[string]any{"nist": []any{"AC-1"}},
				"descriptions": []any{map[string]any{"label": "default", "data": "verify the setting"}},
				"results": []any{map[string]any{
					"status": "passed", "codeDesc": "the check passed", "startTime": "2026-01-15T12:00:00Z",
				}},
			}},
		}},
	}, validators.ValidateResults)
	writeJSONFile(t, dir, "package.json", map[string]any{
		"name":       "Test package",
		"preparedAt": "2026-01-15T13:00:00Z",
		"systemRef":  "system.json",
		"contents": []any{
			map[string]any{"type": "hdf-system", "uri": "system.json"},
			map[string]any{"type": "hdf-results", "uri": "results.json"},
		},
	}, validators.ValidateEvidencePackage)
	writeJSONFile(t, dir, "operator.json", map[string]any{
		"assessmentProcedures": map[string]any{"V-230221": "AC-1.1"},
	}, nil)
	return filepath.Join(dir, "package.json"), filepath.Join(dir, "operator.json")
}

// The system is the hdf-system identifier, and that one id is what every call
// carries: resolution first, then the reads, then the write.
func TestPushEmass_PushesToTheSystemTheDocumentNames(t *testing.T) {
	stub := newEmassStub(t)
	stub.env(t)
	pkg, operator := emassPackage(t, emass.Scheme)

	stdout, _, err := executeCommand("push", "emass", pkg, "--operator", operator, "-y")
	require.NoError(t, err)

	require.NotEmpty(t, stub.requests)
	assert.Equal(t, "GET /api/systems/36", stub.requests[0], "the system resolves before anything else")
	for _, r := range stub.requests {
		assert.Contains(t, r, "/api/systems/36", "every call goes to the system the document names")
	}
	assert.Equal(t, []string{"POST /api/systems/36/test-results"}, stub.writes())
	assert.Contains(t, stub.bodies["POST /api/systems/36/test-results"], `"assessmentProcedure":"AC-1.1"`)
	assert.Contains(t, stdout, "1 created")
}

func TestPushEmass_AnIdentifierEMASSDoesNotHoldFailsNamingItBeforeAnyWrite(t *testing.T) {
	stub := newEmassStub(t)
	stub.systemCode = http.StatusNotFound
	stub.env(t)
	pkg, operator := emassPackage(t, emass.Scheme)

	_, _, err := executeCommand("push", "emass", pkg, "--operator", operator, "-y")
	require.Error(t, err)
	code, _ := ExitStatus(err)
	assert.Equal(t, push.ExitFailure, code)
	assert.Contains(t, err.Error(), `system identifier "36" resolves to no eMASS system`)
	assert.Empty(t, stub.writes())
}

func TestPushEmass_RefusesAnIdentifierUnderAnotherScheme(t *testing.T) {
	stub := newEmassStub(t)
	stub.env(t)
	pkg, operator := emassPackage(t, "https://fedramp.gov")

	_, _, err := executeCommand("push", "emass", pkg, "--operator", operator, "-y")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"https://fedramp.gov"`)
	assert.Empty(t, stub.requests, "nothing is sent for a system eMASS did not issue")
}

func TestPushEmass_ReadsCredentialsFromTheEnvironmentOnly(t *testing.T) {
	stub := newEmassStub(t)
	stub.env(t)
	t.Setenv(emass.EnvAPIKey, "")
	require.NoError(t, os.Unsetenv(emass.EnvAPIKey))
	pkg, operator := emassPackage(t, emass.Scheme)

	_, _, err := executeCommand("push", "emass", pkg, "--operator", operator, "-y")
	require.Error(t, err)
	assert.Contains(t, err.Error(), emass.EnvAPIKey)
	assert.Empty(t, stub.requests)
}

// Neither the credential nor the instance address is part of anything a push
// prints or records, on success or on a failure the instance reports.
func TestPushEmass_NeverOutputsTheCredentialOrTheAddress(t *testing.T) {
	for name, systemCode := range map[string]int{"success": http.StatusOK, "refused": http.StatusForbidden} {
		t.Run(name, func(t *testing.T) {
			stub := newEmassStub(t)
			stub.systemCode = systemCode
			stub.env(t)
			pkg, operator := emassPackage(t, emass.Scheme)
			receiptPath := filepath.Join(t.TempDir(), "receipt.json")

			for _, extra := range [][]string{{"-o", receiptPath}, {"--json"}} {
				args := append([]string{"push", "emass", pkg, "--operator", operator, "-y"}, extra...)
				stdout, stderr, err := executeCommand(args...)
				printed := stdout + stderr
				if err != nil {
					printed += err.Error()
				}
				if data, readErr := os.ReadFile(receiptPath); readErr == nil {
					printed += string(data)
				}
				assert.NotContains(t, printed, pushTestAPIKey)
				assert.NotContains(t, printed, strings.TrimPrefix(stub.server.URL, "http://"))
			}
		})
	}
}

// rewritePackage edits the package document emassPackage wrote, then rewrites it.
func rewritePackage(t *testing.T, pkgPath string, edit func(map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(pkgPath)
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(data, &doc))
	edit(doc)
	writeJSONFile(t, filepath.Dir(pkgPath), filepath.Base(pkgPath), doc, validators.ValidateEvidencePackage)
}

func TestLoadPushPackage_ReadsEveryDocumentThroughThePackage(t *testing.T) {
	pkgPath, _ := emassPackage(t, emass.Scheme)
	dir := filepath.Dir(pkgPath)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "scan.txt"), []byte("scanner output\n"), 0o600))
	rewritePackage(t, pkgPath, func(doc map[string]any) {
		doc["integrity"] = map[string]any{"algorithm": "sha256", "checksum": strings.Repeat("a", 64)}
		doc["externalEvidence"] = []any{map[string]any{"uri": "scan.txt", "format": "raw-log"}}
	})

	pkg, err := loadPushPackage(pkgPath)
	require.NoError(t, err)
	assert.Equal(t, "Test package", pkg.ref.Name)
	assert.Equal(t, "sha256:"+strings.Repeat("a", 64), pkg.ref.Integrity)
	assert.Equal(t, "2026-01-15T13:00:00Z", pkg.preparedAt.UTC().Format("2006-01-02T15:04:05Z"))
	assert.Equal(t, "36", pkg.systemIdentifier)
	assert.Equal(t, emass.Scheme, pkg.systemScheme)
	require.Len(t, pkg.results, 1)
	assert.Equal(t, "results.json", pkg.results[0].uri)
	require.Len(t, pkg.results[0].items, 1)
	assert.Equal(t, "V-230221", pkg.results[0].items[0]["id"])

	content, err := fs.ReadFile(pkg.files, "scan.txt")
	require.NoError(t, err)
	assert.Equal(t, "scanner output\n", string(content))
	f, err := pkg.files.Open("scan.txt")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	_, err = pkg.files.Open("other.txt")
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = fs.ReadFile(pkg.files, "other.txt")
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestLoadPushPackage_ReadsAmendmentOverrides(t *testing.T) {
	pkgPath, _ := emassPackage(t, emass.Scheme)
	writeJSONFile(t, filepath.Dir(pkgPath), "amendments.json", map[string]any{
		"name": "waivers",
		"overrides": []any{map[string]any{
			"type": "waiver", "requirementId": "V-230221", "reason": "compensating control",
			"status": "passed", "expiresAt": "2099-12-31T00:00:00Z", "appliedAt": "2026-01-15T12:00:00Z",
			"appliedBy": map[string]any{"identifier": "isso@example.mil", "type": "email"},
		}},
	}, validators.ValidateAmendments)
	rewritePackage(t, pkgPath, func(doc map[string]any) {
		doc["contents"] = append(doc["contents"].([]any), map[string]any{"type": "hdf-amendments", "uri": "amendments.json"})
	})

	pkg, err := loadPushPackage(pkgPath)
	require.NoError(t, err)
	require.Len(t, pkg.amendments, 1)
	require.Len(t, pkg.amendments[0].items, 1)
	assert.Equal(t, "V-230221", pkg.amendments[0].items[0]["requirementId"])
}

func TestLoadPushPackage_RefusesAPackageItCannotPushFaithfully(t *testing.T) {
	cases := map[string]struct {
		edit func(dir string, doc map[string]any)
		want string
	}{
		"no preparedAt": {
			edit: func(_ string, doc map[string]any) { delete(doc, "preparedAt") },
			want: "records no preparedAt",
		},
		"no system": {
			edit: func(_ string, doc map[string]any) {
				delete(doc, "systemRef")
				doc["contents"] = []any{map[string]any{"type": "hdf-results", "uri": "results.json"}}
			},
			want: "names no hdf-system document",
		},
		"two systems": {
			edit: func(dir string, doc map[string]any) {
				data, _ := os.ReadFile(filepath.Join(dir, "system.json"))
				_ = os.WriteFile(filepath.Join(dir, "system2.json"), data, 0o600)
				doc["systemRef"] = "system2.json"
			},
			want: "names 2 different hdf-system documents",
		},
		"evidence outside the package": {
			edit: func(_ string, doc map[string]any) {
				doc["externalEvidence"] = []any{map[string]any{"uri": "../outside.txt", "format": "raw-log"}}
			},
			want: `externalEvidence[0] "../outside.txt" is not a file inside the package`,
		},
		"a results document that is not valid": {
			edit: func(dir string, _ map[string]any) {
				_ = os.WriteFile(filepath.Join(dir, "results.json"), []byte(`{"baselines":"none"}`), 0o600)
			},
			want: "results.json is not a valid document of its type",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			pkgPath, _ := emassPackage(t, emass.Scheme)
			rewritePackage(t, pkgPath, func(doc map[string]any) { tc.edit(filepath.Dir(pkgPath), doc) })
			_, err := loadPushPackage(pkgPath)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestLoadPushPackage_RefusesADocumentThatIsNotAnEvidencePackage(t *testing.T) {
	pkgPath, _ := emassPackage(t, emass.Scheme)
	_, err := loadPushPackage(filepath.Join(filepath.Dir(pkgPath), "results.json"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid evidence package")
}
