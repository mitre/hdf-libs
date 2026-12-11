package gitlab_to_hdf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/stretchr/testify/require"
)

// Every input fixture must satisfy the GitLab report schema for the type and
// version it declares. The fixtures are authored here, so this is the fixture
// policy's validation requirement made mechanical: a document a real GitLab
// pipeline would reject is not evidence that the converter handles real data.
func TestGitLabFixturesValidateAgainstDeclaredSchema(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join("..", "fixtures", "input", "*.json"))
	require.NoError(t, err)
	require.NotEmpty(t, inputs)
	sort.Strings(inputs)

	for _, path := range inputs {
		t.Run(filepath.Base(path), func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Clean(path))
			require.NoError(t, err)
			var header struct {
				Version string `json:"version"`
				Scan    struct {
					Type string `json:"type"`
				} `json:"scan"`
			}
			require.NoError(t, json.Unmarshal(raw, &header))
			require.NotEmpty(t, header.Scan.Type, "fixture declares no scan.type")
			require.NotEmpty(t, header.Version, "fixture declares no report version")

			schemaPath := vendoredSchema(header.Scan.Type, header.Version)
			require.NotEmpty(t, schemaPath, "no vendored schema for scan.type %q at version %s — vendor it with provenance", header.Scan.Type, header.Version)

			shared.NewSchemaValidator(t, schemaPath).RequireValid(t, filepath.Base(path), raw)
		})
	}
}

// vendoredSchema finds the schema for a report type and version: beside these
// fixtures, else beside the hdf-to-gitlab-* exporter that already vendors it, so
// no schema is copied twice.
func vendoredSchema(scanType, version string) string {
	exporterKind := strings.ReplaceAll(scanType, "_", "-")
	for _, path := range []string{
		filepath.Join("..", "fixtures", scanType+"-report-format-"+version+".json"),
		filepath.Join("..", "..", "hdf-to-gitlab-"+exporterKind, "schemas", exporterKind+"-report-format-"+version+".json"),
	} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}
