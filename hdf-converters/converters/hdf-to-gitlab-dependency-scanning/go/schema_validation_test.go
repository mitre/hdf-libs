package hdftogitlabdependencyscanning

import (
	"os"
	"path/filepath"
	"testing"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/stretchr/testify/require"
)

// Every golden satisfies GitLab's schema for the version it declares, checked
// by the shared test validator rather than by the exporter's own runtime check.
func TestGoldensValidateAgainstGitLabSchema(t *testing.T) {
	goldens, err := filepath.Glob(filepath.Join("..", "fixtures", "expected", "*.gl-dependency-scanning-report.json"))
	require.NoError(t, err)
	require.NotEmpty(t, goldens)
	validator := shared.NewSchemaValidator(t, filepath.Join("..", "schemas", "dependency-scanning-report-format-15.0.7.json"))
	for _, path := range goldens {
		raw, err := os.ReadFile(filepath.Clean(path))
		require.NoError(t, err)
		validator.RequireValid(t, filepath.Base(path), raw)
	}
}
