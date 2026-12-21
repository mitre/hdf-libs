package xccdf

import (
	"os"
	"path/filepath"
	"testing"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/xsdvalidate"
	"github.com/stretchr/testify/require"
)

// TestInputsAreSchemaValid gates the authored inputs on the NIST XCCDF 1.2 XSD
// vendored under hdf-to-xccdf/schemas. The captured tool outputs need no gate —
// a real scanner's document is its own evidence — but an authored one is only
// admissible as a fixture if the format admits its shape, so the check belongs
// in the suite rather than in a one-off run recorded in prose.
func TestInputsAreSchemaValid(t *testing.T) {
	v := xsdvalidate.New(t, filepath.Join(shared.GetConvertersDir(),
		"hdf-to-xccdf", "schemas", "xccdf_1.2.xsd"))

	for _, name := range []string{"rule-result-dispositions.xml"} {
		t.Run(name, func(t *testing.T) {
			doc, err := os.ReadFile(filepath.Join("..", "fixtures", "input", name))
			require.NoError(t, err)
			v.RequireValid(t, name, doc)
		})
	}
}

// TestXccdf114SchemaCompilesOffline compiles the XCCDF 1.1.4 schema from NIST's
// bundle, whose imports all resolve to files beside it, and checks that it
// admits one real DISA benchmark of that version and refuses another.
func TestXccdf114SchemaCompilesOffline(t *testing.T) {
	v := xsdvalidate.New(t, filepath.Join(shared.GetConvertersDir(),
		"hdf-to-xccdf", "schemas", "xccdf-1.1.4", "xccdf-1.1.4.xsd"))

	const name = "U_RHEL_9_STIG_V2R9_Manual-xccdf.xml"
	doc, err := os.ReadFile(filepath.Join("..", "fixtures", "input", name))
	require.NoError(t, err)
	v.RequireValid(t, name, doc)

	// A schema that loaded without its companions would admit anything: the
	// benchmark DISA published with one Rule id twice must be refused.
	const duplicated = "U_Multifunction_Device_and_Network_Printers_STIG_V2R15_Manual-xccdf.xml"
	doc, err = os.ReadFile(filepath.Join("..", "fixtures", "input", duplicated))
	require.NoError(t, err)
	require.ErrorContains(t, v.Validate(doc), "SV-7031r1_rule")
}
