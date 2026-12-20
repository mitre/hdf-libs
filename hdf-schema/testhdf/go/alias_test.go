package testhdf

import (
	"go/constant"
	"go/importer"
	"go/token"
	"go/types"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The type checker resolves hdf.ContainerImage, the deprecated alias kept when
// quicktype prefixed it; a direct use would trip staticcheck's SA1019.
func TestContainerImageAliasStillCompiles(t *testing.T) {
	pkg, err := importer.ForCompiler(token.NewFileSet(), "source", nil).Import("github.com/mitre/hdf-libs/hdf-schema/dist/go/v3")
	require.NoError(t, err)
	alias, ok := pkg.Scope().Lookup("ContainerImage").(*types.Const)
	require.True(t, ok, "hdf.ContainerImage is a constant")
	assert.Equal(t, "TargetType", alias.Type().(*types.Named).Obj().Name())
	assert.Equal(t, string(hdf.TargetTypeContainerImage), constant.StringVal(alias.Val()))
}
