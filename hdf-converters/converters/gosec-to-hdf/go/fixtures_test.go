package gosec

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"
)

var homeDirectory = regexp.MustCompile(`C:(\\)+Users(\\)+|/Users/|/home/`)

func TestFixtures_CarryNoContributorHomeDirectory(t *testing.T) {
	root := filepath.Join("..", "fixtures")
	walked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" {
			return err
		}
		data, err := os.ReadFile(filepath.Clean(path))
		require.NoError(t, err)
		walked++
		require.Empty(t, homeDirectory.FindString(string(data)), "%s carries a home directory", path)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 5, walked)
}
