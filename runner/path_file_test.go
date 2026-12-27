package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// -path takes a comma-separated list or a file of paths. A file named with a
// ./ or a doubled separator is still that file, and its paths are what to probe.
func TestRunner_pathReadsFileWithDotPrefix(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "paths.txt"), []byte("/admin\n/api\n"), 0o600))
	t.Chdir(dir)

	for _, given := range []string{"paths.txt", "./paths.txt", dir + "/./paths.txt"} {
		t.Run(given, func(t *testing.T) {
			r := &Runner{options: &Options{RequestURIs: given}}
			r.prepareInputPaths()
			require.Equal(t, []string{"/admin", "/api"}, r.options.requestURIs)
		})
	}
}
