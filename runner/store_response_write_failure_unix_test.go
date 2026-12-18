//go:build darwin || linux

package runner

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A write that fails after the file was created must not leave the half-written
// file behind: the output loop retries the store, and the retry would otherwise
// sit next to a truncated copy of the same response.
func TestWriteUniqueResultFileDropsIncompleteFile(t *testing.T) {
	if os.Getenv("HTTPX_STORE_WRITE_CHILD") == "1" {
		signal.Ignore(syscall.SIGXFSZ)
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
			panic(err)
		}
		dir := os.Getenv("HTTPX_STORE_WRITE_DIR")
		_, err := writeUniqueResultFile(dir, filepath.Join(dir, "response.txt"), []byte("bytes the limit will not take"), nil)
		require.Error(t, err)
		return
	}

	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWriteUniqueResultFileDropsIncompleteFile$")
	cmd.Env = append(os.Environ(), "HTTPX_STORE_WRITE_CHILD=1", "HTTPX_STORE_WRITE_DIR="+dir)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "the failed write left a file behind: %v", entries)
}
