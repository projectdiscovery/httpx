package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A stored response that could not be written has to be reported. The analyze
// step kept the path it asked for even when the write failed, so the output
// loop believed the response was already on disk, skipped its own store and
// never recorded the error: the index named a file that was never written.
func TestStoreResponseFailureIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "stored response body")
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	newRunner := func() *Runner {
		options := &Options{
			Threads:          1,
			RateLimit:        10,
			Retries:          0,
			Timeout:          5,
			Delay:            -1,
			Methods:          http.MethodGet,
			NoFallbackScheme: true,
			DisableStdout:    true,
			StoreResponse:    true,
			StoreResponseDir: dir,
			SkipDedupe:       true,
			InputTargetHost:  []string{srv.URL},
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		return r
	}

	first := newRunner()
	defer first.Close()
	first.RunEnumeration()
	require.NoError(t, first.Err())

	// The first scan created the per-host directory. Put a regular file in its
	// place: creating the directory for the next store fails on every platform,
	// where permission bits only stop writes on the Unix ones.
	entries, err := os.ReadDir(filepath.Join(dir, "response"))
	require.NoError(t, err)
	blocked := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		hostPath := filepath.Join(dir, "response", entry.Name())
		require.NoError(t, os.RemoveAll(hostPath))
		require.NoError(t, os.WriteFile(hostPath, []byte("not a directory"), 0o600))
		blocked++
	}
	require.NotZero(t, blocked, "no per-host response directory to block")

	second := newRunner()
	defer second.Close()
	second.RunEnumeration()
	require.Error(t, second.Err(), "a stored response that could not be written was not reported")
}
