package runner

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// One target can answer more than once: it can be listed twice with -sd, and a
// repeated scan writes into the same directory. Every response needs its own
// file and its own index line. Without a matcher the store already added a
// suffix; with one it wrote both responses to the same path, so the second
// overwrote the first and the index pointed twice at what was left.
func TestStoreResponseKeepsEveryResponseForOneTarget(t *testing.T) {
	tests := []struct {
		name      string
		matchCode string
	}{
		{name: "without matchers"},
		{name: "with a matcher", matchCode: "200"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = io.WriteString(w, "stored response body")
			}))
			t.Cleanup(srv.Close)

			dir := t.TempDir()
			options := &Options{
				Threads:               1,
				RateLimit:             10,
				Retries:               0,
				Timeout:               5,
				Delay:                 -1,
				Methods:               http.MethodGet,
				NoFallbackScheme:      true,
				DisableStdout:         true,
				StoreResponse:         true,
				StoreResponseDir:      dir,
				SkipDedupe:            true,
				OutputMatchStatusCode: tt.matchCode,
				InputTargetHost:       []string{srv.URL, srv.URL},
			}
			require.NoError(t, options.ValidateOptions())

			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()
			r.RunEnumeration()
			require.NoError(t, r.Err())

			files, err := filepath.Glob(filepath.Join(dir, "response", "*", "*.txt"))
			require.NoError(t, err)
			require.Len(t, files, 2, "one stored response overwrote the other")

			index, err := os.ReadFile(filepath.Join(dir, "response", "index.txt"))
			require.NoError(t, err)
			lines := strings.Split(strings.TrimSpace(string(index)), "\n")
			require.Len(t, lines, 2)

			first := strings.Fields(lines[0])[0]
			second := strings.Fields(lines[1])[0]
			require.NotEqual(t, first, second, "both index lines point at the same stored file")
			for _, path := range []string{first, second} {
				_, err := os.Stat(path)
				require.NoErrorf(t, err, "index names a file that is not there: %s", path)
			}
		})
	}
}

// The k-th stored response for one URL used to reopen every name before it, one
// failed exclusive open per earlier response, so N responses cost N(N-1)/2 of
// them. The namer carries the next free suffix across calls, and only for a path
// that actually collided: a first response leaves nothing to remember.
func TestWriteUniqueResultFileContinuesFromTheLastSuffix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "response.txt")
	basePath := strings.TrimSuffix(path, ".txt")
	namer := &storedResponseNamer{}

	stored, err := writeUniqueResultFile(dir, path, []byte("body"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "response.txt"), stored)
	require.Equal(t, 0, namer.start(basePath), "the first response has nothing to skip")

	stored, err = writeUniqueResultFile(dir, path, []byte("body"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "response_1.txt"), stored)
	require.Equal(t, 2, namer.start(basePath), "the next suffix has to follow the collision")

	stored, err = writeUniqueResultFile(dir, path, []byte("body"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "response_2.txt"), stored)
	require.Equal(t, 3, namer.start(basePath))

	// A file the namer never saw, as an earlier scan into the same directory
	// leaves behind, still advances the search: the exclusive open decides.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "response_3.txt"), []byte("older"), 0644))
	stored, err = writeUniqueResultFile(dir, path, []byte("body"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "response_4.txt"), stored)
	require.Equal(t, 5, namer.start(basePath))
}

// The cache is bounded, and dropping an entry costs failed opens rather than a
// lost file: a path the cache no longer holds starts its search from the first
// name again, and the exclusive open still skips every name already on disk.
func TestStoredResponseNamerIsBounded(t *testing.T) {
	dir := t.TempDir()
	namer := &storedResponseNamer{}

	// One response per target is the common scan: nothing collides, so nothing
	// is remembered and memory does not grow with the number of targets.
	for i := 0; i < storedResponseSuffixCacheSize*2; i++ {
		path := filepath.Join(dir, fmt.Sprintf("target_%d.txt", i))
		_, err := writeUniqueResultFile(dir, path, []byte("body"), namer)
		require.NoError(t, err)
	}
	require.Empty(t, namer.next, "a scan with one response per target kept entries")

	colliding := filepath.Join(dir, "colliding.txt")
	for i := 0; i < 2; i++ {
		_, err := writeUniqueResultFile(dir, colliding, []byte("body"), namer)
		require.NoError(t, err)
	}
	require.Equal(t, 2, namer.start(strings.TrimSuffix(colliding, ".txt")))

	// More colliding paths than the cache holds: the map stays at its bound.
	for i := 0; i < storedResponseSuffixCacheSize+1; i++ {
		path := filepath.Join(dir, fmt.Sprintf("dup_%d.txt", i))
		for j := 0; j < 2; j++ {
			_, err := writeUniqueResultFile(dir, path, []byte("body"), namer)
			require.NoError(t, err)
		}
		require.LessOrEqual(t, len(namer.next), storedResponseSuffixCacheSize)
	}
	require.Equal(t, 0, namer.start(strings.TrimSuffix(colliding, ".txt")), "the evicted path should start over")

	stored, err := writeUniqueResultFile(dir, colliding, []byte("third"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "colliding_2.txt"), stored)

	body, err := os.ReadFile(filepath.Join(dir, "colliding.txt"))
	require.NoError(t, err)
	require.Equal(t, "body", string(body), "an evicted path overwrote the file it had already written")
}
