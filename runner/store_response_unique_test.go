package runner

import (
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
// them. The namer carries the next free suffix across calls, and the exclusive
// open still decides the name, so a file another scan left behind is skipped.
func TestWriteUniqueResultFileContinuesFromTheLastSuffix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "response.txt")
	basePath := strings.TrimSuffix(path, ".txt")
	namer := &storedResponseNamer{}

	for i, want := range []string{"response.txt", "response_1.txt", "response_2.txt"} {
		stored, err := writeUniqueResultFile(dir, path, []byte("body"), namer)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(dir, want), stored)
		require.Equal(t, i+1, namer.start(basePath), "the next suffix has to follow the last file written")
	}

	// A file the namer never saw, as an earlier scan into the same directory
	// leaves behind, still advances the search: the exclusive open decides.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "response_3.txt"), []byte("older"), 0644))
	stored, err := writeUniqueResultFile(dir, path, []byte("body"), namer)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "response_4.txt"), stored)
	require.Equal(t, 5, namer.start(basePath))
}
