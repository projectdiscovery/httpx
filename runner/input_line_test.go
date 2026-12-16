package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLongInputLineIsNotDropped covers an input line longer than the 64 KiB
// bufio default: it used to end the scan there, so every target after it was
// dropped without a word and the run still reported success.
func TestLongInputLineIsNotDropped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	targets := []string{
		srv.URL + "/first",
		srv.URL + "/" + strings.Repeat("a", 100*1024),
		srv.URL + "/third",
	}
	inputFile := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(inputFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600))

	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "sorted", true: "stream"}[stream], func(t *testing.T) {
			var (
				mu      sync.Mutex
				results []Result
			)
			options := &Options{
				Threads:   1,
				RateLimit: 100,
				Retries:   0,
				Timeout:   5,
				Methods:   http.MethodGet,
				Delay:     -1,
				Stream:    stream,
				OnResult: func(r Result) {
					if r.Err != nil || r.URL == "" {
						return
					}
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
				},
				InputFile: inputFile,
			}
			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()
			r.RunEnumeration()

			mu.Lock()
			defer mu.Unlock()
			require.Len(t, results, len(targets),
				"every target of the file must be scanned, the long line included")
		})
	}
}

// TestInputLineOverTheLimitIsReported covers a line longer than httpx reads: it
// has to come back as an error rather than end the input silently.
func TestInputLineOverTheLimitIsReported(t *testing.T) {
	r, err := New(&Options{Threads: 1, RateLimit: 10, Timeout: 5, Methods: http.MethodGet, Delay: -1})
	require.NoError(t, err)
	defer r.Close()

	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("a", 2<<20)+"\n"), 0o600))
	f, err := os.Open(path)
	require.NoError(t, err)

	_, err = r.loadAndCloseFile(f)
	require.Error(t, err, "a line over the limit must be reported")
}

// TestInputLineAtTheLimitIsRead covers the boundary: a line of exactly
// maxInputLineSize bytes, terminator included in the scanner's limit.
func TestInputLineAtTheLimitIsRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	prefix := srv.URL + "/"
	target := prefix + strings.Repeat("a", maxInputLineSize-len(prefix))
	require.Len(t, target, maxInputLineSize)

	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, []byte(target+"\n"), 0o600))
	f, err := os.Open(path)
	require.NoError(t, err)

	r, err := New(&Options{Threads: 1, RateLimit: 10, Timeout: 5, Methods: http.MethodGet, Delay: -1})
	require.NoError(t, err)
	defer r.Close()

	numTargets, err := r.loadAndCloseFile(f)
	require.NoError(t, err, "a line of exactly the limit must be read")
	require.Equal(t, 1, numTargets)
}

// TestStreamedInputErrorReachesTheCaller covers a streamed input that ends at a
// read error: the targets behind the unreadable line are never scanned, so the
// run cannot end as a success. The error used to be logged alone, which -silent
// hides, and the exit status stayed 0.
func TestStreamedInputErrorReachesTheCaller(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	inputFile := filepath.Join(t.TempDir(), "targets.txt")
	content := srv.URL + "/first\n" + strings.Repeat("a", 2<<20) + "\n" + srv.URL + "/third\n"
	require.NoError(t, os.WriteFile(inputFile, []byte(content), 0o600))

	r, err := New(&Options{
		Threads:   1,
		RateLimit: 100,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		Stream:    true,
		InputFile: inputFile,
	})
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	err = r.InputErr()
	require.Error(t, err, "a streamed input that ended at a read error must be reported")
	require.Contains(t, err.Error(), inputFile)
}
