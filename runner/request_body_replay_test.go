package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

// runBodyProbe runs one probe of target with the given options and returns the
// results it reported.
func runBodyProbe(t *testing.T, options *Options) []Result {
	t.Helper()

	var mu sync.Mutex
	var results []Result
	options.OnResult = func(r Result) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	r.RunEnumeration()
	r.Close()

	mu.Lock()
	defer mu.Unlock()
	return append([]Result(nil), results...)
}

// TestRequestBodyIsSentAgainOnRetry covers a probe that is retried after the
// connection failed: the retry has to carry the -body again. A body set
// without a rewindable reader is sent once, so every retry announced the
// original Content-Length and sent nothing, and the probe reported no result
// at all.
func TestRequestBodyIsSentAgainOnRetry(t *testing.T) {
	const body = "hello=1"

	var attempts atomic.Int32
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		read, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen = append(seen, string(read))
		mu.Unlock()
		if attempts.Add(1) == 1 {
			// A dropped connection is the recoverable error a retry exists for.
			conn, _, err := w.(http.Hijacker).Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	results := runBodyProbe(t, &Options{
		InputTargetHost: goflags.StringSlice{server.URL + "/post"},
		Methods:         "POST",
		RequestBody:     body,
		Retries:         1,
		Threads:         1,
		Timeout:         5,
	})

	require.Len(t, results, 1, "the retried probe reported no result")
	require.NoError(t, results[0].Err)
	require.Equal(t, http.StatusOK, results[0].StatusCode)
	require.Equal(t, int32(2), attempts.Load(), "the probe was not retried")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seen, 2)
	require.Equal(t, body, seen[1], "the retry sent no body")
}

// TestRequestBodyIsSentAgainOnRedirect covers a 307 or 308, which keeps the
// method and body of the request they redirect: net/http only follows one when
// it can rewind the body, and refuses the hop otherwise. The refusal was read
// as "the redirect could not be reached", so the redirecting response was
// reported and the final page never fetched.
func TestRequestBodyIsSentAgainOnRedirect(t *testing.T) {
	const body = "hello=1"

	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			var landed string
			var method string
			mux := http.NewServeMux()
			mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/landing", status)
			})
			mux.HandleFunc("/landing", func(w http.ResponseWriter, r *http.Request) {
				read, _ := io.ReadAll(r.Body)
				mu.Lock()
				landed, method = string(read), r.Method
				mu.Unlock()
				_, _ = io.WriteString(w, "landed")
			})
			server := httptest.NewServer(mux)
			defer server.Close()

			results := runBodyProbe(t, &Options{
				InputTargetHost: goflags.StringSlice{server.URL + "/start"},
				Methods:         "POST",
				RequestBody:     body,
				FollowRedirects: true,
				MaxRedirects:    10,
				Threads:         1,
				Timeout:         5,
			})

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			require.Equal(t, http.StatusOK, results[0].StatusCode, "the %d redirect was not followed", status)
			require.True(t, strings.HasSuffix(results[0].FinalURL, "/landing"), results[0].FinalURL)

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, "POST", method)
			require.Equal(t, body, landed, "the redirect sent no body")
		})
	}
}
