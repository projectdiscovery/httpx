package runner

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// scanBody collects the results of a one-target scan with the given options
// against a server that answers body.
func scanBody(t *testing.T, body string, configure func(*Options)) []Result {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	var (
		mu      sync.Mutex
		results []Result
	)
	options := &Options{
		Threads:   1,
		RateLimit: 10,
		Retries:   0,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		OnResult: func(r Result) {
			if r.Err != nil || r.URL == "" {
				return
			}
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
		InputTargetHost: []string{srv.URL},
	}
	configure(options)

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	return append([]Result(nil), results...)
}

// TestResponseBodyInStdout covers the two output modes that need the body as a
// string: it is only copied for them, so both must still carry it.
func TestResponseBodyInStdout(t *testing.T) {
	body := strings.Repeat("body-content ", 100)

	t.Run("include-response", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {
			options.ResponseInStdout = true
		})
		require.Len(t, results, 1)
		require.Contains(t, results[0].ResponseBody, "body-content")
		require.Equal(t, "text/html", results[0].ContentType)
	})

	t.Run("include-response-base64", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {
			options.Base64ResponseInStdout = true
		})
		require.Len(t, results, 1)
		decoded, err := base64.StdEncoding.DecodeString(results[0].ResponseBody)
		require.NoError(t, err)
		require.Contains(t, string(decoded), "body-content")
	})

	t.Run("no output mode", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {})
		require.Len(t, results, 1)
		require.Empty(t, results[0].ResponseBody)
	})
}
