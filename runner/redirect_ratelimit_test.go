package runner

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// -rl limits the requests a scan sends, and a followed redirect is one of them.
// The limiter was only taken for the probe itself, so a chain of redirects went
// out in a burst however low -rl was.
func TestRateLimitCountsRedirectHops(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/one", http.StatusFound)
		case "/one":
			http.Redirect(w, r, "/two", http.StatusFound)
		default:
			_, _ = w.Write([]byte("done"))
		}
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:          1,
		RateLimit:        1,
		Timeout:          5,
		Retries:          0,
		Delay:            -1,
		Methods:          http.MethodGet,
		FollowRedirects:  true,
		MaxRedirects:     10,
		NoFallbackScheme: true,
		DisableStdout:    true,
		InputTargetHost:  []string{srv.URL},
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	start := time.Now()
	r.RunEnumeration()
	elapsed := time.Since(start)
	require.NoError(t, r.Err())

	// The probe and its two redirects are three requests at one per second.
	require.EqualValues(t, 3, hits.Load(), "expected the probe and both redirects")
	require.GreaterOrEqual(t, elapsed, 1900*time.Millisecond,
		"three requests at -rl 1 finished in %s, so the redirects did not take a slot", elapsed)
}
