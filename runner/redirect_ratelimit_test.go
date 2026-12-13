package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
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

// The redirect's slot is taken inside the request, so waiting for it used to be
// charged to the destination's timeout: with a slow limiter the redirect timed
// out before it was ever sent.
func TestRateLimitRedirectIsNotChargedToTheTimeout(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/done", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("done"))
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:          1,
		RateLimitMinute:  30, // one slot every two seconds
		Timeout:          1,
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

	// One slot every two seconds, the interval the option asks for, but without
	// the burst of thirty that would hand out the redirect's slot for free.
	r.ratelimiter = ratelimit.New(context.Background(), 1, 2*time.Second)
	defer r.ratelimiter.Stop()

	r.RunEnumeration()
	require.NoError(t, r.Err())
	require.EqualValues(t, 2, hits.Load(), "the redirect timed out while waiting for its rate-limit slot")
}
