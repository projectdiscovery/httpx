package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
	r.ratelimiter.Stop()
	r.ratelimiter = ratelimit.New(context.Background(), 1, 2*time.Second)
	defer r.ratelimiter.Stop()

	r.RunEnumeration()
	require.NoError(t, r.Err())
	require.EqualValues(t, 2, hits.Load(), "the redirect timed out while waiting for its rate-limit slot")
}

// A chain spends one limiter interval per hop inside the same request, so the
// slack has to cover every hop the client may follow, not just one.
func TestRateLimitRedirectChainIsNotChargedToTheTimeout(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var hop int
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/"), "%d", &hop)
		if hop < 3 {
			http.Redirect(w, r, fmt.Sprintf("/%d", hop+1), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("done"))
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:          1,
		RateLimit:        1,
		Timeout:          1,
		Retries:          0,
		Delay:            -1,
		Methods:          http.MethodGet,
		FollowRedirects:  true,
		MaxRedirects:     10,
		NoFallbackScheme: true,
		DisableStdout:    true,
		InputTargetHost:  []string{srv.URL + "/0"},
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()
	require.NoError(t, r.Err())
	require.EqualValues(t, 4, hits.Load(), "the chain timed out while waiting for a rate-limit slot")
}

func TestRateLimitRedirectHeadroom(t *testing.T) {
	tests := []struct {
		name    string
		options Options
		want    time.Duration
	}{
		{name: "unlimited limiter", options: Options{FollowRedirects: true, MaxRedirects: 10}},
		{name: "no redirects followed", options: Options{RateLimit: 1, MaxRedirects: 10}},
		{name: "one hop per second", options: Options{RateLimit: 1, FollowRedirects: true, MaxRedirects: 10}, want: 10 * time.Second},
		{name: "host redirects per minute", options: Options{RateLimitMinute: 30, FollowHostRedirects: true, MaxRedirects: 3}, want: 3 * time.Minute},
		{name: "unset max redirects keeps the client default", options: Options{RateLimit: 1, FollowRedirects: true}, want: 10 * time.Second},
		{name: "four workers queued ahead at one per second", options: Options{Threads: 4, RateLimit: 1, FollowRedirects: true, MaxRedirects: 1}, want: 4 * time.Second},
		{name: "burst serves several queued workers at once", options: Options{Threads: 5, RateLimit: 2, FollowRedirects: true, MaxRedirects: 2}, want: 6 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, rateLimitRedirectHeadroom(&tt.options))
		})
	}
}

// The headroom is only added where it can be spent: a probe that cannot
// redirect keeps exactly the timeout the user asked for.
func TestRateLimitHeadroomLeavesThePlainTimeoutAlone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	newRunner := func(followRedirects bool) *Runner {
		options := &Options{
			Threads:          1,
			RateLimit:        1,
			Timeout:          7,
			Retries:          0,
			Delay:            -1,
			Methods:          http.MethodGet,
			FollowRedirects:  followRedirects,
			MaxRedirects:     10,
			NoFallbackScheme: true,
			DisableStdout:    true,
			InputTargetHost:  []string{srv.URL},
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		return r
	}

	plain := newRunner(false)
	defer plain.Close()
	require.Equal(t, 7*time.Second, plain.hp.Options.Timeout, "a probe without redirects got a longer timeout")
	require.Zero(t, plain.hp.Options.ClientTimeout, "a probe without redirects got a longer client deadline")

	redirecting := newRunner(true)
	defer redirecting.Close()
	// The plain timeout is what the pipeline probe and the unsafe client read,
	// and neither of them follows a redirect.
	require.Equal(t, 7*time.Second, redirecting.hp.Options.Timeout, "the plain timeout grew with the headroom")
	require.Equal(t, 17*time.Second, redirecting.hp.Options.ClientTimeout, "the redirect headroom is missing from the client deadline")
}

// A zero timeout means no timeout, so redirect headroom must not give it one.
func TestRateLimitZeroTimeoutStaysUnlimited(t *testing.T) {
	options := &Options{
		Threads:          1,
		RateLimit:        1,
		Timeout:          0,
		Retries:          0,
		Delay:            -1,
		Methods:          http.MethodGet,
		FollowRedirects:  true,
		MaxRedirects:     10,
		NoFallbackScheme: true,
		DisableStdout:    true,
		InputTargetHost:  []string{"http://127.0.0.1/"},
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	require.Zero(t, r.hp.Options.Timeout)
	require.Zero(t, r.hp.Options.ClientTimeout, "a zero timeout got a finite client deadline")
}

// A redirect joins the limiter queue behind the other workers, so its wait
// grows with the thread count and not only with the hops of its own chain.
func TestRateLimitRedirectHeadroomCoversLimiterQueue(t *testing.T) {
	var destHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "/dest", http.StatusFound)
			return
		}
		destHits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	hosts := make([]string, 4)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("%s/redir?i=%d", srv.URL, i)
	}
	options := &Options{
		Threads:          4,
		RateLimit:        1,
		Timeout:          1,
		Retries:          0,
		Delay:            -1,
		Methods:          http.MethodGet,
		FollowRedirects:  true,
		MaxRedirects:     1,
		NoFallbackScheme: true,
		DisableStdout:    true,
		InputTargetHost:  hosts,
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()
	require.NoError(t, r.Err())
	require.EqualValues(t, len(hosts), destHits.Load(), "redirect timed out while waiting behind other workers in the limiter queue")
}

// The real limiter hands out its burst and then refills once per period, so a
// redirect whose probe took the last token waits for the next tick. This runs
// the shape -rl builds instead of a stub.
func TestRateLimitRedirectSurvivesBurstRefill(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var hop int
		_, _ = fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/"), "%d", &hop)
		if hop < 2 {
			http.Redirect(w, r, fmt.Sprintf("/%d", hop+1), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("done"))
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:          1,
		RateLimit:        1, // one slot per second, handed out one at a time
		Timeout:          1,
		Retries:          0,
		Delay:            -1,
		Methods:          http.MethodGet,
		FollowRedirects:  true,
		MaxRedirects:     10,
		NoFallbackScheme: true,
		DisableStdout:    true,
		InputTargetHost:  []string{srv.URL + "/0"},
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()
	require.NoError(t, r.Err())
	require.EqualValues(t, 3, hits.Load(), "a redirect timed out waiting for the refill")
}
