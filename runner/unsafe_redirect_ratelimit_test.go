package runner

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// Under -unsafe -rl, every followed redirect hop sends another request on the
// wire and must wait for a rate limiter slot just like the initial probe.
func TestAnalyze_unsafeRedirectsRespectRateLimit(t *testing.T) {
	var (
		mu       sync.Mutex
		arrivals []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		arrivals = append(arrivals, time.Now())
		mu.Unlock()

		switch r.URL.Path {
		case "/hop0":
			http.Redirect(w, r, "/hop1", http.StatusFound)
		case "/hop1":
			http.Redirect(w, r, "/hop2", http.StatusTemporaryRedirect)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:         1,
		RateLimit:       1,
		Retries:         0,
		Timeout:         5,
		Delay:           -1,
		Unsafe:          true,
		FollowRedirects: true,
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	targetURL := srv.URL + "/hop0"
	scanopts := r.GetScanOpts()
	result := r.analyze(r.HTTPX(), httpx.HTTP, httpx.Target{Host: targetURL}, http.MethodGet, targetLine{Target: targetURL}, &scanopts)
	require.NoError(t, result.Err)
	require.Equal(t, http.StatusOK, result.StatusCode)

	mu.Lock()
	got := append([]time.Time(nil), arrivals...)
	mu.Unlock()

	require.Len(t, got, 3, "expected initial probe plus 2 redirect hops")
	elapsed := got[len(got)-1].Sub(got[0])
	require.GreaterOrEqual(t, elapsed, 1500*time.Millisecond, "unsafe redirects bypassed rate limit: 3 requests arrived in %s", elapsed)
}
