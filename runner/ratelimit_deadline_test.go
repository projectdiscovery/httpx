package runner

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRateLimitWaitIsNotProbeTime covers targets that wait for a rate-limit
// token: the wait is not time the probe had, so the speculative deadline has to
// start after admission. With one token a second and a 2s timeout the last
// targets used to reach their probe with an expired deadline and were dropped.
func TestRateLimitWaitIsNotProbeTime(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()

	targets := []string{srv.URL + "/a", srv.URL + "/b", srv.URL + "/c", srv.URL + "/d"}

	var (
		mu      sync.Mutex
		results []Result
	)
	options := &Options{
		Threads:   1,
		RateLimit: 1,
		Retries:   0,
		Timeout:   2,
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
		InputTargetHost: targets,
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, results, len(targets),
		"every target must be probed with its own deadline, after waiting for its token")
	require.Equal(t, int32(len(targets)), hits.Load())
}
