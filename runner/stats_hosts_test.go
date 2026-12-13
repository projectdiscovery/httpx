package runner

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHostsAreCountedWhenTheirProbesFinish covers the progress counter: it used
// to count a host as done when its probes were handed to the work pool, so with
// a rate limit the line read 100% while most of the scan had not been sent yet.
func TestHostsAreCountedWhenTheirProbesFinish(t *testing.T) {
	release := make(chan struct{})
	var released sync.Once
	unblock := func() { released.Do(func() { close(release) }) }

	var inFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		<-release
	}))
	// the handlers of a failed run must not hold the server open
	defer srv.Close()
	defer unblock()

	targets := []string{srv.URL + "/a", srv.URL + "/b", srv.URL + "/c", srv.URL + "/d"}
	options := &Options{
		Threads:         4,
		RateLimit:       100,
		Retries:         0,
		Timeout:         20,
		Methods:         http.MethodGet,
		Delay:           -1,
		ShowStatistics:  true,
		InputTargetHost: targets,
		OnResult:        func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.RunEnumeration()
	}()

	require.Eventually(t, func() bool { return inFlight.Load() == int32(len(targets)) },
		10*time.Second, 10*time.Millisecond, "every target of the scan has to be in flight")

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok)
	require.Zero(t, hosts, "no host is done while every probe of the scan is still running")

	unblock()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the scan did not finish")
	}

	hosts, _ = r.stats.GetCounter("hosts")
	require.EqualValues(t, len(targets), hosts, "every host is done once its probes have finished")
}

// TestHostsCountEveryAddressOfARange covers the unit the counter and the total
// share: a range line is one input line but several hosts, and totalHosts counts
// every address of it.
func TestHostsCountEveryAddressOfARange(t *testing.T) {
	options := &Options{
		Threads:         4,
		RateLimit:       100,
		Retries:         0,
		Timeout:         1,
		Methods:         http.MethodGet,
		Delay:           -1,
		ShowStatistics:  true,
		InputTargetHost: []string{"127.0.0.0/30"},
		OnResult:        func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok)
	total, ok := r.stats.GetStatic("totalHosts")
	require.True(t, ok)
	require.EqualValues(t, 4, total, "the four addresses of the range are four hosts")
	require.EqualValues(t, total, hosts, "every address of the range is counted once it is probed")
}
