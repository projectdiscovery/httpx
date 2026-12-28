package runner

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// countingLimiter counts the slots a scan takes without waiting for them, so a
// test can see how many requests the scan allowed itself.
type countingLimiter struct {
	mu    sync.Mutex
	takes int
}

func (l *countingLimiter) Take() {
	l.mu.Lock()
	l.takes++
	l.mu.Unlock()
}

func (l *countingLimiter) TakeContext(context.Context) error {
	l.Take()
	return nil
}

func (l *countingLimiter) Stop() {}

func (l *countingLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.takes
}

// A probe sends connections of its own, so it has to take a slot like the main
// request: -rl is what the user allowed the whole scan, not just the probe.
func TestProbesTakeARateLimitSlot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(testFaviconGIF)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><link rel="icon" href="/favicon.ico"></head><body>ok</body></html>`)
	}))
	defer srv.Close()

	slots := func(configure func(*Options)) int {
		limiter := &countingLimiter{}
		options := &Options{
			Threads:                   1,
			RateLimit:                 1,
			Retries:                   0,
			Timeout:                   5,
			Delay:                     -1,
			Methods:                   http.MethodGet,
			NoFallbackScheme:          true,
			DisableStdout:             true,
			InputTargetHost:           []string{srv.URL},
			MaxResponseBodySizeToRead: 1 << 20,
			MaxResponseBodySizeToSave: 1 << 20,
			OnResult:                  func(Result) {},
		}
		configure(options)
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.ratelimiter = limiter
		r.RunEnumeration()
		require.NoError(t, r.Err())
		return limiter.count()
	}

	require.Equal(t, 1, slots(func(*Options) {}), "the main request takes one slot")

	require.GreaterOrEqual(t, slots(func(o *Options) { o.Jarm = true }), 2,
		"-jarm opens its own connections and has to take a slot")
	require.GreaterOrEqual(t, slots(func(o *Options) { o.Favicon = true }), 2,
		"-favicon fetches the icon and has to take a slot")
	require.GreaterOrEqual(t, slots(func(o *Options) { o.Jarm = true; o.Favicon = true }), 3,
		"two probes take two slots")
}

// A runner without a limiter does not panic when a probe asks for a slot.
func TestTakeProbeSlotWithoutALimiter(t *testing.T) {
	r := &Runner{}
	require.NotPanics(t, r.takeProbeSlot)
}
