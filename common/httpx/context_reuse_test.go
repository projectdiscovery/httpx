package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDo_PreservesCallerContextOnReuse(t *testing.T) {
	type callerCtxKey struct{}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	opts := DefaultOptions
	opts.CdnCheck = "false"
	opts.Timeout = 3 * time.Second
	opts.RetryMax = 0
	opts.FollowRedirects = true
	opts.MaxRedirects = 5
	opts.Trace = true

	ht, err := New(&opts)
	require.NoError(t, err)

	var (
		mu         sync.Mutex
		seenValues []any
	)
	baseRT := ht.client.HTTPClient.Transport
	ht.client.HTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		seenValues = append(seenValues, r.Context().Value(callerCtxKey{}))
		mu.Unlock()
		return baseRT.RoundTrip(r)
	})

	callerCtx := context.WithValue(context.Background(), callerCtxKey{}, "trace-123")
	req, err := retryablehttp.NewRequestWithContext(callerCtx, http.MethodGet, ts.URL+"/start", nil)
	require.NoError(t, err)

	for i := range 2 {
		resp, doErr := ht.Do(req, UnsafeOptions{})
		require.NoError(t, doErr, "send %d", i+1)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, callerCtx, req.Context(), "send %d must not mutate caller context on req", i+1)
		require.Nil(t, req.Context().Value(lastRedirectKey{}), "send %d must not leak lastRedirect into req.Context()", i+1)
		require.Nil(t, httptrace.ContextClientTrace(req.Context()), "send %d must not leak client trace into req.Context()", i+1)
		require.NotNil(t, req.TraceInfo, "send %d should still populate req.TraceInfo", i+1)
	}

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, seenValues, 4) // 2 sends x (initial + redirect)
	for i, val := range seenValues {
		require.Equal(t, "trace-123", val, "round trip %d lost caller context value", i+1)
	}
}

func TestDo_GzipRetryHonorsCallerCancellationAndContext(t *testing.T) {
	type callerCtxKey struct{}

	var (
		hits       atomic.Int32
		mu         sync.Mutex
		seenValues []any
	)
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), callerCtxKey{}, "req-scope"))
	defer cancel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("plain body with bad gzip header"))
			return
		}
		cancel()
		select {
		case <-r.Context().Done():
		case <-time.After(4 * time.Second):
		}
	}))
	defer ts.Close()

	opts := DefaultOptions
	opts.CdnCheck = "false"
	opts.Timeout = 3 * time.Second
	opts.RetryMax = 0

	ht, err := New(&opts)
	require.NoError(t, err)

	baseRT := ht.client.HTTPClient.Transport
	ht.client.HTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		seenValues = append(seenValues, r.Context().Value(callerCtxKey{}))
		mu.Unlock()
		return baseRT.RoundTrip(r)
	})

	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, ts.URL, nil)
	require.NoError(t, err)

	start := time.Now()
	_, err = ht.Do(req, UnsafeOptions{})
	elapsed := time.Since(start)

	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, elapsed, time.Second, "cancellation during gzip retry should abort promptly")
	require.Equal(t, int32(2), hits.Load(), "expected initial request plus gzip retry")
	require.Equal(t, ctx, req.Context(), "caller context on req must remain intact after gzip retry")

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []any{"req-scope", "req-scope"}, seenValues)
}
