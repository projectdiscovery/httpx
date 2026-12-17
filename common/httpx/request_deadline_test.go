package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// ClientTimeout is the request timeout plus redirect headroom. A value at or
// below the plain timeout adds nothing, and taking it would shorten every
// request that never redirects.
func TestSmallerClientTimeoutKeepsThePlainTimeout(t *testing.T) {
	h, err := New(&Options{Timeout: 5 * time.Second, ClientTimeout: time.Second})
	if err != nil {
		t.Fatalf("could not create httpx instance: %v", err)
	}
	if got, want := h.client.HTTPClient.Timeout, 5*time.Second; got != want {
		t.Errorf("client timeout = %s, want %s", got, want)
	}
}

// A request can be sent more than once, and the caller may have wrapped and then
// cancelled the context the first send left behind. The internal deadline must
// not replace that context with its own parent and send a cancelled request.
func TestReusedRequestKeepsCallerCancellation(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	h, err := New(&Options{Timeout: 5 * time.Second, ClientTimeout: 17 * time.Second})
	if err != nil {
		t.Fatalf("could not create httpx instance: %v", err)
	}
	req, err := h.NewRequest(http.MethodGet, server.URL)
	if err != nil {
		t.Fatalf("could not create request: %v", err)
	}
	if _, err := h.Do(req, UnsafeOptions{}); err != nil {
		t.Fatalf("first send: %v", err)
	}

	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	req.WithContext(ctx)

	_, err = h.Do(req, UnsafeOptions{})
	if err == nil {
		t.Fatal("a cancelled request was sent again")
	}
	if got, want := hits.Load(), int64(1); got != want {
		t.Errorf("server saw %d requests, want %d: the cancelled send reached it", got, want)
	}
}

// The HTTP/2 probe's client follows its own redirect chain and takes a
// rate-limit slot per hop, so it needs a deadline even when the main client has
// no headroom configured.
func TestHTTP2RequestDeadlineIsBoundedWithoutHeadroom(t *testing.T) {
	h, err := New(&Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("could not create httpx instance: %v", err)
	}
	ctx, stop := h.withHTTP2RequestDeadline(context.Background())
	defer stop()
	if _, ok := ctx.Deadline(); !ok {
		t.Fatal("the HTTP/2 probe request has no deadline")
	}
}
