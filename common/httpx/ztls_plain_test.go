package httpx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
)

func TestZTLSGrabSkipsPlainHTTPResponse(t *testing.T) {
	var conns int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.Start()
	defer srv.Close()

	opts := DefaultOptions
	opts.ZTLS = true
	opts.TLSGrab = true
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Dialer.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.TLSData != nil {
		t.Errorf("plain HTTP response has TLS data")
	}
	if got := atomic.LoadInt32(&conns); got != 1 {
		t.Errorf("server saw %d connections, want 1 (no extra TLS dial)", got)
	}
}

func TestZTLSGrabStillRunsForHTTPSResponse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	opts := DefaultOptions
	opts.ZTLS = true
	opts.TLSGrab = true
	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Dialer.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.TLSData == nil {
		t.Errorf("HTTPS response has no TLS data with ztls enabled")
	}
}
