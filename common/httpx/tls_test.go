package httpx

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestZTLSGrabClosesConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	closed := make(chan struct{})
	var closeOnce sync.Once
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closeOnce.Do(func() { close(closed) })
		}
	}
	srv.StartTLS()
	defer srv.Close()

	opts := DefaultOptions
	opts.ZTLS = true
	opts.Timeout = 5 * time.Second
	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Dialer.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	got := h.ZTLSGrab(&http.Response{Request: req})
	if got == nil {
		t.Fatal("ZTLSGrab returned nil, want TLS metadata")
	}

	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("ZTLSGrab leaked TLS connection (peer never saw EOF/close)")
	}
}
