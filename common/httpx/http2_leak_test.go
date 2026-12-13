package httpx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// SupportHTTP2 probes a host once. Once the probe returns, the connection it
// opened must not stay open: a scan probes every target, so every idle
// connection left behind holds a file descriptor until the server drops it.
func TestSupportHTTP2DoesNotLeaveConnectionOpen(t *testing.T) {
	var open atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(c net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	opts := DefaultOptions
	h, err := New(&opts)
	if err != nil {
		t.Fatal(err)
	}
	if !h.SupportHTTP2("https", "GET", srv.URL) {
		t.Fatal("expected the test server to be detected as HTTP/2")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && open.Load() > 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := open.Load(); n != 0 {
		t.Fatalf("%d connection(s) still open 2s after SupportHTTP2 returned", n)
	}
}
