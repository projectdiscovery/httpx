package httpx

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
)

func startConnectProxy(t *testing.T, connects *int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				atomic.AddInt32(connects, 1)
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(up, br)
					close(done)
				}()
				_, _ = io.Copy(c, up)
				<-done
			}(c)
		}
	}()

	return "http://" + ln.Addr().String()
}

func TestZTLSGrabGoesThroughProxy(t *testing.T) {
	var serverConns, connects int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&serverConns, 1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	proxyURL := startConnectProxy(t, &connects)

	opts := DefaultOptions
	opts.ZTLS = true
	opts.TLSGrab = true
	opts.Proxy = proxyURL
	opts.Timeout = 3 * time.Second

	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Dialer.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Do(req, UnsafeOptions{}); err != nil {
		t.Fatalf("Do: %v", err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&connects) >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	sc := atomic.LoadInt32(&serverConns)
	pc := atomic.LoadInt32(&connects)
	if sc != pc {
		t.Errorf("server saw %d connections but proxy saw %d CONNECTs; ZTLSGrab dialed the target directly", sc, pc)
	}
	if pc != 2 {
		t.Errorf("proxy saw %d CONNECTs, want 2 (request plus TLS grab)", pc)
	}
}
