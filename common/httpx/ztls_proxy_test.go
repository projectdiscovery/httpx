package httpx

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	t.Cleanup(h.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.TLSData == nil {
		t.Fatal("expected TLSData to be populated through proxy")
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

	h.ztlsProxyMu.Lock()
	proxyDialer := h.ztlsProxyDialers[proxyURL]
	h.ztlsProxyMu.Unlock()
	if proxyDialer == nil {
		t.Fatal("expected cached proxy dialer")
	}
	if ip := proxyDialer.GetDialedIP("127.0.0.1"); ip != "" {
		t.Errorf("cached proxy dialer recorded unused dialer history %q", ip)
	}
}

func startTestDNS(t *testing.T, ip string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			off := 12
			for off < n && buf[off] != 0 {
				off += int(buf[off]) + 1
			}
			if off+5 > n {
				continue
			}
			resp := make([]byte, 0, off+5+16)
			resp = append(resp, buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
			resp = append(resp, buf[12:off+5]...)
			resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
			resp = append(resp, net.ParseIP(ip).To4()...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestZTLSGrabProxyUsesCustomResolver(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	var connects int32
	proxyAddr := startConnectProxy(t, &connects)
	parsedProxy, err := url.Parse(proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := startTestDNS(t, "127.0.0.1")

	opts := DefaultOptions
	opts.ZTLS = true
	opts.TLSGrab = true
	opts.Proxy = "http://proxy.internal:" + parsedProxy.Port()
	opts.Resolvers = []string{dnsAddr}
	opts.Timeout = 3 * time.Second

	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.TLSData == nil {
		t.Fatal("expected TLSData when proxy hostname is resolved via custom -r resolver")
	}
	if pc := atomic.LoadInt32(&connects); pc != 2 {
		t.Errorf("proxy saw %d CONNECTs, want 2", pc)
	}
}

func TestHTTPConnectDialerCapsResponseHeaders(t *testing.T) {
	t.Run("oversized headers rejected", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			br := bufio.NewReader(c)
			_, _ = http.ReadRequest(br)
			_, _ = fmt.Fprintf(c, "HTTP/1.1 200 Connection established\r\nX-Pad: %s\r\n\r\n", strings.Repeat("a", 1024))
		}()

		proxyURL, _ := url.Parse("http://" + ln.Addr().String())
		d := &httpConnectDialer{proxyURL: proxyURL, maxHeaderBytes: 256}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected oversized CONNECT response headers to fail")
		}
	})

	t.Run("coalesced tunnel bytes preserved without cap", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		payload := strings.Repeat("b", 512)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }()
			br := bufio.NewReader(c)
			_, _ = http.ReadRequest(br)
			_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n" + payload))
		}()

		proxyURL, _ := url.Parse("http://" + ln.Addr().String())
		d := &httpConnectDialer{proxyURL: proxyURL, maxHeaderBytes: 128}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", "example.com:443")
		if err != nil {
			t.Fatalf("DialContext: %v", err)
		}
		defer func() { _ = conn.Close() }()
		got, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(got) != payload {
			t.Errorf("read %d bytes from tunnel, want %d", len(got), len(payload))
		}
	})
}

func TestHTTPConnectDialerKeepsTunnelWithBodyFraming(t *testing.T) {
	payload := "hello"
	for _, tc := range []struct {
		name          string
		header        string
		waitForTunnel bool
	}{
		{name: "content length waits for tunnel", header: "Content-Length: 5\r\n", waitForTunnel: true},
		{name: "chunked waits for tunnel", header: "Transfer-Encoding: chunked\r\n", waitForTunnel: true},
		{name: "content length preserves coalesced tunnel", header: "Content-Length: 5\r\n"},
		{name: "chunked preserves coalesced tunnel", header: "Transfer-Encoding: chunked\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			release := make(chan struct{})
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				_, _ = http.ReadRequest(br)
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n" + tc.header + "\r\n"))
				if tc.waitForTunnel {
					<-release
				}
				_, _ = c.Write([]byte(payload))
			}()

			proxyURL, _ := url.Parse("http://" + ln.Addr().String())
			d := &httpConnectDialer{proxyURL: proxyURL}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, "tcp", "example.com:443")
			close(release)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			if ctx.Err() != nil {
				t.Fatalf("DialContext waited for the response body: %v", ctx.Err())
			}
			defer func() { _ = conn.Close() }()
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if string(got) != payload {
				t.Errorf("read %q from tunnel, want %q", got, payload)
			}
		})
	}
}
