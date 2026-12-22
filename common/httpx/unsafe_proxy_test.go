package httpx

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
)

func startAuthConnectProxy(t *testing.T, expectedAuth string, statusLine string, connects *int32, mu *sync.Mutex, seenAuth *[]string) string {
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
				auth := req.Header.Get("Proxy-Authorization")
				if mu != nil && seenAuth != nil {
					mu.Lock()
					*seenAuth = append(*seenAuth, auth)
					mu.Unlock()
				}
				if expectedAuth != "" && auth != expectedAuth {
					_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				if statusLine != "" {
					_, _ = c.Write([]byte(statusLine + "\r\n\r\n"))
					return
				}
				up, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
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

func TestDoUnsafe_RoutesThroughHTTPProxy(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(opts *Options, proxyURL string)
	}{
		{name: "Proxy", set: func(opts *Options, u string) { opts.Proxy = u }},
		{name: "HTTPProxy", set: func(opts *Options, u string) { opts.HTTPProxy = u }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				gotPath = r.RequestURI
				mu.Unlock()
				_, _ = w.Write([]byte("via-proxy"))
			}))
			defer srv.Close()

			var connects int32
			proxyURL := startConnectProxy(t, &connects)

			opts := DefaultOptions
			opts.Unsafe = true
			opts.Timeout = 3 * time.Second
			tc.set(&opts, proxyURL)

			h, err := New(&opts)
			if err != nil {
				t.Fatalf("httpx.New: %v", err)
			}
			t.Cleanup(h.Close)

			req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/x", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := h.Do(req, UnsafeOptions{URIPath: "/x"})
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if string(resp.Data) != "via-proxy" {
				t.Fatalf("body = %q, want %q", string(resp.Data), "via-proxy")
			}
			if pc := atomic.LoadInt32(&connects); pc == 0 {
				t.Fatal("expected unsafe request to traverse the proxy, got 0 CONNECTs")
			}
			mu.Lock()
			path := gotPath
			mu.Unlock()
			if path != "/x" {
				t.Fatalf("target RequestURI = %q, want /x", path)
			}
		})
	}
}

func TestDoUnsafe_RoutesHTTPSThroughHTTPProxyWithAuth(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https-via-proxy"))
	}))
	defer srv.Close()

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t"))
	var connects int32
	var mu sync.Mutex
	var seenAuth []string
	rawProxyURL := startAuthConnectProxy(t, wantAuth, "", &connects, &mu, &seenAuth)
	u, err := url.Parse(rawProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("alice", "s3cr3t")

	opts := DefaultOptions
	opts.Unsafe = true
	opts.HTTPProxy = u.String()
	opts.Timeout = 3 * time.Second

	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/secure", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{URIPath: "/secure"})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if string(resp.Data) != "https-via-proxy" {
		t.Fatalf("body = %q, want %q", string(resp.Data), "https-via-proxy")
	}
	if atomic.LoadInt32(&connects) == 0 {
		t.Fatal("expected HTTPS unsafe request to traverse proxy")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenAuth) == 0 || seenAuth[0] != wantAuth {
		t.Fatalf("Proxy-Authorization headers = %v, want %q", seenAuth, wantAuth)
	}
}

func TestDoUnsafe_ProxyFailureDoesNotFallBackDirect(t *testing.T) {
	var hitDirect atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitDirect.Store(true)
		_, _ = w.Write([]byte("leaked"))
	}))
	defer srv.Close()

	t.Run("bad gateway", func(t *testing.T) {
		var connects int32
		proxyURL := startAuthConnectProxy(t, "", "HTTP/1.1 502 Bad Gateway", &connects, nil, nil)

		opts := DefaultOptions
		opts.Unsafe = true
		opts.HTTPProxy = proxyURL
		opts.Timeout = 2 * time.Second

		h, err := New(&opts)
		if err != nil {
			t.Fatalf("httpx.New: %v", err)
		}
		t.Cleanup(h.Close)

		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/check", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Do(req, UnsafeOptions{URIPath: "/check"}); err == nil {
			t.Fatal("expected error when proxy rejects CONNECT")
		}
		if hitDirect.Load() {
			t.Fatal("target was contacted directly after proxy failure")
		}
	})

	t.Run("closed proxy port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedAddr := ln.Addr().String()
		_ = ln.Close()

		opts := DefaultOptions
		opts.Unsafe = true
		opts.HTTPProxy = "http://" + closedAddr
		opts.Timeout = 2 * time.Second

		h, err := New(&opts)
		if err != nil {
			t.Fatalf("httpx.New: %v", err)
		}
		t.Cleanup(h.Close)

		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/check", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.Do(req, UnsafeOptions{URIPath: "/check"}); err == nil {
			t.Fatal("expected error when proxy port is closed")
		}
		if hitDirect.Load() {
			t.Fatal("target was contacted directly when proxy was unreachable")
		}
	})
}

func TestDoUnsafe_RedirectThroughProxy(t *testing.T) {
	var serverConns, connects int32
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("final-body"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(&serverConns, 1)
		}
	}
	srv.Start()
	defer srv.Close()

	proxyURL := startConnectProxy(t, &connects)

	opts := DefaultOptions
	opts.Unsafe = true
	opts.FollowRedirects = true
	opts.HTTPProxy = proxyURL
	opts.Timeout = 3 * time.Second

	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.Do(req, UnsafeOptions{})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(resp.Data) != "final-body" {
		t.Fatalf("got status=%d body=%q, want 200 final-body", resp.StatusCode, string(resp.Data))
	}
	mu.Lock()
	gotPaths := append([]string(nil), paths...)
	mu.Unlock()
	if len(gotPaths) != 2 || gotPaths[0] != "/start" || gotPaths[1] != "/final" {
		t.Fatalf("target paths = %v, want [/start /final]", gotPaths)
	}
	sc := atomic.LoadInt32(&serverConns)
	pc := atomic.LoadInt32(&connects)
	if pc == 0 || sc != pc {
		t.Fatalf("server saw %d connections and proxy saw %d CONNECTs; expected all hops via proxy", sc, pc)
	}
}

func TestDoUnsafe_EnvProxyAndNoProxy(t *testing.T) {
	// Go's http.ProxyFromEnvironment caches environment variables once per process,
	// so verify each env configuration in a clean test subprocess.
	if mode := os.Getenv("HTTPX_TEST_ENV_PROXY_MODE"); mode != "" {
		var serverConns, connects int32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}))
		srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				atomic.AddInt32(&serverConns, 1)
			}
		}
		srv.Start()
		defer srv.Close()

		srvURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		targetHost := "env-target.test:" + srvURL.Port()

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
					atomic.AddInt32(&connects, 1)
					dest := req.Host
					if dest == targetHost || dest == srvURL.Host {
						dest = srvURL.Host
					}
					up, err := net.Dial("tcp", dest)
					if err != nil {
						_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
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

		proxyURL := "http://" + ln.Addr().String()
		dnsAddr := startTestDNS(t, "127.0.0.1")
		t.Setenv("HTTP_PROXY", proxyURL)
		if mode == "noproxy" {
			t.Setenv("NO_PROXY", "env-target.test")
		} else {
			t.Setenv("NO_PROXY", "")
		}

		opts := DefaultOptions
		opts.Unsafe = true
		opts.Resolvers = []string{dnsAddr}
		opts.Timeout = 3 * time.Second

		h, err := New(&opts)
		if err != nil {
			t.Fatalf("httpx.New: %v", err)
		}
		t.Cleanup(h.Close)

		if mode == "noproxy" {
			directReq, err := http.NewRequest(http.MethodGet, "http://"+targetHost+"/direct", nil)
			if err != nil {
				t.Fatal(err)
			}
			gotProxy, err := h.proxyForRequest(directReq)
			if err != nil {
				t.Fatalf("proxyForRequest with NO_PROXY: %v", err)
			}
			if gotProxy != nil {
				t.Fatalf("expected NO_PROXY target to bypass proxy, got %v", gotProxy)
			}
			return
		}

		req, err := retryablehttp.NewRequest(http.MethodGet, "http://"+targetHost+"/env", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.Do(req, UnsafeOptions{URIPath: "/env"})
		if err != nil {
			t.Fatalf("Do with HTTP_PROXY: %v", err)
		}
		if string(resp.Data) != "ok" {
			t.Fatalf("body = %q, want ok", string(resp.Data))
		}
		sc := atomic.LoadInt32(&serverConns)
		pc := atomic.LoadInt32(&connects)
		if pc == 0 || sc != pc {
			t.Fatalf("server saw %d connections and proxy saw %d CONNECTs; expected traffic via HTTP_PROXY", sc, pc)
		}
		return
	}

	for _, mode := range []string{"proxy", "noproxy"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDoUnsafe_EnvProxyAndNoProxy$")
			cmd.Env = append(os.Environ(), "HTTPX_TEST_ENV_PROXY_MODE="+mode)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("subprocess %s failed: %v\n%s", mode, err, out)
			}
		})
	}
}

func TestDoUnsafe_PinnedHostThroughProxyReturnsError(t *testing.T) {
	var hitDirect atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitDirect.Store(true)
		_, _ = w.Write([]byte("leaked"))
	}))
	defer srv.Close()

	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	var connects int32
	proxyURL := startConnectProxy(t, &connects)

	opts := DefaultOptions
	opts.Unsafe = true
	opts.HTTPProxy = proxyURL
	opts.Timeout = 2 * time.Second

	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Close)

	req, err := retryablehttp.NewRequestWithContext(
		WithHost(context.Background(), "pinned.test", "127.0.0.1"),
		http.MethodGet,
		"http://pinned.test:"+srvURL.Port()+"/check",
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = h.Do(req, UnsafeOptions{URIPath: "/check"})
	if !errors.Is(err, ErrPinnedThroughProxy) {
		t.Fatalf("err = %v, want ErrPinnedThroughProxy", err)
	}
	if hitDirect.Load() {
		t.Fatal("pinned host was contacted directly despite configured proxy")
	}
	if pc := atomic.LoadInt32(&connects); pc != 0 {
		t.Fatalf("proxy saw %d CONNECTs, want 0", pc)
	}
}
