package httpx

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func TestSupportPipelineClosesConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 64*1024)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()

	h := &HTTPX{}
	_ = h.SupportPipeline("http", "GET", "127.0.0.1", port)

	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("pipeline probe connection was not closed")
	}
}

func TestSupportPipelineDialError(t *testing.T) {
	h := &HTTPX{}
	require.False(t, h.SupportPipeline("http", "GET", "127.0.0.1", 1))
}

func TestSupportPipelineIgnoresStatusLineInBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 64*1024)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nHTTP/1.1 200 OK\r\n"))
	}()

	h := &HTTPX{Options: &Options{Timeout: 2 * time.Second}}
	require.False(t, h.SupportPipeline("http", "GET", "127.0.0.1", port))
}

func newTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	tlsCfg := ts.TLS.Clone()
	ts.Close()
	return tlsCfg
}

func startPipeliningServer(t *testing.T, useTLS bool, conns *int32) (string, int) {
	t.Helper()
	var tlsCfg *tls.Config
	if useTLS {
		tlsCfg = newTestTLSConfig(t)
	}
	return startPipeliningServerWithTLS(t, tlsCfg, conns)
}

func startPipeliningServerWithTLS(t *testing.T, tlsCfg *tls.Config, conns *int32) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(conns, 1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tlsCfg != nil {
					tlsConn := tls.Server(conn, tlsCfg)
					if err := tlsConn.Handshake(); err != nil {
						return
					}
					conn = tlsConn
				}
				buf := make([]byte, 64*1024)
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte(strings.Repeat("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 4)))
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port
}

// startPipelineProxy is an HTTP proxy that accepts CONNECT tunnels and
// absolute-form plain HTTP requests. When targetAddr is set, it always tunnels
// to that address instead of the requested host. It counts CONNECT attempts
// and received requests, and checks wantAuth when set.
func startPipelineProxy(t *testing.T, targetAddr string, rejectConnect bool, wantAuth string, connects, requests *int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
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
				if err != nil {
					return
				}
				if requests != nil {
					atomic.AddInt32(requests, 1)
				}
				if wantAuth != "" && req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"))
					return
				}
				upAddr := req.Host
				if req.Method == http.MethodConnect {
					atomic.AddInt32(connects, 1)
					if rejectConnect {
						_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
						return
					}
				} else {
					if !req.URL.IsAbs() {
						return
					}
					upAddr = req.URL.Host
				}
				if targetAddr != "" {
					upAddr = targetAddr
				}
				up, err := net.Dial("tcp", upAddr)
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				if req.Method == http.MethodConnect {
					_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				} else {
					if err := req.Write(up); err != nil {
						return
					}
				}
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

func TestSupportPipelineGoesThroughProxy(t *testing.T) {
	for _, proto := range []string{"http", "https"} {
		t.Run(proto, func(t *testing.T) {
			var serverConns, connects, requests int32
			host, port := startPipeliningServer(t, proto == "https", &serverConns)
			proxyURL := startPipelineProxy(t, "", false, "", &connects, &requests)

			opts := DefaultOptions
			opts.Proxy = proxyURL
			opts.Timeout = 3 * time.Second
			h, err := New(&opts)
			require.NoError(t, err)
			t.Cleanup(h.Close)

			require.True(t, h.SupportPipeline(proto, "GET", host, port))
			require.Equal(t, int32(1), atomic.LoadInt32(&connects), "expected one CONNECT tunnel through proxy")
			require.Equal(t, int32(1), atomic.LoadInt32(&requests), "proxy did not see the probe request")
			require.Equal(t, int32(1), atomic.LoadInt32(&serverConns), "expected single proxied connection to target")
		})
	}
}

func TestSupportPipelinePlainHTTPUsesForwardProxy(t *testing.T) {
	var serverConns, connects, requests int32
	host, port := startPipeliningServer(t, false, &serverConns)
	proxyURL := startPipelineProxy(t, "", true, "", &connects, &requests)

	opts := DefaultOptions
	opts.Proxy = proxyURL
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.True(t, h.SupportPipeline("http", "GET", host, port))
	require.Equal(t, int32(1), atomic.LoadInt32(&connects), "plain http probe did not try CONNECT first")
	require.GreaterOrEqual(t, atomic.LoadInt32(&requests), int32(2), "forward proxy did not receive the absolute-form probe")
	require.Equal(t, int32(1), atomic.LoadInt32(&serverConns))
}

func TestSupportPipelineForwardProxySendsAuth(t *testing.T) {
	var serverConns, connects, requests int32
	host, port := startPipeliningServer(t, false, &serverConns)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
	proxyURL := startPipelineProxy(t, "", true, wantAuth, &connects, &requests)
	proxyURL = strings.Replace(proxyURL, "http://", "http://user:pass@", 1)

	opts := DefaultOptions
	opts.Proxy = proxyURL
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.True(t, h.SupportPipeline("http", "GET", host, port))
	require.GreaterOrEqual(t, atomic.LoadInt32(&requests), int32(2))
	require.Equal(t, int32(1), atomic.LoadInt32(&serverConns))
}

func TestSupportPipelineProxyChecksResolvedTargetPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		deny string
		want bool
	}{
		{name: "denied resolved cidr", deny: "10.0.0.0/8", want: false},
		{name: "allowed resolved address", deny: "192.168.0.0/16", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var serverConns, connects, requests int32
			host, port := startPipeliningServer(t, false, &serverConns)
			proxyURL := startPipelineProxy(t, net.JoinHostPort(host, strconv.Itoa(port)), true, "", &connects, &requests)
			dnsAddr := startTestDNS(t, "10.0.0.5")

			np, err := networkpolicy.New(networkpolicy.Options{DenyList: []string{tc.deny}})
			require.NoError(t, err)

			opts := DefaultOptions
			opts.Proxy = proxyURL
			opts.Resolvers = []string{dnsAddr}
			opts.NetworkPolicy = np
			opts.Timeout = 3 * time.Second
			h, err := New(&opts)
			require.NoError(t, err)
			t.Cleanup(h.Close)

			require.Equal(t, tc.want, h.SupportPipeline("http", "GET", "pipeline.internal", port))
			if tc.want {
				require.GreaterOrEqual(t, atomic.LoadInt32(&requests), int32(2), "allowed target was not probed through proxy")
				require.Equal(t, int32(1), atomic.LoadInt32(&serverConns))
			} else {
				require.Equal(t, int32(0), atomic.LoadInt32(&requests), "probe dialed proxy for denied target")
				require.Equal(t, int32(0), atomic.LoadInt32(&connects))
				require.Equal(t, int32(0), atomic.LoadInt32(&serverConns))
			}
		})
	}
}

func TestSupportPipelineUsesSNI(t *testing.T) {
	cfg := newTestTLSConfig(t)
	cert := cfg.Certificates[0]
	sniCh := make(chan string, 1)
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		select {
		case sniCh <- hello.ServerName:
		default:
		}
		return &cert, nil
	}
	var serverConns int32
	_, port := startPipeliningServerWithTLS(t, cfg, &serverConns)

	opts := DefaultOptions
	opts.SniName = "pipeline.sni"
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.True(t, h.SupportPipeline("https", "GET", "127.0.0.1", port))
	select {
	case got := <-sniCh:
		require.Equal(t, "pipeline.sni", got)
	case <-time.After(time.Second):
		t.Fatal("HTTPS pipeline probe did not send the configured SNI")
	}
}

func TestSupportPipelineUnsafeSkipsProxy(t *testing.T) {
	var serverConns, proxyConns int32
	host, port := startPipeliningServer(t, false, &serverConns)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				atomic.AddInt32(&proxyConns, 1)
				br := bufio.NewReader(conn)
				_, _ = http.ReadRequest(br)
				_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()

	opts := DefaultOptions
	opts.Unsafe = true
	opts.Proxy = "http://" + ln.Addr().String()
	opts.Timeout = 2 * time.Second
	opts.RetryMax = 0
	opts.CdnCheck = "false"
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.True(t, h.SupportPipeline("http", "GET", host, port))
	require.Equal(t, int32(0), atomic.LoadInt32(&proxyConns), "unsafe request bypassed the proxy but probe used it")
	require.Equal(t, int32(1), atomic.LoadInt32(&serverConns))
}

func TestSupportPipelineProxyFailureDoesNotFallbackDirect(t *testing.T) {
	var serverConns int32
	host, port := startPipeliningServer(t, false, &serverConns)

	// Proxy that rejects CONNECT with 502.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				br := bufio.NewReader(conn)
				_, _ = http.ReadRequest(br)
				_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			}(c)
		}
	}()

	opts := DefaultOptions
	opts.Proxy = "http://" + ln.Addr().String()
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.False(t, h.SupportPipeline("http", "GET", host, port))
	require.Equal(t, int32(0), atomic.LoadInt32(&serverConns), "pipeline probe dialed target directly after proxy failure")
}

func TestSupportPipelineRespectsNetworkPolicy(t *testing.T) {
	t.Run("denied cidr via New", func(t *testing.T) {
		var serverConns int32
		host, port := startPipeliningServer(t, false, &serverConns)

		np, err := networkpolicy.New(networkpolicy.Options{
			DenyList: []string{"127.0.0.0/8"},
		})
		require.NoError(t, err)

		opts := DefaultOptions
		opts.NetworkPolicy = np
		opts.Timeout = 2 * time.Second
		h, err := New(&opts)
		require.NoError(t, err)
		t.Cleanup(h.Close)

		require.False(t, h.SupportPipeline("http", "GET", host, port))
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns), "pipeline probe bypassed NetworkPolicy DenyList")
	})

	t.Run("denied scheme", func(t *testing.T) {
		var serverConns int32
		host, port := startPipeliningServer(t, false, &serverConns)

		np, err := networkpolicy.New(networkpolicy.Options{
			DenySchemeList: []string{"http"},
		})
		require.NoError(t, err)

		opts := DefaultOptions
		opts.NetworkPolicy = np
		opts.Timeout = 2 * time.Second
		h, err := New(&opts)
		require.NoError(t, err)
		t.Cleanup(h.Close)

		require.False(t, h.SupportPipeline("http", "GET", host, port))
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns), "pipeline probe bypassed NetworkPolicy DenySchemeList")
	})

	t.Run("denied cidr with nil Dialer", func(t *testing.T) {
		var serverConns int32
		host, port := startPipeliningServer(t, false, &serverConns)

		np, err := networkpolicy.New(networkpolicy.Options{
			DenyList: []string{"127.0.0.0/8"},
		})
		require.NoError(t, err)

		h := &HTTPX{NetworkPolicy: np, Options: &Options{Timeout: 2 * time.Second}}
		t.Cleanup(h.Close)

		require.False(t, h.SupportPipeline("http", "GET", host, port))
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns), "pipeline probe bypassed NetworkPolicy when Dialer was nil")
	})

	t.Run("denied resolved cidr with nil Dialer", func(t *testing.T) {
		var serverConns int32
		_, port := startPipeliningServer(t, false, &serverConns)
		dnsAddr := startTestDNS(t, "127.0.0.1")

		np, err := networkpolicy.New(networkpolicy.Options{
			DenyList: []string{"127.0.0.0/8"},
		})
		require.NoError(t, err)

		h := &HTTPX{NetworkPolicy: np, Options: &Options{Timeout: 2 * time.Second, Resolvers: []string{dnsAddr}}}
		t.Cleanup(h.Close)

		require.False(t, h.SupportPipeline("http", "GET", "pipeline.internal", port))
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns), "pipeline probe bypassed NetworkPolicy when Dialer was nil")
	})

	t.Run("denied port with proxy configured", func(t *testing.T) {
		var serverConns, connects int32
		host, port := startPipeliningServer(t, true, &serverConns)
		proxyURL := startConnectProxy(t, &connects)

		np, err := networkpolicy.New(networkpolicy.Options{
			DenyPortList: []int{port},
		})
		require.NoError(t, err)

		opts := DefaultOptions
		opts.Proxy = proxyURL
		opts.NetworkPolicy = np
		opts.Timeout = 2 * time.Second
		h, err := New(&opts)
		require.NoError(t, err)
		t.Cleanup(h.Close)

		require.False(t, h.SupportPipeline("https", "GET", host, port))
		require.Equal(t, int32(0), atomic.LoadInt32(&connects), "pipeline probe dialed proxy for denied target port")
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns))
	})

	t.Run("unsupported protocol fails closed", func(t *testing.T) {
		var serverConns int32
		host, port := startPipeliningServer(t, true, &serverConns)

		h := &HTTPX{Options: &Options{Timeout: 2 * time.Second}}
		require.False(t, h.SupportPipeline("", "GET", host, port))
		require.Equal(t, int32(0), atomic.LoadInt32(&serverConns))
	})
}

func cleanProxyEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(key) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		out = append(out, kv)
	}
	return out
}

func TestSupportPipelineUsesCustomResolver(t *testing.T) {
	if proxyURL, err := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "http", Host: "pipeline.internal:80"}}); err == nil && proxyURL != nil {
		if os.Getenv("HTTPX_TEST_DIRECT_RESOLVER") == "1" {
			t.Fatalf("unexpected ambient proxy %s in isolated subprocess", proxyURL)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSupportPipelineUsesCustomResolver$")
		cmd.Env = append(cleanProxyEnv(os.Environ()), "HTTPX_TEST_DIRECT_RESOLVER=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "subprocess failed:\n%s", string(out))
		return
	}

	var serverConns int32
	_, port := startPipeliningServer(t, false, &serverConns)
	dnsAddr := startTestDNS(t, "127.0.0.1")

	opts := DefaultOptions
	opts.Resolvers = []string{dnsAddr}
	opts.Timeout = 3 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	require.True(t, h.SupportPipeline("http", "GET", "pipeline.internal", port))
	require.Equal(t, int32(1), atomic.LoadInt32(&serverConns))
}

// The probe holds one connection while each request waits for its rate-limit
// slot, so a server with a short idle timeout can close it between two writes.
// A connection that expired is not a server that cannot pipeline: the probe
// reconnects once, and the replayed requests take their slots as usual.
func TestSupportPipelineReconnectsWhenTheServerClosesTheConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	var accepted int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if atomic.AddInt32(&accepted, 1) == 1 {
				// the first connection is dropped after the first request, as a
				// server with a short idle timeout does during a slot wait
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = bufio.NewReader(conn).ReadString('\n')
					time.Sleep(20 * time.Millisecond)
				}(conn)
				continue
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				for i := 0; i < 10; i++ {
					// request line, Host header, blank line
					for line := 0; line < 3; line++ {
						if _, err := reader.ReadString('\n'); err != nil {
							return
						}
					}
					if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	opts := DefaultOptions
	opts.Timeout = 2 * time.Second
	h, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	wait := func() { time.Sleep(100 * time.Millisecond) }
	require.True(t, h.SupportPipeline("http", "GET", "127.0.0.1", port, WithBeforeSend(wait)))
	require.GreaterOrEqual(t, atomic.LoadInt32(&accepted), int32(2), "the probe did not reconnect after the server closed the first connection")
}
