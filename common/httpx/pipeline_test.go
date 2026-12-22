package httpx

import (
	"bufio"
	"crypto/tls"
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

func startPipeliningServer(t *testing.T, useTLS bool, conns *int32) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	var tlsCfg *tls.Config
	if useTLS {
		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		tlsCfg = ts.TLS.Clone()
		ts.Close()
	}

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

func TestSupportPipelineGoesThroughProxy(t *testing.T) {
	for _, proto := range []string{"http", "https"} {
		t.Run(proto, func(t *testing.T) {
			var serverConns, connects int32
			host, port := startPipeliningServer(t, proto == "https", &serverConns)
			proxyURL := startConnectProxy(t, &connects)

			opts := DefaultOptions
			opts.Proxy = proxyURL
			opts.Timeout = 3 * time.Second
			h, err := New(&opts)
			require.NoError(t, err)
			t.Cleanup(h.Close)

			require.True(t, h.SupportPipeline(proto, "GET", host, port))
			require.Equal(t, int32(1), atomic.LoadInt32(&connects), "expected pipeline probe to use proxy CONNECT")
			require.Equal(t, int32(1), atomic.LoadInt32(&serverConns), "expected single proxied connection to target")
		})
	}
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

	t.Run("denied port with proxy configured", func(t *testing.T) {
		var serverConns, connects int32
		host, port := startPipeliningServer(t, false, &serverConns)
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

		require.False(t, h.SupportPipeline("http", "GET", host, port))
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
