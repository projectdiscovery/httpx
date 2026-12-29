package httpx

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
	ztls "github.com/zmap/zcrypto/tls"
)

func TestDo(t *testing.T) {
	ht, err := New(&DefaultOptions)
	require.Nil(t, err)

	t.Run("content-length in header", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://scanme.sh", nil)
		require.Nil(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.Nil(t, err)
		require.Equal(t, 2, resp.ContentLength)
	})

	t.Run("content-length with binary body", func(t *testing.T) {
		body := []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x00, 0x01, 0x00, 0x01, 0x80, 0x00, 0x00, 0xff}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/gif")
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
		require.Nil(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.Nil(t, err)
		require.Equal(t, len(body), resp.ContentLength)
		require.Equal(t, body, resp.RawData)
	})
}

func TestSetCustomHeaders(t *testing.T) {
	h := &HTTPX{Options: &Options{}}

	t.Run("duplicate values preserved in order", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"X-Test": {"one", "two"}})
		require.Equal(t, []string{"one", "two"}, req.Header.Values("X-Test"))
	})

	t.Run("case-variant duplicates are coalesced", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"X-Test": {"one"}, "x-test": {"two"}})
		require.ElementsMatch(t, []string{"one", "two"}, req.Header.Values("X-Test"))
	})

	t.Run("custom header replaces existing value", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		req.Header.Set("User-Agent", "default-agent")
		h.SetCustomHeaders(req, map[string][]string{"User-Agent": {"custom-agent"}})
		require.Equal(t, []string{"custom-agent"}, req.Header.Values("User-Agent"))
	})

	t.Run("host header sets request host", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"Host": {"custom.host"}})
		require.Equal(t, "custom.host", req.Host)
		require.Empty(t, req.Header.Values("Host"))
	})

	t.Run("multiple distinct headers preserved", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"X-One": {"1"}, "X-Two": {"2"}})
		require.Equal(t, []string{"1"}, req.Header.Values("X-One"))
		require.Equal(t, []string{"2"}, req.Header.Values("X-Two"))
	})

	t.Run("multiple cookie values preserved", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"Cookie": {"a=1", "b=2"}})
		require.Equal(t, []string{"a=1", "b=2"}, req.Header.Values("Cookie"))
	})

	t.Run("empty value applied as-is", func(t *testing.T) {
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		h.SetCustomHeaders(req, map[string][]string{"X-Empty": {""}})
		require.Equal(t, []string{""}, req.Header.Values("X-Empty"))
	})

	t.Run("unsafe raw header line stored verbatim as key", func(t *testing.T) {
		hu := &HTTPX{Options: &Options{Unsafe: true}}
		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.com", nil)
		require.NoError(t, err)
		// in unsafe mode the runner stores the whole raw header line as the key
		// with an empty value; it must survive canonicalization untouched
		hu.SetCustomHeaders(req, map[string][]string{"X-Test: one": {""}})
		require.Equal(t, []string{""}, req.Header.Values("X-Test: one"))
	})
}

func TestParseCustomCookies(t *testing.T) {
	t.Run("multiple values under one key", func(t *testing.T) {
		options := &Options{CustomHeaders: map[string][]string{"Cookie": {"a=1", "b=2"}}}
		options.parseCustomCookies()
		require.True(t, options.hasCustomCookies())
		require.Len(t, options.customCookies, 2)
	})

	t.Run("case-variant keys are coalesced", func(t *testing.T) {
		options := &Options{CustomHeaders: map[string][]string{
			"Cookie": {"a=1"},
			"cookie": {"b=2"},
		}}
		options.parseCustomCookies()
		require.True(t, options.hasCustomCookies())
		names := make([]string, 0, len(options.customCookies))
		for _, c := range options.customCookies {
			names = append(names, c.Name+"="+c.Value)
		}
		require.ElementsMatch(t, []string{"a=1", "b=2"}, names)
	})
}

func TestHTTP11DisablesRetryableHTTP2FallbackClient(t *testing.T) {
	options := DefaultOptions
	options.Protocol = HTTP11

	ht, err := New(&options)
	require.NoError(t, err)
	require.NotNil(t, ht.client)
	require.Same(t, ht.client.HTTPClient, ht.client.HTTPClient2)
}

func TestClient2SpeaksHTTP2Only(t *testing.T) {
	options := DefaultOptions
	ht, err := New(&options)
	require.NoError(t, err)
	transport, ok := ht.client2.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, transport.Protocols)
	require.True(t, transport.Protocols.HTTP2())
	require.True(t, transport.Protocols.UnencryptedHTTP2())
	require.False(t, transport.Protocols.HTTP1())
}

func TestHTTP2ProbeUsesProxy(t *testing.T) {
	if os.Getenv("HTTPX_TEST_ENV_PROXY") == "1" {
		testHTTP2ProbeProxy(t, func(options *Options, proxy string) {
			t.Setenv("HTTPS_PROXY", proxy)
			t.Setenv("https_proxy", proxy)
			t.Setenv("NO_PROXY", "")
			t.Setenv("no_proxy", "")
		})
		return
	}

	for _, tc := range []struct {
		name string
		set  func(*Options, string)
	}{
		{"proxy", func(o *Options, proxy string) { o.Proxy = proxy }},
		{"http proxy", func(o *Options, proxy string) { o.HTTPProxy = proxy }},
		{"socks proxy", func(o *Options, proxy string) { o.SocksProxy = proxy }},
	} {
		t.Run(tc.name, func(t *testing.T) { testHTTP2ProbeProxy(t, tc.set) })
	}

	t.Run("environment", func(t *testing.T) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHTTP2ProbeUsesProxy$")
		cmd.Env = append(os.Environ(), "HTTPX_TEST_ENV_PROXY=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
	})
}

func testHTTP2ProbeProxy(t *testing.T, setProxy func(*Options, string)) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	var connects atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		upstream, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = upstream.Close() }()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = client.Close() }()
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close() }()
		_, _ = io.Copy(client, upstream)
	}))
	defer proxy.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	setProxy(&options, proxy.URL)
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()

	supported := ht.SupportHTTP2(HTTPS, http.MethodGet, "https://proxy-test.invalid")
	require.EqualValues(t, 1, connects.Load())
	require.True(t, supported)
}

func TestDefaultProtocolKeepsRetryableHTTP2FallbackClient(t *testing.T) {
	options := DefaultOptions

	ht, err := New(&options)
	require.NoError(t, err)
	require.NotNil(t, ht.client)
	require.NotSame(t, ht.client.HTTPClient, ht.client.HTTPClient2)
}

type blockingReadCloser struct{}

func (*blockingReadCloser) Read([]byte) (int, error) {
	select {}
}

func (*blockingReadCloser) Close() error {
	return nil
}

type switchingProtocolsRoundTripper struct{}

func (switchingProtocolsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		Status:     "101 Switching Protocols",
		StatusCode: http.StatusSwitchingProtocols,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Upgrade":    {"websocket"},
			"Connection": {"Upgrade"},
		},
		Body:    &blockingReadCloser{},
		Request: req,
	}, nil
}

func TestDoSwitchingProtocolsDoesNotHang(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0

	ht, err := New(&options)
	require.NoError(t, err)

	rt := switchingProtocolsRoundTripper{}
	ht.client.HTTPClient.Transport = rt
	ht.client.HTTPClient2.Transport = rt

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com", nil)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		_, _ = ht.Do(req, UnsafeOptions{})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("Do hung on 101 Switching Protocols response")
	}
}

func TestProtocolALPNConfiguration(t *testing.T) {
	for _, tc := range []struct {
		proto          Proto
		expectedProtos []string
	}{
		{HTTP11, []string{"http/1.1"}},
		{HTTP2, []string{"h2"}},
		{UNKNOWN, nil},
		{HTTP3, nil},
	} {
		opts := DefaultOptions
		opts.Protocol = tc.proto
		ht, err := New(&opts)
		require.NoError(t, err)
		require.NotNil(t, ht)
		tr, ok := underlyingTransport(ht.client.HTTPClient.Transport)
		require.True(t, ok)
		require.NotNil(t, tr.TLSClientConfig)
		require.Equal(t, tc.expectedProtos, tr.TLSClientConfig.NextProtos)
		switch tc.proto {
		case HTTP11:
			require.NotNil(t, tr.Protocols)
			require.True(t, tr.Protocols.HTTP1())
			require.False(t, tr.Protocols.HTTP2())
		case HTTP2:
			require.NotNil(t, tr.Protocols)
			require.True(t, tr.Protocols.HTTP2())
			require.False(t, tr.Protocols.HTTP1())
		default:
			require.Nil(t, tr.Protocols)
		}
	}
}

func TestHTTP11DoesNotClobberGODEBUG(t *testing.T) {
	prev := os.Getenv("GODEBUG")
	t.Cleanup(func() { _ = os.Setenv("GODEBUG", prev) })

	options := DefaultOptions
	options.Protocol = HTTP11
	_, err := New(&options)
	require.NoError(t, err)
	require.Equal(t, prev, os.Getenv("GODEBUG"))

	options2 := DefaultOptions
	options2.Protocol = HTTP2
	ht2, err := New(&options2)
	require.NoError(t, err)
	tr, ok := underlyingTransport(ht2.client.HTTPClient.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.Protocols)
	require.True(t, tr.Protocols.HTTP2())
	require.False(t, tr.Protocols.HTTP1())
}

func TestDialerALPNReachesClientHello(t *testing.T) {
	addr, getHello := startTLSServer(t)

	// DefaultTLSConfig leaves CipherSuites nil, so the expected suites are the ones crypto/tls sends for it
	ref, err := tls.Dial("tcp", addr, fastdialer.DefaultTLSConfig.Clone())
	require.NoError(t, err)
	_ = ref.Close()
	defaultCiphers := getHello().CipherSuites

	for _, tc := range []struct {
		name    string
		proto   Proto
		ztls    bool
		sni     string
		want    []string
		ciphers bool
	}{
		{name: "default", proto: UNKNOWN, want: []string{"http/1.1"}, ciphers: true},
		{name: "http11", proto: HTTP11, want: []string{"http/1.1"}, ciphers: true},
		{name: "http2", proto: HTTP2, want: []string{"h2"}, ciphers: true},
		{name: "http3 falls back", proto: HTTP3, want: []string{"http/1.1"}, ciphers: true},
		{name: "ztls", proto: UNKNOWN, ztls: true},
		{name: "ztls http2", proto: HTTP2, ztls: true, want: []string{"h2"}},
		{name: "sni", proto: UNKNOWN, sni: "scanme.example", want: []string{"http/1.1"}, ciphers: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := DefaultOptions
			opts.Protocol = tc.proto
			opts.ZTLS = tc.ztls
			opts.SniName = tc.sni
			ht, err := New(&opts)
			require.NoError(t, err)

			tr, ok := underlyingTransport(ht.client.HTTPClient.Transport)
			require.True(t, ok)
			conn, err := tr.DialTLSContext(context.Background(), "tcp", addr)
			require.NoError(t, err)
			require.NotNil(t, conn)
			if tc.ztls {
				_, ok := conn.(*ztls.Conn)
				require.True(t, ok, "ztls dial must stay on the ztls connection")
			} else {
				_, ok := conn.(*tls.Conn)
				require.True(t, ok, "standard dial must stay on crypto/tls")
			}
			_ = conn.Close()

			hello := getHello()
			require.NotNil(t, hello)
			require.Equal(t, tc.want, hello.SupportedProtos)
			if tc.sni != "" {
				require.Equal(t, tc.sni, hello.ServerName)
			}
			if tc.ciphers {
				require.ElementsMatch(t, defaultCiphers, hello.CipherSuites)
			}
		})
	}
}

func TestClient2DialerAdvertisesHTTP2(t *testing.T) {
	addr, getHello := startTLSServer(t)
	opts := DefaultOptions
	ht, err := New(&opts)
	require.NoError(t, err)

	tr, ok := ht.client2.Transport.(*http.Transport)
	require.True(t, ok)
	conn, err := tr.DialTLSContext(context.Background(), "tcp", addr)
	require.NoError(t, err)
	_ = conn.Close()

	hello := getHello()
	require.NotNil(t, hello)
	require.Equal(t, []string{"h2"}, hello.SupportedProtos)
}

func TestNewFastdialerOptions(t *testing.T) {
	t.Run("system resolver fallback enabled by default", func(t *testing.T) {
		opts := newFastdialerOptions(&Options{})
		require.True(t, opts.ResolversFile)
		require.True(t, opts.EnableFallback)
	})

	t.Run("custom resolvers disable system resolvers and fallback", func(t *testing.T) {
		resolvers := []string{"1.1.1.1:53"}
		opts := newFastdialerOptions(&Options{Resolvers: resolvers})
		require.False(t, opts.ResolversFile)
		require.False(t, opts.EnableFallback)
		require.Equal(t, resolvers, opts.BaseResolvers)
	})
}

// A redirect to an unreachable target keeps the last response of the chain
// instead of failing the whole request.
func TestDo_FollowRedirectsToUnreachableTarget(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unreachable := "http://" + closed.Addr().String() + "/"
	require.NoError(t, closed.Close())

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/moved", http.StatusFound)
			return
		}
		w.Header().Set("Location", unreachable)
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = w.Write([]byte("moved"))
	}))
	defer ts.Close()

	policies := map[string]func(*Options){
		"-fr":  func(o *Options) { o.FollowRedirects = true },
		"-fhr": func(o *Options) { o.FollowHostRedirects = true },
	}
	for name, policy := range policies {
		t.Run(name, func(t *testing.T) {
			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 5 * time.Second
			options.RetryMax = 0
			options.MaxRedirects = 10
			policy(&options)
			ht, err := New(&options)
			require.NoError(t, err)

			req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL+"/start", nil)
			require.NoError(t, err)
			resp, err := ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusMovedPermanently, resp.StatusCode)
			require.Equal(t, "moved", string(resp.Data))
			require.Len(t, resp.Chain, 2)
		})
	}
}

// A redirect target that stays silent until the probe deadline runs out must not
// cost the answer already in hand: the host did answer, with a redirect.
func TestDo_FollowRedirectsKeepsTheAnswerWhenTheProbeDeadlineExpires(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/hang", http.StatusFound)
			return
		}
		<-r.Context().Done()
	}))
	defer ts.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 300 * time.Millisecond
	options.RetryMax = 0
	options.FollowRedirects = true
	options.MaxRedirects = 10
	ht, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
}

func TestDoUnsafe_bodyFramedAcrossRedirect(t *testing.T) {
	const body = "test-body-marker"
	cases := map[string]func() io.ReadCloser{
		"stream":   func() io.ReadCloser { return io.NopCloser(strings.NewReader(body)) },
		"seekable": func() io.ReadCloser { return StringBody(body) },
	}
	for name, newBody := range cases {
		t.Run(name, func(t *testing.T) {
			bodies := make(chan string, 2)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, _ := io.ReadAll(r.Body)
				bodies <- string(got)
				if r.URL.Path == "/start" {
					http.Redirect(w, r, "/next", http.StatusTemporaryRedirect)
					return
				}
				_, _ = w.Write([]byte("ok"))
			}))
			defer ts.Close()

			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 2 * time.Second
			options.RetryMax = 0
			options.Unsafe = true
			options.FollowRedirects = true
			ht, err := New(&options)
			require.NoError(t, err)

			req, err := ht.NewRequest(http.MethodPost, ts.URL+"/start")
			require.NoError(t, err)
			req.ContentLength = int64(len(body))
			req.Body = newBody()
			resp, err := ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, body, <-bodies, "first hop did not receive the body")
			require.Equal(t, body, <-bodies, "307 hop did not replay the body")
		})
	}
}

func TestFrameUnsafeBody_largeStringBody(t *testing.T) {
	const size = 100<<20 + 1
	headers, body, err := FrameUnsafeBody(http.Header{}, StringBody(strings.Repeat("a", size)))
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(size), headers.Get("Content-Length"))
	for pass := 1; pass <= 2; pass++ {
		n, err := io.Copy(io.Discard, body)
		require.NoError(t, err)
		require.EqualValues(t, size, n, "pass %d did not send the whole body", pass)
	}
}

func TestFrameUnsafeBody_unseekableFile(t *testing.T) {
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	defer pr.Close() //nolint:errcheck
	_, err = pw.WriteString("abc")
	require.NoError(t, err)
	require.NoError(t, pw.Close())

	headers, body, err := FrameUnsafeBody(http.Header{}, pr)
	require.NoError(t, err)
	require.Equal(t, "3", headers.Get("Content-Length"))
	data, err := io.ReadAll(body)
	require.NoError(t, err)
	require.Equal(t, "abc", string(data))
}

type zeroSizeSeeker struct{ *strings.Reader }

func (zeroSizeSeeker) Seek(int64, int) (int64, error) { return 0, nil }

func TestFrameUnsafeBody_unreliableSize(t *testing.T) {
	bodies := map[string]func(t *testing.T) (io.Reader, string){
		"seek reports zero": func(*testing.T) (io.Reader, string) {
			return zeroSizeSeeker{strings.NewReader("abc")}, "abc"
		},
		"section past source end": func(*testing.T) (io.Reader, string) {
			return io.NewSectionReader(strings.NewReader("abc"), 0, 5), "abc"
		},
		"procfs": func(t *testing.T) (io.Reader, string) {
			want, err := os.ReadFile("/proc/self/cmdline")
			if err != nil {
				t.Skip("no procfs")
			}
			f, err := os.Open("/proc/self/cmdline")
			require.NoError(t, err)
			t.Cleanup(func() { _ = f.Close() })
			return f, string(want)
		},
	}
	for name, open := range bodies {
		t.Run(name, func(t *testing.T) {
			body, want := open(t)
			headers, framed, err := FrameUnsafeBody(http.Header{}, body)
			require.NoError(t, err)
			require.Equal(t, strconv.Itoa(len(want)), headers.Get("Content-Length"))
			data, err := io.ReadAll(framed)
			require.NoError(t, err)
			require.Equal(t, want, string(data))
		})
	}
}

func TestFrameUnsafeBody_offsetPastEnd(t *testing.T) {
	body := strings.NewReader("abc")
	_, err := body.Seek(5, io.SeekStart)
	require.NoError(t, err)

	headers, framed, err := FrameUnsafeBody(http.Header{}, body)
	require.NoError(t, err)
	require.Empty(t, headers.Get("Content-Length"))
	require.Nil(t, framed)
}

func TestDoUnsafe_customFramingHeaderKept(t *testing.T) {
	cases := []struct {
		header string
		want   []string
	}{
		{header: "Transfer-Encoding: chunked", want: []string{"Transfer-Encoding: chunked"}},
		{header: "Content-Length: 1", want: []string{"Content-Length: 1"}},
	}
	for _, tc := range cases {
		t.Run(tc.header, func(t *testing.T) {
			addr, heads := captureRequestHead(t)

			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 2 * time.Second
			options.RetryMax = 0
			options.Unsafe = true
			options.CustomHeaders = map[string][]string{tc.header: {""}}
			ht, err := New(&options)
			require.NoError(t, err)

			req, err := ht.NewRequest(http.MethodPost, "http://"+addr+"/")
			require.NoError(t, err)
			ht.SetCustomHeaders(req, ht.CustomHeaders)
			req.Body = io.NopCloser(strings.NewReader("abc"))
			_, err = ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)

			var framing []string
			for _, line := range strings.Split(<-heads, "\r\n") {
				name, _, _ := strings.Cut(line, ":")
				if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") {
					framing = append(framing, line)
				}
			}
			require.Equal(t, tc.want, framing)
		})
	}
}

func captureRequestHead(t *testing.T) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	heads := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			heads <- ""
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var data []byte
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			data = append(data, buf[:n]...)
			if strings.Contains(string(data), "\r\n\r\n") || err != nil {
				break
			}
		}
		head, _, _ := strings.Cut(string(data), "\r\n\r\n")
		heads <- head
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().String(), heads
}

// A canceled request fails even if a redirect response was kept.
func TestDo_FollowRedirectsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		cancel()
		<-r.Context().Done()
	}))
	defer ts.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.FollowRedirects = true
	options.MaxRedirects = 10
	ht, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/start", nil)
	require.NoError(t, err)
	_, err = ht.Do(req, UnsafeOptions{})
	require.ErrorIs(t, err, context.Canceled)
}

type trackingReadCloser struct {
	closed bool
}

func (*trackingReadCloser) Read([]byte) (int, error) {
	select {}
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

type trackingSwitchingProtocolsRoundTripper struct {
	body *trackingReadCloser
}

func (rt trackingSwitchingProtocolsRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return &http.Response{
		Status:     "101 Switching Protocols",
		StatusCode: http.StatusSwitchingProtocols,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Upgrade":    {"websocket"},
			"Connection": {"Upgrade"},
		},
		Body:    rt.body,
		Request: req,
	}, nil
}

func TestDoSwitchingProtocolsClosesBody(t *testing.T) {
	for _, maxBody := range []int64{0, 1024, 2 * 1024 * 1024} {
		options := DefaultOptions
		options.CdnCheck = "false"
		options.Timeout = 2 * time.Second
		options.RetryMax = 0
		options.MaxResponseBodySizeToRead = maxBody

		ht, err := New(&options)
		require.NoError(t, err)

		body := &trackingReadCloser{}
		rt := trackingSwitchingProtocolsRoundTripper{body: body}
		ht.client.HTTPClient.Transport = rt
		ht.client.HTTPClient2.Transport = rt

		req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com", nil)
		require.NoError(t, err)

		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
		require.True(t, body.closed, "101 Switching Protocols body was not closed when MaxResponseBodySizeToRead=%d", maxBody)
	}
}

func TestDoExtractCSP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "default-src 'self' https://cdn.csp.example.com")
		_, _ = w.Write([]byte(`<html><head>` +
			`<meta http-equiv="content-security-policy" content="img-src https://img.meta.example.net">` +
			`<meta http-equiv="refresh" content="0; url=https://refresh.example.io">` +
			`</head><a href="https://body.example.org">x</a></html>`))
	}))
	defer srv.Close()

	do := func(t *testing.T, options Options) *Response {
		ht, err := New(&options)
		require.Nil(t, err)
		t.Cleanup(ht.Dialer.Close)
		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
		require.Nil(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.Nil(t, err)
		return resp
	}

	t.Run("csp only", func(t *testing.T) {
		options := DefaultOptions
		options.ExtractCSP = true
		resp := do(t, options)
		require.NotNil(t, resp.CSPData)
		require.Contains(t, resp.CSPData.Domains, "example.com")
		require.Contains(t, resp.CSPData.Fqdns, "cdn.csp.example.com")
		require.Contains(t, resp.CSPData.Fqdns, "img.meta.example.net")
		require.NotContains(t, resp.CSPData.Domains, "example.io")
		require.Nil(t, resp.BodyDomains)
	})

	t.Run("efqdn extracts CSP and body domains", func(t *testing.T) {
		options := DefaultOptions
		options.ExtractFqdn = true
		resp := do(t, options)
		require.NotNil(t, resp.CSPData)
		require.Contains(t, resp.CSPData.Fqdns, "cdn.csp.example.com")
		require.NotNil(t, resp.BodyDomains)
		require.Contains(t, resp.BodyDomains.Domains, "example.org")
		require.Contains(t, resp.BodyDomains.Fqdns, "body.example.org")
	})

	t.Run("nothing extracted by default", func(t *testing.T) {
		resp := do(t, DefaultOptions)
		require.Nil(t, resp.CSPData)
		require.Nil(t, resp.BodyDomains)
	})
}

// Browsers no longer send Accept-Charset and some WAFs block it (discussion #2242).
func TestNewRequestOmitsAcceptCharset(t *testing.T) {
	h := &HTTPX{Options: &Options{DefaultUserAgent: "httpx"}}
	req, err := h.NewRequest(http.MethodGet, "https://example.com")
	require.NoError(t, err)
	require.NotContains(t, req.Header, "Accept-Charset")
	require.Equal(t, "httpx", req.Header.Get("User-Agent"))
}

func TestDoUnsafe_OnRedirectCalledPerHop(t *testing.T) {
	paths := make(chan string, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		switch r.URL.Path {
		case "/hop0":
			http.Redirect(w, r, "/hop1", http.StatusFound)
		case "/hop1":
			http.Redirect(w, r, "hop2", http.StatusTemporaryRedirect)
		default:
			_, _ = w.Write([]byte("done"))
		}
	}))
	defer ts.Close()

	var hookCalls atomic.Int32
	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.Unsafe = true
	options.FollowRedirects = true
	options.OnRedirect = func(ctx context.Context) error {
		hookCalls.Add(1)
		return nil
	}
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()

	req, err := ht.NewRequest(http.MethodGet, ts.URL+"/hop0")
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int32(2), hookCalls.Load())
	require.Equal(t, "/hop0", <-paths)
	require.Equal(t, "/hop1", <-paths)
	require.Equal(t, "/hop2", <-paths)
}

func TestDoUnsafe_OnRedirectErrorStopsRedirect(t *testing.T) {
	var nextHit atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/next", http.StatusFound)
			return
		}
		nextHit.Store(true)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.Unsafe = true
	options.FollowRedirects = true
	options.OnRedirect = func(ctx context.Context) error {
		return context.Canceled
	}
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()

	req, err := ht.NewRequest(http.MethodGet, ts.URL+"/start")
	require.NoError(t, err)
	_, err = ht.Do(req, UnsafeOptions{})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, nextHit.Load(), "redirect target should not be requested when OnRedirect fails")
}

func TestDoUnsafe_MaxRedirectsStopsHook(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer ts.Close()

	var hookCalls atomic.Int32
	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.MaxRedirects = 2
	options.Unsafe = true
	options.FollowRedirects = true
	options.OnRedirect = func(ctx context.Context) error {
		hookCalls.Add(1)
		return nil
	}
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()

	req, err := ht.NewRequest(http.MethodGet, ts.URL+"/loop")
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, int32(2), hookCalls.Load())
}

func TestDoUnsafe_RedirectsFollowConfiguredOptions(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/hop0":
			http.Redirect(w, r, "/hop1", http.StatusFound)
			return
		case "/ftp":
			http.Redirect(w, r, "ftp://"+r.Host+"/leak", http.StatusFound)
			return
		case "/ws":
			http.Redirect(w, r, "ws://"+r.Host+"/leak", http.StatusFound)
			return
		case "/wss":
			http.Redirect(w, r, "wss://"+r.Host+"/leak", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("done"))
	}))
	defer ts.Close()

	tests := []struct {
		name            string
		path            string
		followRedirects bool
		followHost      bool
		zeroMaxRedirect bool
		wantStatus      int
		wantHits        int32
	}{
		{name: "no flags", wantStatus: http.StatusFound, wantHits: 1},
		{name: "follow redirects", followRedirects: true, wantStatus: http.StatusOK, wantHits: 2},
		{name: "follow host redirects", followHost: true, wantStatus: http.StatusOK, wantHits: 2},
		{name: "zero max redirects", followRedirects: true, zeroMaxRedirect: true, wantStatus: http.StatusFound, wantHits: 1},
		{name: "follow redirects rejects ftp location", path: "/ftp", followRedirects: true, wantStatus: http.StatusFound, wantHits: 1},
		{name: "follow redirects rejects ws location", path: "/ws", followRedirects: true, wantStatus: http.StatusFound, wantHits: 1},
		{name: "follow redirects rejects wss location", path: "/wss", followRedirects: true, wantStatus: http.StatusFound, wantHits: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = "/hop0"
			}
			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 2 * time.Second
			options.RetryMax = 0
			options.Unsafe = true
			options.FollowRedirects = tc.followRedirects
			options.FollowHostRedirects = tc.followHost
			if tc.zeroMaxRedirect {
				options.MaxRedirects = 0
			}
			ht, err := New(&options)
			require.NoError(t, err)
			defer ht.Dialer.Close()

			hits.Store(0)
			req, err := ht.NewRequest(http.MethodGet, ts.URL+path)
			require.NoError(t, err)
			resp, err := ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, tc.wantStatus, resp.StatusCode)
			require.Equal(t, tc.wantHits, hits.Load())
		})
	}
}

func TestDoUnsafe_FollowHostRedirects(t *testing.T) {
	for _, tc := range []struct {
		name            string
		followRedirects bool
	}{
		{name: "FollowRedirects_false", followRedirects: false},
		{name: "FollowRedirects_true", followRedirects: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var otherHit atomic.Bool
			otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				otherHit.Store(true)
				_, _ = w.Write([]byte("other"))
			}))
			defer otherSrv.Close()
			var sameHostOtherPortHit atomic.Bool
			sameHostOtherPortSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sameHostOtherPortHit.Store(true)
				_, _ = w.Write([]byte("same-host-other-port"))
			}))
			defer sameHostOtherPortSrv.Close()

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/same":
					http.Redirect(w, r, "/done", http.StatusFound)
				case "/same-host-other-port":
					http.Redirect(w, r, sameHostOtherPortSrv.URL+"/done", http.StatusFound)
				case "/cross":
					http.Redirect(w, r, strings.Replace(otherSrv.URL, "127.0.0.1", "localhost", 1)+"/leak", http.StatusFound)
				case "/ftp":
					http.Redirect(w, r, "ftp://"+r.Host+"/leak", http.StatusFound)
				default:
					_, _ = w.Write([]byte("same-done"))
				}
			}))
			defer ts.Close()

			var hookCalls atomic.Int32
			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 2 * time.Second
			options.RetryMax = 0
			options.Unsafe = true
			options.FollowRedirects = tc.followRedirects
			options.FollowHostRedirects = true
			options.OnRedirect = func(ctx context.Context) error {
				hookCalls.Add(1)
				return nil
			}
			ht, err := New(&options)
			require.NoError(t, err)
			defer ht.Dialer.Close()
			t.Cleanup(func() {
				if ht.unsafeDialer != nil {
					ht.unsafeDialer.Close()
				}
			})

			req, err := ht.NewRequest(http.MethodGet, ts.URL+"/same")
			require.NoError(t, err)
			resp, err := ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, int32(1), hookCalls.Load())

			hookCalls.Store(0)
			req, err = ht.NewRequest(http.MethodGet, ts.URL+"/same-host-other-port")
			require.NoError(t, err)
			resp, err = ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, int32(1), hookCalls.Load())
			require.True(t, sameHostOtherPortHit.Load(), "same-hostname redirect across ports must be followed under FollowHostRedirects")

			hookCalls.Store(0)
			req, err = ht.NewRequest(http.MethodGet, ts.URL+"/cross")
			require.NoError(t, err)
			resp, err = ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			require.Equal(t, int32(0), hookCalls.Load())
			require.False(t, otherHit.Load(), "cross-origin redirect must not be followed under FollowHostRedirects")

			req, err = ht.NewRequest(http.MethodGet, ts.URL+"/ftp")
			require.NoError(t, err)
			resp, err = ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Equal(t, http.StatusFound, resp.StatusCode)
			require.Equal(t, int32(0), hookCalls.Load())
		})
	}
}

func TestDoUnsafe_ReusesPerHTTPXFastDialer(t *testing.T) {
	origFastDialer := rawhttp.DefaultOptions.FastDialer
	t.Cleanup(func() {
		rawhttp.DefaultOptions.FastDialer = origFastDialer
	})
	rawhttp.DefaultOptions.FastDialer = nil

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.Unsafe = true
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()
	t.Cleanup(func() {
		if ht.unsafeDialer != nil {
			ht.unsafeDialer.Close()
		}
	})

	require.Nil(t, ht.unsafeDialer, "unsafeDialer should initialize lazily")

	req1, err := ht.NewRequest(http.MethodGet, ts.URL+"/first")
	require.NoError(t, err)
	resp1, err := ht.Do(req1, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp1.StatusCode)

	firstDialer := ht.unsafeDialer
	require.NotNil(t, firstDialer)
	require.NotSame(t, ht.Dialer, firstDialer, "unsafeDialer must stay isolated from HTTPX.Dialer")
	require.Nil(t, rawhttp.DefaultOptions.FastDialer, "rawhttp.DefaultOptions.FastDialer must not be mutated")

	req2, err := ht.NewRequest(http.MethodGet, ts.URL+"/second")
	require.NoError(t, err)
	resp2, err := ht.Do(req2, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	require.Same(t, firstDialer, ht.unsafeDialer, "subsequent -unsafe HTTPS requests must reuse the same per-HTTPX fastdialer")
}

func TestDoUnsafe_PlainHTTPSkipsFastDialer(t *testing.T) {
	origFastDialer := rawhttp.DefaultOptions.FastDialer
	origFollow := rawhttp.DefaultOptions.FollowRedirects
	origFollowHost := rawhttp.DefaultOptions.FollowHostRedirects
	t.Cleanup(func() {
		rawhttp.DefaultOptions.FastDialer = origFastDialer
		rawhttp.DefaultOptions.FollowRedirects = origFollow
		rawhttp.DefaultOptions.FollowHostRedirects = origFollowHost
	})
	rawhttp.DefaultOptions.FastDialer = nil
	rawhttp.DefaultOptions.FollowRedirects = true
	rawhttp.DefaultOptions.FollowHostRedirects = false

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/done", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("plain-ok"))
	}))
	defer httpSrv.Close()

	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/to-http" {
			http.Redirect(w, r, httpSrv.URL+"/done", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer httpsSrv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.Unsafe = true
	options.FollowRedirects = true
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()
	t.Cleanup(func() {
		if ht.unsafeDialer != nil {
			ht.unsafeDialer.Close()
		}
	})

	req, err := ht.NewRequest(http.MethodGet, httpSrv.URL+"/start")
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "plain-ok", string(resp.Data))
	require.Nil(t, ht.unsafeDialer, "plain http:// unsafe probes must not initialize fastdialer")
	require.Nil(t, rawhttp.DefaultOptions.FastDialer)

	// Redirecting from https:// to http:// initializes unsafeDialer for the TLS hop
	// and completes the plain HTTP hop cleanly without mutating DefaultOptions.
	req2, err := ht.NewRequest(http.MethodGet, httpsSrv.URL+"/to-http")
	require.NoError(t, err)
	resp2, err := ht.Do(req2, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	require.Equal(t, "plain-ok", string(resp2.Data))
	require.NotNil(t, ht.unsafeDialer)
	require.Nil(t, rawhttp.DefaultOptions.FastDialer)
}

func TestIsHTTPSURL(t *testing.T) {
	require.True(t, isHTTPSURL("https://example.com"))
	require.True(t, isHTTPSURL("HTTPS://example.com:8443/path"))
	require.False(t, isHTTPSURL("http://example.com"))
	require.False(t, isHTTPSURL("http://https://example.com"))
	require.False(t, isHTTPSURL(""))
}

func TestSameUnsafeHost(t *testing.T) {
	require.True(t, sameUnsafeHost("http://example.com/a", "http://example.com:80/b"))
	require.True(t, sameUnsafeHost("https://EXAMPLE.COM:443/a", "https://example.com/b"))
	require.True(t, sameUnsafeHost("http://example.com/a", "https://example.com/a"))
	require.True(t, sameUnsafeHost("http://example.com:8080/a", "https://example.com:8081/a"))
	require.True(t, sameUnsafeHost("http://intranet:8080/hop", "http://intranet/next"))
	require.False(t, sameUnsafeHost("http://example.com/a", "http://other.example.com/a"))
	require.False(t, sameUnsafeHost("http://example.com/a", "ftp://example.com/x"))
	require.False(t, sameUnsafeHost("http://example.com/a", "ws://example.com/x"))
	require.False(t, sameUnsafeHost("https://example.com/a", "wss://example.com/x"))
	require.False(t, sameUnsafeHost("https://secret.com/a", "https://\u017fecret.com/b"))
	require.False(t, sameUnsafeHost("https://kelvin.com/a", "https://\u212aelvin.com/b"))
}

func TestResolveUnsafeRedirectSingleLabelHost(t *testing.T) {
	tests := []struct {
		name       string
		currentURL string
		loc        string
		want       string
	}{
		{name: "absolute path", currentURL: "http://intranet/hop", loc: "/next", want: "http://intranet:80/next"},
		{name: "relative path", currentURL: "http://intranet/hop", loc: "next", want: "http://intranet:80/next"},
		{name: "protocol relative", currentURL: "http://intranet/hop", loc: "//intranet/next", want: "http://intranet:80/next"},
		{name: "https protocol relative", currentURL: "https://intranet/hop", loc: "//intranet/next", want: "https://intranet:443/next"},
		{name: "absolute http", currentURL: "http://intranet:8080/hop", loc: "http://intranet/next", want: "http://intranet:80/next"},
		{name: "absolute https", currentURL: "http://intranet:8080/hop", loc: "https://intranet/next", want: "https://intranet:443/next"},
		{name: "absolute_ipv6", currentURL: "http://[::1]:8080/hop", loc: "http://[::1]/next", want: "http://[::1]:80/next"},
		{name: "protocol_relative_ipv6", currentURL: "http://[::1]:8080/hop", loc: "//[::1]/next", want: "http://[::1]:80/next"},
		{name: "absolute path ipv6", currentURL: "http://[::1]/hop", loc: "/next", want: "http://[::1]:80/next"},
		{name: "absolute ipv6 explicit port", currentURL: "http://[::1]/hop", loc: "http://[::1]:8080/next", want: "http://[::1]:8080/next"},
		{name: "absolute explicit port", currentURL: "http://intranet/hop", loc: "http://intranet:8080/next", want: "http://intranet:8080/next"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveUnsafeRedirect(tc.currentURL, tc.loc)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
