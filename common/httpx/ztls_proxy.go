package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"golang.org/x/net/proxy"
)

const defaultMaxConnectHeaderBytes = 10 << 20

type funcDialer struct {
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func (d funcDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d funcDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dial(ctx, network, address)
}

// Close closes the shared dialer and any cached proxy dialers created for ZTLSGrab.
func (h *HTTPX) Close() {
	if h.Dialer != nil {
		h.Dialer.Close()
	}
	if h.unsafeDialer != nil {
		h.unsafeDialer.Close()
	}
	h.ztlsProxyMu.Lock()
	dialers := h.ztlsProxyDialers
	h.ztlsProxyDialers = nil
	h.ztlsProxyMu.Unlock()
	for _, d := range dialers {
		if d != nil {
			d.Close()
		}
	}
}

// ztlsGrabDialer returns the dialer ZTLSGrab should use for r. When a proxy
// applies to the request, it returns a dialer that reaches the target through
// that proxy, so the TLS grab takes the same route as the request itself.
// Otherwise it returns the shared dialer.
func (h *HTTPX) ztlsGrabDialer(r *http.Response) (*fastdialer.Dialer, error) {
	proxyURL, err := h.proxyForTLSGrab(r)
	if err != nil || proxyURL == nil {
		return h.Dialer, err
	}

	key := proxyURL.String()
	h.ztlsProxyMu.Lock()
	defer h.ztlsProxyMu.Unlock()
	if d, ok := h.ztlsProxyDialers[key]; ok {
		return d, nil
	}

	pd, err := h.newProxyDialer(proxyURL)
	if err != nil {
		return nil, err
	}

	opts := newFastdialerOptions(h.Options)
	opts.WithDialerHistory = false
	opts.ProxyDialer = &pd
	d, err := fastdialer.NewDialer(opts)
	if err != nil {
		return nil, err
	}
	if h.ztlsProxyDialers == nil {
		h.ztlsProxyDialers = map[string]*fastdialer.Dialer{}
	}
	h.ztlsProxyDialers[key] = d
	return d, nil
}

// proxyTLSConfig clones the HTTP transport's base TLS config for HTTPS proxy
// handshakes, falling back to the package's shared probing TLS config.
func (h *HTTPX) proxyTLSConfig() *tls.Config {
	if h.client != nil && h.client.HTTPClient != nil {
		if tr, ok := h.client.HTTPClient.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			cfg := tr.TLSClientConfig.Clone()
			cfg.ServerName = ""
			cfg.NextProtos = nil
			return cfg
		}
	}
	return insecureProbeTLSConfig.Clone()
}

// newProxyDialer builds a proxy dialer for proxyURL, routing the connection
// to the proxy itself through h.Dialer when available.
func (h *HTTPX) newProxyDialer(proxyURL *url.URL) (proxy.Dialer, error) {
	if proxyURL == nil || proxyURL.Hostname() == "" {
		return nil, fmt.Errorf("proxy URL is missing host")
	}
	var forward proxy.Dialer = proxy.Direct
	var proxyDial func(ctx context.Context, network, address string) (net.Conn, error)
	dialer := h.Dialer
	if dialer == nil && NetworkPolicyHasFilters(h.NetworkPolicy) {
		dialer = h.getUnsafeDialer()
		if dialer == nil {
			return nil, fmt.Errorf("could not create network policy dialer")
		}
	}
	if dialer != nil {
		proxyDial = dialer.Dial
		forward = funcDialer{dial: dialer.Dial}
	}

	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h":
		return proxy.FromURL(proxyURL, forward)
	case "http", "https", "":
		return &httpConnectDialer{proxyURL: proxyURL, tlsConfig: h.proxyTLSConfig(), dialContext: proxyDial}, nil
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", proxyURL.Scheme)
	}
}

// proxyForTLSGrab returns the proxy that the HTTP transport uses for the
// request of r, or nil when the request goes directly to the target.
func (h *HTTPX) proxyForTLSGrab(r *http.Response) (*url.URL, error) {
	if r == nil {
		return nil, nil
	}
	return h.proxyForRequest(r.Request)
}

// proxyForRequest returns the configured or environment proxy for req, or nil
// when the request goes directly to the target.
func (h *HTTPX) proxyForRequest(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	var proxyURL *url.URL
	var err error
	if h.Options != nil {
		proxyStr := h.Options.Proxy
		if proxyStr == "" {
			proxyStr = h.Options.HTTPProxy
		}
		if proxyStr == "" {
			proxyStr = h.Options.SocksProxy
		}
		if proxyStr != "" {
			proxyURL, err = url.Parse(proxyStr)
		}
	}
	if proxyURL == nil && err == nil {
		proxyURL, err = http.ProxyFromEnvironment(req)
	}
	if err != nil {
		return nil, err
	}
	// A host pinned to an ip cannot be reached through a proxy.
	if proxyURL != nil && pinnedIP(req) != "" {
		return nil, ErrPinnedThroughProxy
	}
	return proxyURL, nil
}

// httpConnectDialer dials targets through an HTTP or HTTPS proxy with CONNECT.
type httpConnectDialer struct {
	proxyURL       *url.URL
	tlsConfig      *tls.Config
	dialContext    func(ctx context.Context, network, address string) (net.Conn, error)
	maxHeaderBytes int64
}

// proxyConnectError reports a non-200 CONNECT response from the proxy.
type proxyConnectError struct {
	statusCode int
	status     string
}

func (e *proxyConnectError) Error() string {
	return "proxy CONNECT failed: " + e.status
}

// proxyAuthorization returns the Proxy-Authorization header value for
// proxyURL, or "" when the proxy URL carries no credentials.
func proxyAuthorization(proxyURL *url.URL) string {
	if proxyURL == nil || proxyURL.User == nil {
		return ""
	}
	password, _ := proxyURL.User.Password()
	auth := proxyURL.User.Username() + ":" + password
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(auth))
}

func (d *httpConnectDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *httpConnectDialer) dialProxy(ctx context.Context) (net.Conn, error) {
	proxyAddress := d.proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddress); err != nil {
		port := "80"
		if strings.EqualFold(d.proxyURL.Scheme, "https") {
			port = "443"
		}
		proxyAddress = net.JoinHostPort(d.proxyURL.Hostname(), port)
	}

	dial := d.dialContext
	if dial == nil {
		var nd net.Dialer
		dial = nd.DialContext
	}
	conn, err := dial(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if strings.EqualFold(d.proxyURL.Scheme, "https") {
		var tlsCfg *tls.Config
		if d.tlsConfig != nil {
			tlsCfg = d.tlsConfig.Clone()
		} else {
			tlsCfg = insecureProbeTLSConfig.Clone()
		}
		tlsCfg.ServerName = d.proxyURL.Hostname()
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	return conn, nil
}

func (d *httpConnectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.dialProxy(ctx)
	if err != nil {
		return nil, err
	}

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if auth := proxyAuthorization(d.proxyURL); auth != "" {
		connectReq.Header.Set("Proxy-Authorization", auth)
	}
	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	maxHeaderBytes := d.maxHeaderBytes
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = defaultMaxConnectHeaderBytes
	}
	br := bufio.NewReader(&io.LimitedReader{R: conn, N: maxHeaderBytes})
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	// A CONNECT response has no body to drain. Closing the body can wait for
	// tunnel bytes or consume bytes already read after the headers.
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, &proxyConnectError{statusCode: resp.StatusCode, status: resp.Status}
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		peeked, _ := br.Peek(br.Buffered())
		buf := append([]byte(nil), peeked...)
		return &bufferedConn{Conn: conn, r: io.MultiReader(bytes.NewReader(buf), conn)}, nil
	}
	return conn, nil
}

// bufferedConn keeps bytes that were read past the CONNECT response.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
