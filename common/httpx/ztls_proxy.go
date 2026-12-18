package httpx

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"golang.org/x/net/proxy"
)

// Close closes the shared dialer and any cached proxy dialers created for ZTLSGrab.
func (h *HTTPX) Close() {
	if h.Dialer != nil {
		h.Dialer.Close()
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

	var pd proxy.Dialer
	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h":
		pd, err = proxy.FromURL(proxyURL, proxy.Direct)
		if err != nil {
			return nil, err
		}
	case "http", "https":
		pd = &httpConnectDialer{proxyURL: proxyURL, tlsConfig: h.proxyTLSConfig()}
	case "":
		if proxyURL.Host == "" {
			return nil, fmt.Errorf("unsupported proxy scheme %q", proxyURL.Scheme)
		}
		pd = &httpConnectDialer{proxyURL: proxyURL, tlsConfig: h.proxyTLSConfig()}
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", proxyURL.Scheme)
	}

	opts := newFastdialerOptions(h.Options)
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

// proxyForTLSGrab returns the proxy that the HTTP transport uses for the
// request of r, or nil when the request goes directly to the target.
func (h *HTTPX) proxyForTLSGrab(r *http.Response) (*url.URL, error) {
	if r.Request == nil || r.Request.URL == nil {
		return nil, nil
	}
	// A host pinned to an ip is never reached through a proxy.
	if pinnedIP(r.Request) != "" {
		return nil, nil
	}
	proxyStr := h.Options.Proxy
	if proxyStr == "" {
		proxyStr = h.Options.HTTPProxy
	}
	if proxyStr == "" {
		proxyStr = h.Options.SocksProxy
	}
	if proxyStr != "" {
		return url.Parse(proxyStr)
	}
	return http.ProxyFromEnvironment(r.Request)
}

// httpConnectDialer dials targets through an HTTP or HTTPS proxy with CONNECT.
type httpConnectDialer struct {
	proxyURL  *url.URL
	tlsConfig *tls.Config
}

func (d *httpConnectDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *httpConnectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	proxyAddress := d.proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddress); err != nil {
		port := "80"
		if strings.EqualFold(d.proxyURL.Scheme, "https") {
			port = "443"
		}
		proxyAddress = net.JoinHostPort(d.proxyURL.Hostname(), port)
	}

	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", proxyAddress)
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

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if d.proxyURL.User != nil {
		password, _ := d.proxyURL.User.Password()
		auth := d.proxyURL.User.Username() + ":" + password
		connectReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
	}
	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed: %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn keeps bytes that were read past the CONNECT response.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}
