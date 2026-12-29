package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// SupportPipeline checks if the target host supports HTTP1.1 pipelining by sending x probes
// and reading back responses expecting at least 2 with HTTP/1.1 or HTTP/1.0
const pipelineMinReplies = 2

// ProbeOption customises a probe that sends requests of its own.
type ProbeOption func(*pipelineOptions)

type pipelineOptions struct {
	beforeSend func()
}

// WithBeforeSend runs fn before each request the probe writes. A caller that
// accounts for every request passes its admission check here, so the probe's
// ten pipelined requests are admitted one by one rather than all at once.
func WithBeforeSend(fn func()) ProbeOption {
	return func(o *pipelineOptions) {
		if fn != nil {
			o.beforeSend = fn
		}
	}
}

// pipelineMaxBytes caps what the probe reads, so a server that keeps sending
// without ever completing a reply cannot hold it.
const pipelineMaxBytes = 64 * 1024

// insecureProbeTLSConfig matches the TLS configuration of the probing clients
// in httpx.go: the pipeline probe sends dummy requests to arbitrary TLS
// services to elicit replies, so it never authenticates the peer.
var insecureProbeTLSConfig = &tls.Config{InsecureSkipVerify: true}

// countFramedResponses counts framed HTTP responses in data so status lines
// embedded inside a response body are not mistaken for pipelined replies.
func countFramedResponses(data []byte, method string) int {
	reader := bufio.NewReader(bytes.NewReader(data))
	req := &http.Request{Method: method}
	count := 0
	for count < pipelineMinReplies {
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			break
		}
		count++
		if count >= pipelineMinReplies {
			_ = resp.Body.Close()
			break
		}
		_, copyErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if copyErr != nil {
			break
		}
	}
	return count
}

func (h *HTTPX) SupportPipeline(protocol, method, host string, port int, opts ...ProbeOption) bool {
	config := &pipelineOptions{}
	for _, opt := range opts {
		opt(config)
	}
	// The connection is held while each request waits for its slot, so a server
	// with a short idle timeout can close it between two writes. One reconnect
	// keeps that from being read as a server that cannot pipeline; the replayed
	// requests take their slots like any other request.
	supported, connected, err := h.pipelineAttempt(protocol, method, host, port, config)
	// A dial that never connected sent nothing, so a second attempt would only
	// repeat the same failure with its own slots and its own timeout.
	if err == nil || !connected {
		return supported
	}
	supported, _, _ = h.pipelineAttempt(protocol, method, host, port, config)
	return supported
}

// pipelineAttempt sends the pipelined requests over one connection. A
// transport failure is returned as an error, so the caller can tell a
// connection that died from a server that answered without pipelining, and
// connected reports whether the attempt got a connection at all.
func (h *HTTPX) pipelineAttempt(protocol, method, host string, port int, config *pipelineOptions) (bool, bool, error) {
	protocol = strings.ToLower(protocol)
	addr := host
	if port == 0 {
		port = 80
		if protocol == "https" {
			port = 443
		}
	}
	if _, _, err := net.SplitHostPort(host); err != nil && port > 0 {
		addr = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
	}
	// dummy method while awaiting for full rawhttp implementation
	timeout := 10 * time.Second
	if h.Options != nil && h.Options.Timeout > 0 {
		timeout = h.Options.Timeout
	}
	// the connection is a network attempt of its own, before any request is sent
	if config.beforeSend != nil {
		config.beforeSend()
	}
	conn, dialInfo, err := h.pipelineDial(protocol, addr, timeout, config.beforeSend)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = conn.Close() }()
	requestTarget := "/"
	if dialInfo.forwardProxy {
		requestTarget = protocol + "://" + addr + "/"
	}
	var proxyHeader string
	if dialInfo.forwardProxy {
		if auth := proxyAuthorization(dialInfo.proxyURL); auth != "" {
			proxyHeader = "Proxy-Authorization: " + auth + "\n"
		}
	}
	dummyReq := fmt.Sprintf("%s %s HTTP/1.1\nHost: %s\n%s\n", method, requestTarget, addr, proxyHeader)
	// send some probes
	nprobes := 10
	for i := 0; i < nprobes; i++ {
		if config.beforeSend != nil {
			config.beforeSend()
		}
		// the deadline covers this write, not the wait for its slot
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return false, true, err
		}
		if _, err = conn.Write([]byte(dummyReq)); err != nil {
			return false, true, err
		}
	}
	gotReplies := 0
	var data []byte
	reply := make([]byte, 4096)
	// one overall deadline: a server that trickles bytes keeps every single
	// read inside its own 1s deadline
	deadline := time.Now().Add(timeout)
	for gotReplies < pipelineMinReplies && len(data) < pipelineMaxBytes {
		readBy := time.Now().Add(1 * time.Second)
		if readBy.After(deadline) {
			readBy = deadline
		}
		if !time.Now().Before(readBy) {
			break
		}
		if err := conn.SetReadDeadline(readBy); err != nil {
			return false, true, err
		}
		n, err := conn.Read(reply)
		// Only the bytes of this read are new, the rest of the buffer is stale.
		data = append(data, reply[:n]...)
		gotReplies = countFramedResponses(data, method)
		if err != nil {
			break
		}
	}

	// expect at least 2 replies
	return gotReplies >= pipelineMinReplies, true, nil
}

// pipelineDialInfo records how the pipeline probe reached the target through
// a proxy, so the probe request line matches the route.
type pipelineDialInfo struct {
	forwardProxy bool
	proxyURL     *url.URL
}

func (h *HTTPX) pipelineDial(protocol, addr string, timeout time.Duration, beforeSend func()) (net.Conn, pipelineDialInfo, error) {
	var info pipelineDialInfo
	protocol = strings.ToLower(protocol)
	if protocol != "http" && protocol != "https" {
		return nil, info, fmt.Errorf("unsupported protocol %q", protocol)
	}
	if !schemeAllowed(h.NetworkPolicy, protocol+"://"+addr) {
		return nil, info, fmt.Errorf("network policy denies the scheme of %s", protocol+"://"+addr)
	}
	var targetHost string
	if h.NetworkPolicy != nil {
		var portStr string
		var splitErr error
		targetHost, portStr, splitErr = net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, info, splitErr
		}
		targetPort, portErr := strconv.Atoi(portStr)
		if portErr != nil || targetPort < 1 || targetPort > 65535 {
			return nil, info, fmt.Errorf("invalid port %q", portStr)
		}
		if !h.NetworkPolicy.Validate(targetHost) || !h.NetworkPolicy.ValidatePort(targetPort) {
			return nil, info, fmt.Errorf("network policy denies %s", addr)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	probeReq := &http.Request{URL: &url.URL{Scheme: protocol, Host: addr}}
	var proxyURL *url.URL
	var err error
	// Unsafe requests bypass the proxy in doUnsafeWithOptions, so the probe
	// follows the same direct route instead of dropping pipeline detection.
	if h.Options == nil || !h.Options.Unsafe {
		proxyURL, err = h.proxyForRequest(probeReq)
		if err != nil {
			return nil, info, err
		}
	}

	var conn net.Conn
	switch {
	case proxyURL != nil:
		if h.hasNetworkPolicyAddressFilters() {
			if err := h.validateResolvedTarget(targetHost); err != nil {
				return nil, info, err
			}
		}
		info.proxyURL = proxyURL
		var pd proxy.Dialer
		pd, err = h.newProxyDialer(proxyURL)
		if err != nil {
			return nil, info, err
		}
		if hd, ok := pd.(*httpConnectDialer); ok {
			conn, err = hd.DialContext(ctx, "tcp", addr)
			if err != nil && protocol == "http" && isCONNECTRejected(err) {
				// Forward-only proxies reject CONNECT on plain HTTP ports.
				// Fall back to an absolute-form request through the proxy, which
				// is another connection attempt and takes its own slot.
				if beforeSend != nil {
					beforeSend()
				}
				conn, err = hd.dialProxy(ctx)
				if err == nil {
					_ = conn.SetDeadline(time.Time{})
					info.forwardProxy = true
				}
			}
		} else if cd, ok := pd.(proxy.ContextDialer); ok {
			conn, err = cd.DialContext(ctx, "tcp", addr)
		} else {
			conn, err = pd.Dial("tcp", addr)
		}
	case h.Dialer != nil:
		conn, err = h.Dialer.Dial(ctx, "tcp", addr)
	case NetworkPolicyHasFilters(h.NetworkPolicy):
		dialer := h.getUnsafeDialer()
		if dialer == nil {
			return nil, info, fmt.Errorf("could not create network policy dialer")
		}
		conn, err = dialer.Dial(ctx, "tcp", addr)
	default:
		dialer := &net.Dialer{Timeout: timeout}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, info, err
	}

	if protocol == "http" {
		return conn, info, nil
	}

	tlsCfg := insecureProbeTLSConfig.Clone()
	if h.Options != nil {
		tlsCfg.Certificates = h.Options.ClientCertificates
	}
	if h.Options != nil && h.Options.SniName != "" {
		tlsCfg.ServerName = h.Options.SniName
	} else if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil && net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, info, err
	}
	return tlsConn, info, nil
}

// isCONNECTRejected reports whether err is a proxy status saying the CONNECT
// method or port is not allowed, so an absolute-form request may still work.
func isCONNECTRejected(err error) bool {
	var connectErr *proxyConnectError
	if !errors.As(err, &connectErr) {
		return false
	}
	switch connectErr.statusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return true
	}
	return false
}

// hasNetworkPolicyAddressFilters reports whether the network policy has any
// address or CIDR rule. Hostname regex rules are checked by Validate.
func (h *HTTPX) hasNetworkPolicyAddressFilters() bool {
	if h.NetworkPolicy == nil || h.NetworkPolicy.Options == nil {
		return false
	}
	options := h.NetworkPolicy.Options
	for _, list := range [][]string{options.DenyList, options.AllowList} {
		for _, entry := range list {
			if _, err := netip.ParsePrefix(entry); err == nil {
				return true
			}
			if _, err := netip.ParseAddr(entry); err == nil {
				return true
			}
		}
	}
	return false
}

// validateResolvedTarget checks the addresses the target hostname resolves to
// against the address rules of the network policy. A proxy resolves the
// hostname itself, so the policy has to check the resolved addresses before
// dialing it.
func (h *HTTPX) validateResolvedTarget(host string) error {
	if host == "" {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	dialer := h.Dialer
	if dialer == nil {
		dialer = h.getUnsafeDialer()
	}
	if dialer == nil {
		return fmt.Errorf("could not create network policy dialer")
	}
	data, err := dialer.GetDNSData(host)
	if err != nil {
		return err
	}
	ips := append(append([]string{}, data.A...), data.AAAA...)
	if len(ips) == 0 {
		return fmt.Errorf("no addresses found for %s", host)
	}
	for _, ip := range ips {
		if !h.NetworkPolicy.ValidateAddress(ip) {
			return fmt.Errorf("network policy denies %s (%s)", host, ip)
		}
	}
	return nil
}
