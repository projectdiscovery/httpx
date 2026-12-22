package httpx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// SupportPipeline checks if the target host supports HTTP1.1 pipelining by sending x probes
// and reading back responses expecting at least 2 with HTTP/1.1 or HTTP/1.0
const pipelineMinReplies = 2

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

func (h *HTTPX) SupportPipeline(protocol, method, host string, port int) bool {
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
	dummyReq := fmt.Sprintf("%s / HTTP/1.1\nHost: %s\n\n", method, addr)
	timeout := 10 * time.Second
	if h.Options != nil && h.Options.Timeout > 0 {
		timeout = h.Options.Timeout
	}
	conn, err := h.pipelineDial(protocol, addr, timeout)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	// send some probes
	nprobes := 10
	for i := 0; i < nprobes; i++ {
		if _, err = conn.Write([]byte(dummyReq)); err != nil {
			return false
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
			return false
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
	return gotReplies >= pipelineMinReplies
}

func (h *HTTPX) pipelineDial(protocol, addr string, timeout time.Duration) (net.Conn, error) {
	protocol = strings.ToLower(protocol)
	if protocol != "http" && protocol != "https" {
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
	if !schemeAllowed(h.NetworkPolicy, protocol+"://"+addr) {
		return nil, fmt.Errorf("network policy denies the scheme of %s", protocol+"://"+addr)
	}
	if h.NetworkPolicy != nil {
		targetHost, portStr, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, splitErr
		}
		targetPort, portErr := strconv.Atoi(portStr)
		if portErr != nil || targetPort < 1 || targetPort > 65535 {
			return nil, fmt.Errorf("invalid port %q", portStr)
		}
		if !h.NetworkPolicy.Validate(targetHost) || !h.NetworkPolicy.ValidatePort(targetPort) {
			return nil, fmt.Errorf("network policy denies %s", addr)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	probeReq := &http.Request{URL: &url.URL{Scheme: protocol, Host: addr}}
	proxyURL, err := h.proxyForRequest(probeReq)
	if err != nil {
		return nil, err
	}

	var conn net.Conn
	switch {
	case proxyURL != nil:
		var pd proxy.Dialer
		pd, err = h.newProxyDialer(proxyURL)
		if err != nil {
			return nil, err
		}
		if cd, ok := pd.(proxy.ContextDialer); ok {
			conn, err = cd.DialContext(ctx, "tcp", addr)
		} else {
			conn, err = pd.Dial("tcp", addr)
		}
	case h.Dialer != nil:
		conn, err = h.Dialer.Dial(ctx, "tcp", addr)
	case NetworkPolicyHasFilters(h.NetworkPolicy):
		dialer := h.getUnsafeDialer()
		if dialer == nil {
			return nil, fmt.Errorf("could not create network policy dialer")
		}
		conn, err = dialer.Dial(ctx, "tcp", addr)
	default:
		dialer := &net.Dialer{Timeout: timeout}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, err
	}

	if protocol == "http" {
		return conn, nil
	}

	tlsCfg := insecureProbeTLSConfig.Clone()
	if h.Options != nil && h.Options.SniName != "" {
		tlsCfg.ServerName = h.Options.SniName
	} else if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil && net.ParseIP(host) == nil {
		tlsCfg.ServerName = host
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}
