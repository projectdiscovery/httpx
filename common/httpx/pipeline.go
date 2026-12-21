package httpx

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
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
	addr := host
	if port == 0 {
		port = 80
		if protocol == "https" {
			port = 443
		}
	}
	if _, _, err := net.SplitHostPort(host); err != nil && port > 0 {
		addr = fmt.Sprintf("%s:%d", host, port)
	}
	// dummy method while awaiting for full rawhttp implementation
	dummyReq := fmt.Sprintf("%s / HTTP/1.1\nHost: %s\n\n", method, addr)
	timeout := 10 * time.Second
	if h.Options != nil && h.Options.Timeout > 0 {
		timeout = h.Options.Timeout
	}
	var certs []tls.Certificate
	if h.Options != nil {
		certs = h.Options.ClientCertificates
	}
	conn, err := pipelineDial(protocol, addr, timeout, certs)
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

func pipelineDial(protocol, addr string, timeout time.Duration, certs []tls.Certificate) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	// http
	if protocol == "http" {
		return dialer.Dial("tcp", addr)
	}

	// https
	tlsConfig := insecureProbeTLSConfig.Clone()
	tlsConfig.Certificates = certs
	return tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
}
