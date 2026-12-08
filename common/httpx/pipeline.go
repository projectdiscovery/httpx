package httpx

import (
	"crypto/tls"
	"fmt"
	"net"
	"regexp"
	"time"
)

// SupportPipeline checks if the target host supports HTTP1.1 pipelining by sending x probes
// and reading back responses expecting at least 2 with HTTP/1.1 or HTTP/1.0
const pipelineMinReplies = 2

// pipelineMaxBytes caps what the probe reads, so a server that keeps sending
// without ever completing a reply cannot hold it.
const pipelineMaxBytes = 64 * 1024

// pipelineStatusLine matches the start of an HTTP status line at the start of
// a line. Replies end in CRLF CRLF, so they are counted by status line rather
// than by splitting on a blank line.
var pipelineStatusLine = regexp.MustCompile(`(?mi)^HTTP/1\.[01] \d{3}`)

// insecureProbeTLSConfig matches the TLS configuration of the probing clients
// in httpx.go: the pipeline probe sends dummy requests to arbitrary TLS
// services to elicit replies, so it never authenticates the peer.
var insecureProbeTLSConfig = &tls.Config{InsecureSkipVerify: true}

func countStatusLines(data []byte) int {
	return len(pipelineStatusLine.FindAll(data, -1))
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
	conn, err := pipelineDial(protocol, addr, timeout)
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
		gotReplies = countStatusLines(data)
		if err != nil {
			break
		}
	}

	// expect at least 2 replies
	return gotReplies >= pipelineMinReplies
}

func pipelineDial(protocol, addr string, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	// http
	if protocol == "http" {
		return dialer.Dial("tcp", addr)
	}

	// https
	return tls.DialWithDialer(dialer, "tcp", addr, insecureProbeTLSConfig)
}
