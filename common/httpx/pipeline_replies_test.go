package httpx

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A server that supports pipelining answers every queued request, and its
// replies commonly arrive in one read. Replies end with CRLF CRLF, so the
// probe must count status lines, not "\n\n" separated chunks.
func TestSupportPipelineCountsCoalescedCRLFReplies(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 4096)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte(strings.Repeat("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 10)))
		_, _ = io.Copy(io.Discard, c)
	}()

	h := &HTTPX{}
	if !h.SupportPipeline("http", "GET", ln.Addr().String(), 0) {
		t.Fatal("server that answered all 10 pipelined requests in one read was reported as not supporting pipelining")
	}
}
