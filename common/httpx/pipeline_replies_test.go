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

// A server that trickles bytes forever must not hold the probe past its
// timeout, however often a read succeeds.
func TestSupportPipelineTrickleHonorsTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		go func() { _, _ = io.Copy(io.Discard, c) }()
		for {
			select {
			case <-stop:
				return
			case <-time.After(300 * time.Millisecond):
				if _, err := c.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()

	h := &HTTPX{Options: &Options{Timeout: 2 * time.Second}}
	done := make(chan bool, 1)
	start := time.Now()
	go func() { done <- h.SupportPipeline("http", "GET", ln.Addr().String(), 0) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("trickled garbage reported as pipelining support")
		}
		if d := time.Since(start); d > 4*time.Second {
			t.Fatalf("probe took %v with a 2s timeout", d)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("probe still running 8s in with a 2s timeout")
	}
}
