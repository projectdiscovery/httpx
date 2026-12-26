package httpx

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDoEarlyResponseNoDataRace reproduces the race between httputil.DumpRequest
// mutating req.Body in place and net/http's transport writeLoop reading req.Body
// when a server sends its response before finishing reading the request.
func TestDoEarlyResponseNoDataRace(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				// Answer immediately before reading the request so net/http's
				// writeLoop can still be sending req.Body when Do() returns.
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
				buf := make([]byte, 4096)
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				for {
					if _, err := c.Read(buf); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	opts := DefaultOptions
	opts.Timeout = 5 * time.Second
	client, err := New(&opts)
	require.NoError(t, err)

	payload := strings.Repeat("x", 64*1024)
	url := fmt.Sprintf("http://%s/", ln.Addr().String())
	for range 30 {
		req, err := client.NewRequest(http.MethodPost, url)
		require.NoError(t, err)
		req.ContentLength = int64(len(payload))
		req.Body = StringBody(payload)

		resp, err := client.Do(req, UnsafeOptions{})
		if err != nil {
			continue
		}
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.NotEmpty(t, resp.Chain)
	}

	_ = ln.Close()
	<-done
}
