package jarm

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/stretchr/testify/require"
)

func TestParseTargetRejectsInvalidEmptyAndHTTP(t *testing.T) {
	for _, input := range []string{
		"",
		"https://example.com/%ZZ",
		"https:///path",
		"example.com",
		"http://example.com",
		"HTTP://example.com:80",
		"https://example.com:0",
		"https://example.com:99999",
	} {
		t.Run(input, func(t *testing.T) {
			_, ok := parseTarget(input)
			require.False(t, ok, "expected parseTarget(%q) to reject input", input)
		})
	}

	got, ok := parseTarget("https://example.com")
	require.True(t, ok)
	require.Equal(t, target{Host: "example.com", Port: 443}, got)

	got, ok = parseTarget("https://[::1]:8443/path")
	require.True(t, ok)
	require.Equal(t, target{Host: "::1", Port: 8443}, got)
}

func TestJarmSkipsUppercaseHTTPScheme(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	var accepted atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()

	fd, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer fd.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	require.Empty(t, Jarm(fd, fmt.Sprintf("HTTP://127.0.0.1:%d", port), 1))
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, accepted.Load(), "Jarm must not dial uppercase HTTP:// targets")
}
