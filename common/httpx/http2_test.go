package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newH2CProbeClient(t *testing.T) *HTTPX {
	t.Helper()
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = time.Second

	ht, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(ht.Dialer.Close)
	return ht
}

func TestSupportHTTP2ReturnsWhileServerHoldsH2CConnection(t *testing.T) {
	probeClosed := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n")
		if _, err := io.Copy(io.Discard, conn); err == nil {
			close(probeClosed)
		}
	}))
	defer server.Close()
	ht := newH2CProbeClient(t)

	supported := make(chan bool, 1)
	go func() { supported <- ht.SupportHTTP2(HTTP, http.MethodGet, server.URL) }()

	select {
	case got := <-supported:
		require.True(t, got)
	case <-time.After(3 * time.Second):
		t.Fatal("SupportHTTP2 waits for the server to close the upgraded connection")
	}
	select {
	case <-probeClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("SupportHTTP2 left the upgraded connection open")
	}
}

func TestSupportHTTP2IsFalseWhenServerIgnoresH2CUpgrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	ht := newH2CProbeClient(t)

	require.False(t, ht.SupportHTTP2(HTTP, http.MethodGet, server.URL))
}
