package httpx

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func newHTTP2ProbeClient(t *testing.T) *HTTPX {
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

func TestSupportHTTP2ReturnsWhileServerHoldsUpgradedConnection(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		start    func(*httptest.Server)
		want     bool
	}{
		{HTTP, (*httptest.Server).Start, true},
		// a 101 over HTTP/1.1 does not make the target HTTP/2
		{HTTPS, (*httptest.Server).StartTLS, false},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			probeClosed := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
			// Empty, not nil: httptest would default to http/1.1, which the h2-only
			// https probe cannot negotiate.
			server.TLS = &tls.Config{NextProtos: []string{}}
			tc.start(server)
			defer server.Close()
			ht := newHTTP2ProbeClient(t)

			supported := make(chan bool, 1)
			go func() { supported <- ht.SupportHTTP2(tc.protocol, http.MethodGet, server.URL) }()

			select {
			case got := <-supported:
				require.Equal(t, tc.want, got)
			case <-time.After(3 * time.Second):
				t.Fatal("SupportHTTP2 waits for the server to close the upgraded connection")
			}
			select {
			case <-probeClosed:
			case <-time.After(3 * time.Second):
				t.Fatal("SupportHTTP2 left the upgraded connection open")
			}
		})
	}
}

func TestSupportHTTP2IsTrueWhenHTTP2BodyNeverEnds(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	ht := newHTTP2ProbeClient(t)

	require.True(t, ht.SupportHTTP2(HTTPS, http.MethodGet, server.URL))
}

func TestSupportHTTP2IsFalseWhenServerIgnoresH2CUpgrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	ht := newHTTP2ProbeClient(t)

	require.False(t, ht.SupportHTTP2(HTTP, http.MethodGet, server.URL))
}
