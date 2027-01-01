package httpx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func newTestClientCertWithCN(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func newTestClientCert(t *testing.T) tls.Certificate {
	return newTestClientCertWithCN(t, "httpx-client")
}

// newMTLSServer answers only clients that present a certificate.
func newMTLSServer(t *testing.T, http2 bool, nextProtos ...string) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	server.EnableHTTP2 = http2
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, NextProtos: nextProtos}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestClientCertificate(t *testing.T) {
	http1Server := newMTLSServer(t, false)
	http2Server := newMTLSServer(t, true)
	alpnServer := newMTLSServer(t, false, "dot")
	cert := newTestClientCert(t)

	tests := []struct {
		name   string
		server *httptest.Server
		set    func(*Options)
	}{
		{name: "default", server: http1Server, set: func(*Options) {}},
		{name: "default rejected alpn", server: alpnServer, set: func(*Options) {}},
		{name: "unsafe", server: http1Server, set: func(o *Options) { o.Unsafe = true }},
		{name: "unsafe rejected alpn", server: alpnServer, set: func(o *Options) { o.Unsafe = true }},
		{name: "http2 fallback", server: http2Server, set: func(*Options) {}},
		{name: "explicit alpn", server: http1Server, set: func(o *Options) { o.Protocol = HTTP11 }},
		{name: "ztls", server: http1Server, set: func(o *Options) { o.ZTLS = true }},
		{name: "ztls with explicit alpn", server: http1Server, set: func(o *Options) { o.ZTLS = true; o.Protocol = HTTP11 }},
		// -tls-impersonate can't reach servers that offer h2 at all, with or without mTLS
		{name: "tls impersonate", server: http1Server, set: func(o *Options) { o.TlsImpersonate = "chrome" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			do := func(certs []tls.Certificate) (*Response, error) {
				options := DefaultOptions
				options.Timeout = 5 * time.Second
				options.RetryMax = 0
				options.ClientCertificates = certs
				test.set(&options)
				ht, err := New(&options)
				require.NoError(t, err)
				req, err := retryablehttp.NewRequest(http.MethodGet, test.server.URL, nil)
				require.NoError(t, err)
				return ht.Do(req, UnsafeOptions{})
			}

			_, err := do(nil)
			require.Error(t, err, "the server should refuse a client without a certificate")

			resp, err := do([]tls.Certificate{cert})
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.Equal(t, "httpx-client", string(resp.RawData))
		})
	}

	t.Run("unsafe proxy rejected alpn", func(t *testing.T) {
		var connects int32
		proxyURL := startConnectProxy(t, &connects)
		do := func(certs []tls.Certificate) (*Response, error) {
			options := DefaultOptions
			options.Timeout = 5 * time.Second
			options.RetryMax = 0
			options.Unsafe = true
			options.Proxy = proxyURL
			options.ClientCertificates = certs
			ht, err := New(&options)
			require.NoError(t, err)
			t.Cleanup(ht.Close)
			req, err := retryablehttp.NewRequest(http.MethodGet, alpnServer.URL, nil)
			require.NoError(t, err)
			return ht.Do(req, UnsafeOptions{})
		}

		_, err := do(nil)
		require.Error(t, err, "the server should refuse a client without a certificate")

		before := atomic.LoadInt32(&connects)
		resp, err := do([]tls.Certificate{cert})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Equal(t, "httpx-client", string(resp.RawData))
		require.Greater(t, atomic.LoadInt32(&connects), before, "the retry should traverse the proxy")
	})

	t.Run("http2 probe", func(t *testing.T) {
		supports := func(certs []tls.Certificate) bool {
			options := DefaultOptions
			options.Timeout = 5 * time.Second
			options.ClientCertificates = certs
			ht, err := New(&options)
			require.NoError(t, err)
			return ht.SupportHTTP2("https", http.MethodGet, http2Server.URL)
		}
		require.False(t, supports(nil))
		require.True(t, supports([]tls.Certificate{cert}))
	})

	t.Run("pipeline probe", func(t *testing.T) {
		host, portStr, err := net.SplitHostPort(http1Server.Listener.Addr().String())
		require.NoError(t, err)
		port, err := strconv.Atoi(portStr)
		require.NoError(t, err)
		supports := func(certs []tls.Certificate) bool {
			options := DefaultOptions
			options.Timeout = 5 * time.Second
			options.ClientCertificates = certs
			ht, err := New(&options)
			require.NoError(t, err)
			return ht.SupportPipeline("https", http.MethodGet, host, port)
		}
		require.False(t, supports(nil))
		require.True(t, supports([]tls.Certificate{cert}))
	})

	t.Run("distinct client certs do not share session cache", func(t *testing.T) {
		certA := newTestClientCertWithCN(t, "client-a")
		certB := newTestClientCertWithCN(t, "client-b")
		do := func(certs []tls.Certificate) (*Response, error) {
			options := DefaultOptions
			options.Timeout = 5 * time.Second
			options.RetryMax = 0
			options.ClientCertificates = certs
			ht, err := New(&options)
			require.NoError(t, err)
			req, err := retryablehttp.NewRequest(http.MethodGet, http1Server.URL, nil)
			require.NoError(t, err)
			return ht.Do(req, UnsafeOptions{})
		}

		respA, err := do([]tls.Certificate{certA})
		require.NoError(t, err)
		require.Equal(t, "client-a", string(respA.RawData))

		respB, err := do([]tls.Certificate{certB})
		require.NoError(t, err)
		require.Equal(t, "client-b", string(respB.RawData))

		_, err = do(nil)
		require.Error(t, err, "unauthenticated client must not resume client-a or client-b session")
	})
}
