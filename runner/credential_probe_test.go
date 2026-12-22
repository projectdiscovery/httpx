package runner

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestNonStandardPortWithCredentialsProbesHTTPSFirst(t *testing.T) {
	var tlsHits atomic.Int32
	var errBuf bytes.Buffer

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		require.Equal(t, "Bearer secret-token", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	ts.Config.ErrorLog = log.New(&errBuf, "", 0)
	ts.StartTLS()
	defer ts.Close()

	// Strip scheme to simulate bare host:port on a non-standard high port.
	hostPort := strings.TrimPrefix(ts.URL, "https://")
	require.Equal(t, httpx.HTTP, determineMostLikelySchemeOrder(hostPort),
		"without credentials, high port defaults to HTTP first")

	opts := &Options{
		CustomHeaders: []string{"Authorization: Bearer secret-token"},
		Threads:       1,
		Timeout:       5,
		Retries:       0,
		Silent:        true,
		NoFallback:    false,
	}
	r, err := New(opts)
	require.NoError(t, err)
	defer r.Close()

	scanopts := &ScanOptions{
		Methods: []string{http.MethodGet},
	}
	res := r.analyze(r.hp, httpx.HTTPorHTTPS, httpx.Target{Host: hostPort}, http.MethodGet, targetLine{Target: hostPort}, scanopts)
	require.NoError(t, res.Err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.True(t, strings.HasPrefix(res.URL, "https://"), "expected https URL, got %s", res.URL)
	require.Equal(t, int32(1), tlsHits.Load())
	require.NotContains(t, errBuf.String(), "HTTP request to an HTTPS server",
		"plaintext HTTP request with credentials must not be sent before HTTPS probe")
}

func TestShouldPreferHTTPSForCredentials(t *testing.T) {
	opts := &Options{
		CustomHeaders: []string{"Authorization: Bearer tok"},
		Threads:       1,
		Timeout:       5,
		Silent:        true,
	}
	r, err := New(opts)
	require.NoError(t, err)
	defer r.Close()

	require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:8443"))
	require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "example.com:8080"))
	require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "example.com:80"))
}
