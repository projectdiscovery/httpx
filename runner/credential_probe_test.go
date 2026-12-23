package runner

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	authFile := filepath.Join(t.TempDir(), "secrets.yaml")
	err := os.WriteFile(authFile, []byte(`id: test-auth
info:
  name: test
static:
  - type: Header
    domains:
      - secret.example.com:8443
      - secret.example.com
    headers:
      - key: X-Custom-Secret
        value: top-secret
`), 0o600)
	require.NoError(t, err)

	t.Run("custom credential headers and port 80", func(t *testing.T) {
		for _, hdr := range []string{
			"Authorization: Bearer tok",
			"Proxy-Authorization: Basic dXNlcjpwYXNz",
			"Cookie: session=abc",
			"X-Api-Key: k123",
			"Api-Key: k456",
		} {
			r, err := New(&Options{
				CustomHeaders: []string{hdr},
				Threads:       1,
				Timeout:       5,
				Silent:        true,
			})
			require.NoError(t, err)
			require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:8443"), "header %q", hdr)
			require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "example.com:8080"), "header %q", hdr)
			require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "example.com:80"), "header %q on :80", hdr)
			r.Close()
		}
	})

	t.Run("unsafe mode raw header key", func(t *testing.T) {
		r, err := New(&Options{
			CustomHeaders: []string{"Authorization: Bearer raw-tok"},
			Unsafe:        true,
			Threads:       1,
			Timeout:       5,
			Silent:        true,
		})
		require.NoError(t, err)
		defer r.Close()

		require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:8443"))
		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:80"))
	})

	t.Run("URL userinfo", func(t *testing.T) {
		r, err := New(&Options{
			Threads: 1,
			Timeout: 5,
			Silent:  true,
		})
		require.NoError(t, err)
		defer r.Close()

		require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "user@127.0.0.1:8443"))
		require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "user:pass@127.0.0.1:8443"))
		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:8443"))
	})

	t.Run("auth provider secret file matching and non-matching hosts", func(t *testing.T) {
		r, err := New(&Options{
			SecretFile: authFile,
			Threads:    1,
			Timeout:    5,
			Silent:     true,
		})
		require.NoError(t, err)
		defer r.Close()

		require.True(t, r.shouldPreferHTTPSForCredentials(r.hp, "secret.example.com:8443"))
		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "other.example.com:8443"))
		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "secret.example.com:80"))
	})

	t.Run("non-credential custom header stays HTTP first", func(t *testing.T) {
		r, err := New(&Options{
			CustomHeaders: []string{"User-Agent: x"},
			Threads:       1,
			Timeout:       5,
			Silent:        true,
		})
		require.NoError(t, err)
		defer r.Close()

		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "127.0.0.1:8443"))
		require.False(t, r.shouldPreferHTTPSForCredentials(r.hp, "example.com:8080"))
	})
}
