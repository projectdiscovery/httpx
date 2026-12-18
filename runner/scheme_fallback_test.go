package runner

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/httpx/common/customheader"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

func TestAnalyze_noPlaintextFallbackWithCredentials(t *testing.T) {
	writeSecretFile := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "secrets.yaml")
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		return path
	}

	tests := []struct {
		name           string
		target         string
		headers        customheader.CustomHeaders
		secretYAML     string
		expectFallback bool
		expectHTTPS    bool
		expectConnect  bool
	}{
		{
			name:           "no credentials falls back to http",
			target:         "127.0.0.1",
			expectFallback: true,
		},
		{
			name:    "authorization header skips plaintext fallback",
			target:  "127.0.0.1",
			headers: customheader.CustomHeaders{"Authorization: Bearer secret"},
		},
		{
			name:    "authorization header on port 443 skips plaintext fallback",
			target:  "127.0.0.1:443",
			headers: customheader.CustomHeaders{"Authorization: Bearer secret"},
		},
		{
			name:    "cookie header skips plaintext fallback",
			target:  "127.0.0.1",
			headers: customheader.CustomHeaders{"Cookie: session=secret"},
		},
		{
			name:   "url userinfo skips plaintext fallback",
			target: "user:secret@127.0.0.1",
		},
		{
			name:   "url userinfo on port 443 skips plaintext fallback",
			target: "user:secret@127.0.0.1:443",
		},
		{
			name:           "http port with path probes http with credentials",
			target:         "127.0.0.1:8080/api",
			headers:        customheader.CustomHeaders{"Authorization: Bearer secret"},
			expectFallback: true,
		},
		{
			name:           "url userinfo on http port probes http",
			target:         "user:secret@127.0.0.1:80",
			expectFallback: true,
		},
		{
			name:           "path on high port tries https first",
			target:         "127.0.0.1:8443/api",
			headers:        customheader.CustomHeaders{"Authorization: Bearer secret"},
			expectFallback: true,
			expectConnect:  true,
		},
		{
			name:           "query colon port probes http first",
			target:         "127.0.0.1/path?to=host:8080",
			headers:        customheader.CustomHeaders{"Authorization: Bearer secret"},
			expectFallback: true,
		},
		{
			name:    "explicit https with credentials stays https",
			target:  "https://127.0.0.1:8080/api",
			headers: customheader.CustomHeaders{"Authorization: Bearer secret"},
		},
		{
			name:   "secret file header auth skips plaintext fallback",
			target: "127.0.0.1",
			secretYAML: `id: test
info:
  name: test
static:
  - type: Header
    domains:
      - 127.0.0.1
    headers:
      - key: X-Api-Key
        value: secret
`,
		},
		{
			name:   "secret file query auth skips plaintext fallback",
			target: "127.0.0.1",
			secretYAML: `id: test
info:
  name: test
static:
  - type: Query
    domains:
      - 127.0.0.1
    params:
      - key: api_key
        value: secret
`,
		},
		{
			name:   "secret file for other host still falls back to http",
			target: "127.0.0.1",
			secretYAML: `id: test
info:
  name: test
static:
  - type: Header
    domains:
      - other.example
    headers:
      - key: X-Api-Key
        value: secret
`,
			expectFallback: true,
		},
		{
			name:        "http to https fallback still allowed with credentials",
			target:      "127.0.0.1:80",
			headers:     customheader.CustomHeaders{"Authorization: Bearer secret"},
			expectHTTPS: true,
		},
		{
			name:           "explicit http scheme still allows http with credentials",
			target:         "http://127.0.0.1",
			headers:        customheader.CustomHeaders{"Authorization: Bearer secret"},
			expectFallback: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				plainRequests  []*http.Request
				connectTargets []string
			)
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					mu.Lock()
					connectTargets = append(connectTargets, r.Host)
					mu.Unlock()
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if tt.expectHTTPS {
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, err := hj.Hijack(); err == nil {
							_ = conn.Close()
							return
						}
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				mu.Lock()
				plainRequests = append(plainRequests, r)
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			}))
			t.Cleanup(proxy.Close)

			options := &Options{
				Threads:       1,
				RateLimit:     10,
				Timeout:       5,
				Delay:         -1,
				Methods:       http.MethodGet,
				Proxy:         proxy.URL,
				CustomHeaders: tt.headers,
			}
			if tt.secretYAML != "" {
				options.SecretFile = writeSecretFile(t, tt.secretYAML)
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()

			scanopts := r.GetScanOpts()
			result := r.analyze(r.HTTPX(), httpx.HTTPorHTTPS, httpx.Target{Host: tt.target}, http.MethodGet, targetLine{Target: tt.target}, &scanopts)

			mu.Lock()
			defer mu.Unlock()
			if tt.expectConnect {
				require.NotEmpty(t, connectTargets, "expected https probe first")
			}
			if tt.expectHTTPS {
				require.NotEmpty(t, connectTargets, "expected fallback from http to https")
				return
			}
			if tt.expectFallback {
				require.NoError(t, result.Err)
				require.Len(t, plainRequests, 1)
				return
			}
			require.Error(t, result.Err)
			require.Empty(t, plainRequests, "credentials were sent over plain http")
			require.NotEmpty(t, connectTargets, "expected https probe")
		})
	}
}

func TestHasRequestCredentials_unsafeHeaders(t *testing.T) {
	options := &Options{
		Threads:       1,
		RateLimit:     10,
		Timeout:       5,
		Delay:         -1,
		Methods:       http.MethodGet,
		Unsafe:        true,
		CustomHeaders: customheader.CustomHeaders{"Authorization: Bearer secret"},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	req, err := r.HTTPX().NewRequest(http.MethodGet, "https://example.com")
	require.NoError(t, err)
	r.HTTPX().SetCustomHeaders(req, r.HTTPX().CustomHeaders)
	require.True(t, hasRequestCredentials(req, nil, false))
}

func TestHasRequestCredentials_unsafeMultilineHeaders(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{name: "embedded authorization", header: "X-Foo: v\r\nAuthorization: Bearer secret"},
		{name: "embedded cookie", header: "X-Foo: v\r\nCookie: session=secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{
				Threads:       1,
				RateLimit:     10,
				Timeout:       5,
				Delay:         -1,
				Methods:       http.MethodGet,
				Unsafe:        true,
				CustomHeaders: customheader.CustomHeaders{tt.header},
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()

			req, err := r.HTTPX().NewRequest(http.MethodGet, "https://example.com")
			require.NoError(t, err)
			r.HTTPX().SetCustomHeaders(req, r.HTTPX().CustomHeaders)
			require.True(t, hasRequestCredentials(req, nil, false))
		})
	}
}
