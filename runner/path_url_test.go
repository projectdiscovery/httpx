package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

func TestPathWithQueryPreservesMergedURL(t *testing.T) {
	tests := []struct {
		name         string
		targetSuffix string
		requestURI   string
		wantWireURI  string
		wantURLPath  string
		wantPath     string
	}{
		{
			name:         "base path and query with -path",
			targetSuffix: "/api/v1?keep=1",
			requestURI:   "/admin",
			wantWireURI:  "/api/v1/admin?keep=1",
			wantURLPath:  "/api/v1/admin?keep=1",
			wantPath:     "/api/v1/admin?keep=1",
		},
		{
			name:         "root query with -path query",
			targetSuffix: "/?keep=1",
			requestURI:   "/admin?debug=1",
			wantWireURI:  "/admin?keep=1&debug=1",
			wantURLPath:  "/admin?keep=1&debug=1",
			wantPath:     "/admin?keep=1&debug=1",
		},
		{
			name:         "base path and query with -path query",
			targetSuffix: "/api/v1?keep=1",
			requestURI:   "/admin?debug=1",
			wantWireURI:  "/api/v1/admin?keep=1&debug=1",
			wantURLPath:  "/api/v1/admin?keep=1&debug=1",
			wantPath:     "/api/v1/admin?keep=1&debug=1",
		},
		{
			name:         "query-only -path",
			targetSuffix: "/?keep=1",
			requestURI:   "?debug=1",
			wantWireURI:  "/?keep=1&debug=1",
			wantURLPath:  "/?keep=1&debug=1",
			wantPath:     "/?keep=1&debug=1",
		},
		{
			name:         "encoded space in -path with base path",
			targetSuffix: "/api",
			requestURI:   "/%20test",
			wantWireURI:  "/api/%20test",
			wantURLPath:  "/api/%20test",
			wantPath:     "/api/%20test",
		},
		{
			name:         "encoded space in -path on root",
			targetSuffix: "",
			requestURI:   "/%20test",
			wantWireURI:  "/%20test",
			wantURLPath:  "/%20test",
			wantPath:     "/%20test",
		},
		{
			name:         "base path with fragment",
			targetSuffix: "/api/v1#frag",
			requestURI:   "/admin",
			wantWireURI:  "/api/v1/admin",
			wantURLPath:  "/api/v1/admin#frag",
			wantPath:     "/api/v1/admin",
		},
		{
			name:         "base path with percent-encoded fragment",
			targetSuffix: "/api/v1#part%20one",
			requestURI:   "/admin",
			wantWireURI:  "/api/v1/admin",
			wantURLPath:  "/api/v1/admin#part%20one",
			wantPath:     "/api/v1/admin",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var wireURI string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				wireURI = r.RequestURI
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()

			var results []Result
			options := &Options{
				Methods:          http.MethodGet,
				InputTargetHost:  goflags.StringSlice{srv.URL + tt.targetSuffix},
				RequestURIs:      tt.requestURI,
				NoFallbackScheme: true,
				DisableStdout:    true,
				Threads:          1,
				RateLimit:        10,
				Timeout:          5,
				Delay:            -1,
				OnResult:         func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())

			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			mu.Lock()
			gotWireURI := wireURI
			mu.Unlock()
			require.Equal(t, tt.wantWireURI, gotWireURI)
			require.Equal(t, srv.URL+tt.wantURLPath, results[0].URL)
			require.Equal(t, tt.wantPath, results[0].Path)
			require.Equal(t, srv.URL+tt.wantURLPath, results[0].str)
		})
	}
}

func TestPathWithQueryAuthStripsSecretAndKeepsMergedPath(t *testing.T) {
	var mu sync.Mutex
	var wireURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		wireURI = r.RequestURI
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: SECRET-QUERY-KEY
`, host)), 0o600))

	var results []Result
	options := &Options{
		Methods:          http.MethodGet,
		InputTargetHost:  goflags.StringSlice{srv.URL + "/api/v1?keep=1"},
		RequestURIs:      "/admin",
		SecretFile:       secrets,
		NoFallbackScheme: true,
		DisableStdout:    true,
		Threads:          1,
		RateLimit:        10,
		Timeout:          5,
		Delay:            -1,
		OnResult:         func(r Result) { results = append(results, r) },
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	r.RunEnumeration()
	r.Close()

	require.Len(t, results, 1)
	require.NoError(t, results[0].Err)
	mu.Lock()
	gotWireURI := wireURI
	mu.Unlock()
	require.Equal(t, "/api/v1/admin?keep=1&api_key=SECRET-QUERY-KEY", gotWireURI)
	require.Equal(t, srv.URL+"/api/v1/admin?keep=1", results[0].URL)
	require.Equal(t, "/api/v1/admin?keep=1", results[0].Path)
	require.Equal(t, srv.URL+"/api/v1/admin?keep=1", results[0].str)
	require.NotContains(t, results[0].URL, "SECRET-QUERY-KEY")
}
