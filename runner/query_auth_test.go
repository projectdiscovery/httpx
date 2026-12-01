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

func TestQueryAuthIsSentButNotReported(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsafe=%v", unsafe), func(t *testing.T) {
			var mu sync.Mutex
			var seen string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = r.URL.RawQuery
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
				Methods:         "GET",
				InputTargetHost: goflags.StringSlice{srv.URL + "/path?keep=1"},
				SecretFile:      secrets,
				Unsafe:          unsafe,
				Threads:         1,
				Timeout:         5,
				OnResult:        func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, seen, "api_key=SECRET-QUERY-KEY", "query auth missing on the wire")
			require.Contains(t, seen, "keep=1")
			require.NotContains(t, results[0].URL, "SECRET-QUERY-KEY", "query auth leaked into the reported URL")
		})
	}
}

func TestQueryAuthIsNotReportedInFaviconURL(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsafe=%v", unsafe), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("icon"))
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
				Methods:         "GET",
				InputTargetHost: goflags.StringSlice{srv.URL + "/favicon.ico?keep=1"},
				SecretFile:      secrets,
				Unsafe:          unsafe,
				Favicon:         true,
				Threads:         1,
				Timeout:         5,
				OnResult:        func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			require.NotEmpty(t, results[0].FaviconURL)
			require.Contains(t, results[0].FaviconURL, "keep=1")
			require.NotContains(t, results[0].FaviconURL, "SECRET-QUERY-KEY", "query auth leaked into the favicon URL")
		})
	}
}
