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
	"github.com/projectdiscovery/httpx/common/customheader"
	"github.com/stretchr/testify/require"
)

// TestCookieHeaderAndCookieSecretSendOneCookieLine checks that a -H Cookie
// header and a -sf cookie for the same host go out as one Cookie line, in
// unsafe mode as in safe mode.
func TestCookieHeaderAndCookieSecretSendOneCookieLine(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(fmt.Sprintf("unsafe=%v", unsafe), func(t *testing.T) {
			var mu sync.Mutex
			var cookieLines []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				cookieLines = append([]string(nil), r.Header.Values("Cookie")...)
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
  - type: cookie
    domains:
      - %s
    cookies:
      - raw: "sa=1"
`, host)), 0o600))

			var results []Result
			options := &Options{
				Methods:         "GET",
				InputTargetHost: goflags.StringSlice{srv.URL + "/"},
				CustomHeaders:   customheader.CustomHeaders{"Cookie: a=b"},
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
			require.Len(t, cookieLines, 1, "cookies were split over several Cookie lines: %q", cookieLines)
			require.Contains(t, cookieLines[0], "a=b")
			require.Contains(t, cookieLines[0], "sa=1")
		})
	}
}
