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

// TestUnsafeHeaderSecretCookieKeepsCustomCookie checks that a header auth
// secret that sets Cookie does not drop the -H Cookie in unsafe mode, and that
// an unrelated header secret still lets a cookie secret merge with -H Cookie.
func TestUnsafeHeaderSecretCookieKeepsCustomCookie(t *testing.T) {
	headerCookie := `  - type: header
    domains:
      - HOST
    headers:
      - key: Cookie
        value: session=secret
`
	secondHeaderCookie := `  - type: header
    domains:
      - HOST
    headers:
      - key: Cookie
        value: session=second
`
	cookieSecret := `  - type: cookie
    domains:
      - HOST
    cookies:
      - raw: "sa=1"
`
	headerLowerCookie := `  - type: header
    domains:
      - HOST
    headers:
      - key: cookie
        value: session=secret
`
	cookieOverride := `  - type: cookie
    domains:
      - HOST
    cookies:
      - raw: "a=c"
      - raw: "sa=1"
`
	headerAPIKey := `  - type: header
    domains:
      - HOST
    headers:
      - key: X-Api-Key
        value: key1
`
	tests := []struct {
		name    string
		secrets string
		headers customheader.CustomHeaders
		check   func(*testing.T, http.Header)
	}{
		{
			name:    "header Cookie keeps -H cookie",
			secrets: headerCookie,
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				cookies := (&http.Request{Header: got}).Cookies()
				values := map[string][]string{}
				for _, cookie := range cookies {
					values[cookie.Name] = append(values[cookie.Name], cookie.Value)
				}
				require.Contains(t, values["a"], "b", "custom cookie dropped: %v", got.Values("Cookie"))
				require.Contains(t, values["session"], "secret", "secret cookie missing: %v", got.Values("Cookie"))
			},
		},
		{
			name:    "two header Cookie secrets keep -H cookie",
			secrets: headerCookie + secondHeaderCookie,
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				line := got.Values("Cookie")[0]
				require.Contains(t, line, "a=b")
				require.Contains(t, line, "session=second")
				require.NotContains(t, line, "session=secret")
			},
		},
		{
			name:    "header Cookie with cookie secret keeps -H cookie",
			secrets: headerCookie + cookieSecret,
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				cookies := (&http.Request{Header: got}).Cookies()
				values := map[string][]string{}
				for _, cookie := range cookies {
					values[cookie.Name] = append(values[cookie.Name], cookie.Value)
				}
				require.Contains(t, values["a"], "b", "custom cookie dropped: %v", got.Values("Cookie"))
				require.Contains(t, values["session"], "secret", "secret cookie missing: %v", got.Values("Cookie"))
				require.Contains(t, values["sa"], "1", "cookie secret missing: %v", got.Values("Cookie"))
			},
		},
		{
			name:    "header Cookie with cookie secret replaces custom cookie",
			secrets: headerCookie + cookieOverride,
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				line := got.Values("Cookie")[0]
				require.NotContains(t, line, "a=b", "custom cookie was not replaced: %q", line)
				require.Contains(t, line, "a=c")
				require.Contains(t, line, "sa=1")
				require.Contains(t, line, "session=secret")
			},
		},
		{
			name:    "lowercase header cookie still merges -H cookie",
			secrets: headerLowerCookie + cookieSecret,
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				line := got.Values("Cookie")[0]
				require.Contains(t, line, "a=b")
				require.Contains(t, line, "sa=1")
				require.Contains(t, line, "session=secret")
			},
		},
		{
			name:    "other header secret still merges cookies",
			secrets: headerAPIKey + cookieSecret,
			check: func(t *testing.T, got http.Header) {
				require.Equal(t, "key1", got.Get("X-Api-Key"))
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				require.Contains(t, got.Values("Cookie")[0], "a=b")
				require.Contains(t, got.Values("Cookie")[0], "sa=1")
			},
		},
		{
			name:    "non-cookie secret merges two -H cookies",
			secrets: headerAPIKey,
			headers: customheader.CustomHeaders{"Cookie: a=b", "Cookie: c=d"},
			check: func(t *testing.T, got http.Header) {
				require.Len(t, got.Values("Cookie"), 1, "cookies were split over several Cookie lines: %q", got.Values("Cookie"))
				require.Contains(t, got.Values("Cookie")[0], "a=b")
				require.Contains(t, got.Values("Cookie")[0], "c=d")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := tc.headers
			if headers == nil {
				headers = customheader.CustomHeaders{"Cookie: a=b"}
			}
			got := runUnsafeCookieRequest(t, "id: test\ninfo:\n  name: test\nstatic:\n"+tc.secrets, headers)
			tc.check(t, got)
		})
	}
}

func runUnsafeCookieRequest(t *testing.T, secrets string, customHeaders customheader.CustomHeaders) http.Header {
	t.Helper()
	var mu sync.Mutex
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.Header.Clone()
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	secretsFile := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secretsFile, []byte(strings.ReplaceAll(secrets, "HOST", host)), 0o600))

	var results []Result
	options := &Options{
		Methods:         "GET",
		InputTargetHost: goflags.StringSlice{srv.URL + "/"},
		CustomHeaders:   customHeaders,
		SecretFile:      secretsFile,
		Unsafe:          true,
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
	return got
}
