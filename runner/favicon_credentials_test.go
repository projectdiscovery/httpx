package runner

import (
	"fmt"
	"io"
	"net"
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

// TestFaviconCredentialsStayOnThePageHost checks the favicon fetch against the
// same rule the redirect hook applies to a hop: an icon served from another
// host is another origin, so the page's secret-file headers and its -H cookie
// do not go to it, while an icon on the page's own host still receives them.
func TestFaviconCredentialsStayOnThePageHost(t *testing.T) {
	var mu sync.Mutex
	remote := map[string]http.Header{}
	own := map[string]http.Header{}
	record := func(m map[string]http.Header, path string, h http.Header) {
		mu.Lock()
		defer mu.Unlock()
		m[path] = h.Clone()
	}
	get := func(m map[string]http.Header, path string) http.Header {
		mu.Lock()
		defer mu.Unlock()
		return m[path]
	}

	// [::1] is another host than the 127.0.0.1 target and needs no name resolution
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("ipv6 loopback is not available: %v", err)
	}
	third := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect.gif" {
			// a redirect that stays on the icon's own host
			http.Redirect(w, r, "/redirected.gif", http.StatusFound)
			return
		}
		record(remote, r.URL.Path, r.Header)
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write(testFaviconGIF)
	}))
	_ = third.Listener.Close()
	third.Listener = ln
	third.Start()
	defer third.Close()
	thirdURL := third.URL

	// the same hostname as the target on another port is another service
	otherPort := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(remote, "port"+r.URL.Path, r.Header)
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write(testFaviconGIF)
	}))
	defer otherPort.Close()
	otherPortURL := otherPort.URL

	mux := http.NewServeMux()
	mux.HandleFunc("/redirect-icon", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, fmt.Sprintf(`<html><head><link rel="icon" href="%s/redirect.gif"></head><body>redirect</body></html>`, thirdURL))
	})
	mux.HandleFunc("/same-host-icon", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, fmt.Sprintf(`<html><head><link rel="icon" href="%s/icon.gif"></head><body>port</body></html>`, otherPortURL))
	})
	mux.HandleFunc("/remote-icon", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, fmt.Sprintf(`<html><head><link rel="icon" href="%s/icon.gif"></head><body>remote</body></html>`, thirdURL))
	})
	mux.HandleFunc("/own-icon", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><link rel="icon" href="/favicon.ico"></head><body>own</body></html>`)
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		record(own, r.URL.Path, r.Header)
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write(testFaviconGIF)
	})
	target := httptest.NewServer(mux)
	defer target.Close()

	targetHost := strings.TrimPrefix(target.URL, "http://")
	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Header
    domains:
      - %s
    headers:
      - key: X-Api-Key
        value: SECRET-SF-KEY
  - type: Cookie
    domains:
      - %s
    cookies:
      - key: sfsess
        value: SECRET-SF-COOKIE
`, targetHost, targetHost)), 0o600))

	scan := func(path string) {
		options := &Options{
			Methods:         "GET",
			InputTargetHost: goflags.StringSlice{target.URL + path},
			Favicon:         true,
			FollowRedirects: true,
			MaxRedirects:    5,
			SecretFile:      secrets,
			CustomHeaders: customheader.CustomHeaders{
				"Cookie: sess=SECRET-H-COOKIE",
				"Authorization: Bearer SECRET-H-AUTH",
			},
			Threads:       1,
			Timeout:       5,
			DisableStdout: true,
			OnResult:      func(Result) {},
		}
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())
	}

	scan("/remote-icon")
	got := get(remote, "/icon.gif")
	require.NotNil(t, got, "the favicon on the other host was not fetched")
	require.Empty(t, got.Get("X-Api-Key"), "secret-file header scoped to the page was sent to the icon's host")
	require.Empty(t, got.Get("Cookie"), "the page's -H cookie was sent to the icon's host")
	require.Empty(t, got.Get("Authorization"), "the page's -H authorization header was sent to the icon's host")

	scan("/redirect-icon")
	got = get(remote, "/redirected.gif")
	require.NotNil(t, got, "the redirecting favicon on the other host was not followed")
	require.Empty(t, got.Get("Cookie"), "the page's -H cookie was restored on the icon host's own redirect")
	require.Empty(t, got.Get("Authorization"), "the page's authorization header was restored on the icon host's own redirect")

	scan("/same-host-icon")
	got = get(remote, "port/icon.gif")
	require.NotNil(t, got, "the favicon on the same hostname and another port was not fetched")
	require.Empty(t, got.Get("X-Api-Key"), "secret-file header scoped to the page's port was sent to another port")
	require.Empty(t, got.Get("Cookie"), "the page's -H cookie was sent to another port")

	scan("/own-icon")
	got = get(own, "/favicon.ico")
	require.NotNil(t, got, "the favicon on the page's own host was not fetched")
	require.Equal(t, "SECRET-SF-KEY", got.Get("X-Api-Key"), "the page's own secret-file header is missing from its own favicon")
	require.Equal(t, "Bearer SECRET-H-AUTH", got.Get("Authorization"), "the page's own authorization header is missing from its own favicon")
	cookies := (&http.Request{Header: got}).Cookies()
	names := map[string]int{}
	for _, c := range cookies {
		names[c.Name]++
	}
	require.Equal(t, 1, names["sess"], "the page's -H cookie is missing from its own favicon: %v", got.Values("Cookie"))
	require.Equal(t, 1, names["sfsess"], "the page's own secret-file cookie is missing from its own favicon: %v", got.Values("Cookie"))
}
