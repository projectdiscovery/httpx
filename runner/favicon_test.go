package runner

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/httpx/common/customheader"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/httpx/common/stringz"
	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// testFaviconGIF is a 1x1 GIF, which is enough for content type sniffing.
var testFaviconGIF = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff" +
	"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// An absolute favicon href that can't be fetched must not be retried as a
// path on the target ("/http://...").
func TestFaviconAbsoluteHrefIsNotRetriedAsRootPath(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		paths = append(paths, req.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte(`<html><head><link rel="icon" href="http://127.0.0.1:1/icon.png"></head></html>`))
	}))
	defer srv.Close()

	options := &Options{
		Threads:   1,
		RateLimit: 10,
		Retries:   0,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		Favicon:   true,
		// The CLI sets these; with 0 no body is read and no <link> is seen.
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		OnResult:                  func(Result) {},
		InputTargetHost:           []string{srv.URL},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, paths)
	for _, p := range paths {
		require.False(t, strings.HasPrefix(p, "/http"), "unexpected request to %q", p)
	}
}

// A Host header set with -H selects the virtual host the target serves: the
// favicon must be fetched with that same Host, or the server returns the
// default host's icon (or none at all).
func TestFaviconKeepsCustomHostHeader(t *testing.T) {
	const vhost = "vhost.test"

	var (
		mu        sync.Mutex
		iconHosts []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>vhost</title></head><body>vhost</body></html>`))
		case "/favicon.ico":
			mu.Lock()
			iconHosts = append(iconHosts, req.Host)
			mu.Unlock()
			if req.Host != vhost {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(testFaviconGIF)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()

	var results []Result
	options := &Options{
		Threads:   1,
		RateLimit: 10,
		Retries:   0,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		Favicon:   true,
		// The CLI sets these; with 0 no body is read and no icon is found.
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		CustomHeaders:             customheader.CustomHeaders{"Host: " + vhost},
		OnResult:                  func(result Result) { results = append(results, result) },
		InputTargetHost:           []string{srv.URL},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	hosts := append([]string(nil), iconHosts...)
	mu.Unlock()
	require.NotEmpty(t, hosts, "the favicon was never requested")
	for _, host := range hosts {
		require.Equal(t, vhost, host, "favicon request used the wrong Host header")
	}

	wantMMH3, wantMD5, err := stringz.FaviconHash(testFaviconGIF)
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, fmt.Sprintf("%d", wantMMH3), results[0].FavIconMMH3)
	require.Equal(t, wantMD5, results[0].FavIconMD5)
}

func TestFaviconRequestHost(t *testing.T) {
	for _, tc := range []struct {
		name            string
		explicitHost    string
		requestHostname string
		resolvedURL     string
		want            string
	}{
		{
			name:            "virtual host on the target",
			explicitHost:    "vhost.test",
			requestHostname: "127.0.0.1",
			resolvedURL:     "http://127.0.0.1:8080/favicon.ico",
			want:            "vhost.test",
		},
		{
			name:            "virtual host and icon on its own name",
			explicitHost:    "vhost.test",
			requestHostname: "127.0.0.1",
			resolvedURL:     "http://vhost.test/favicon.ico",
			want:            "vhost.test",
		},
		{
			name:            "virtual host and redirect target",
			explicitHost:    "hackerone.com",
			requestHostname: "hackerone.com",
			resolvedURL:     "https://www.hackerone.com/favicon.ico",
			want:            "www.hackerone.com",
		},
		{
			name:            "no virtual host and icon on a CDN",
			requestHostname: "example.com",
			resolvedURL:     "https://cdn.example.net/icon.png",
			want:            "cdn.example.net",
		},
		{
			name:            "no virtual host and icon on the target",
			requestHostname: "127.0.0.1",
			resolvedURL:     "http://127.0.0.1:8080/favicon.ico",
			want:            "127.0.0.1:8080",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolvedURL, err := urlutil.Parse(tc.resolvedURL)
			require.NoError(t, err)
			require.Equal(t, tc.want, faviconRequestHost(tc.explicitHost, tc.requestHostname, resolvedURL))
		})
	}
}

// -ffc filters on the whole favicon hash, like -mfc matches on it. A hash
// that only contains the filter value (for example -1315956186 for
// -ffc 1315956186) is a different favicon and must be kept.
func TestFilterFaviconComparesWholeHash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>icon</title></head><body>icon</body></html>`))
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(testFaviconGIF)
		default:
			http.NotFound(w, req)
		}
	}))
	defer srv.Close()

	mmh3, _, err := stringz.FaviconHash(testFaviconGIF)
	require.NoError(t, err)
	hash := fmt.Sprintf("%d", mmh3)

	run := func(filter string) []Result {
		var results []Result
		options := &Options{
			Threads:   1,
			RateLimit: 10,
			Retries:   0,
			Timeout:   5,
			Methods:   http.MethodGet,
			Delay:     -1,
			Favicon:   true,
			// The CLI sets these; with 0 no body is read and no icon is found.
			MaxResponseBodySizeToRead: 1 << 20,
			MaxResponseBodySizeToSave: 1 << 20,
			OutputFilterFavicon:       []string{filter},
			OnResult:                  func(result Result) { results = append(results, result) },
			InputTargetHost:           []string{srv.URL},
		}
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		return results
	}

	// hash[1:] is another hash value (the sign or first digit dropped) that
	// is a substring of the real one.
	results := run(hash[1:])
	require.Len(t, results, 1, "-ffc %s must not filter favicon %s", hash[1:], hash)
	require.Equal(t, hash, results[0].FavIconMMH3)

	require.Empty(t, run(hash), "-ffc %s must filter favicon %s", hash, hash)
}

// In -unsafe mode, req.String() may contain invalid percent escapes that
// url.Parse rejects with (nil, err). HandleFaviconHash must return that error
// instead of panicking on a nil baseNet pointer.
func TestHandleFaviconHashInvalidUnsafeURLDoesNotPanic(t *testing.T) {
	u, err := urlutil.ParseURL("https://example.com/%invalid", true)
	require.NoError(t, err)
	req, err := retryablehttp.NewRequestFromURLWithContext(context.Background(), http.MethodGet, u, nil)
	require.NoError(t, err)

	r := &Runner{options: &Options{}}
	hp := &httpx.HTTPX{}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"default probe", "<html></html>"},
		{"base href", `<html><head><base href="/sub/"></head></html>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, _, _, err := r.HandleFaviconHash(hp, req, []byte(tc.body), "", true)
			require.Error(t, err)
		})
	}

	t.Run("inline data favicon still succeeds", func(t *testing.T) {
		dataURL := "data:image/gif;base64," + base64.StdEncoding.EncodeToString(testFaviconGIF)
		body := fmt.Sprintf(`<html><head><link rel="icon" href="%s"></head></html>`, dataURL)
		wantMMH3, wantMD5, err := stringz.FaviconHash(testFaviconGIF)
		require.NoError(t, err)

		mmh3, md5h, path, data, favURL, err := r.HandleFaviconHash(hp, req, []byte(body), "", true)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprintf("%d", wantMMH3), mmh3)
		require.Equal(t, wantMD5, md5h)
		require.Equal(t, "data:", path)
		require.Equal(t, testFaviconGIF, data)
		require.Empty(t, favURL)
	})
}

// The parse error of an unsafe request URL must not carry the query auth
// secret attached to that URL, since the caller logs it as is.
func TestHandleFaviconHashInvalidUnsafeURLErrorHidesQueryAuth(t *testing.T) {
	u, err := urlutil.ParseURL("https://example.com/100%", true)
	require.NoError(t, err)
	req, err := retryablehttp.NewRequestFromURLWithContext(context.Background(), http.MethodGet, u, nil)
	require.NoError(t, err)
	secret := &authx.Secret{Params: []authx.KV{{Key: "api_key", Value: "SECRET123"}}}
	authx.NewQueryAuthStrategy(secret).ApplyOnRR(req)
	require.Contains(t, req.String(), "SECRET123")

	r := &Runner{options: &Options{Unsafe: true}}
	_, _, _, _, _, err = r.HandleFaviconHash(&httpx.HTTPX{}, req, []byte("<html></html>"), "", true)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET123")
}

// A valid redirect target replaces the unparseable unsafe request URL as the
// base, so its parse error is not returned.
func TestHandleFaviconHashInvalidUnsafeURLUsesValidFinalURL(t *testing.T) {
	u, err := urlutil.ParseURL("https://example.com/%invalid", true)
	require.NoError(t, err)
	req, err := retryablehttp.NewRequestFromURLWithContext(context.Background(), http.MethodGet, u, nil)
	require.NoError(t, err)

	r := &Runner{options: &Options{Unsafe: true}}
	body := []byte(`<html><head><base href="/sub/"></head></html>`)
	_, _, _, _, _, err = r.HandleFaviconHash(&httpx.HTTPX{}, req, body, "https://example.com/page", false)
	require.NoError(t, err)
}
