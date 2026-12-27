package httpx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// net/http parses a redirect Location header before CheckRedirect and returns
// the parse error with a nil response, so a redirecting response with a
// malformed Location used to be dropped. It should be reported instead, like
// in unsafe mode.
func TestDo_MalformedLocationRedirectIsReported(t *testing.T) {
	const malformed = "/sale/50%off"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			status = http.StatusFound
		}
		w.Header().Set("Location", malformed)
		w.WriteHeader(status)
		_, _ = w.Write([]byte("moved"))
	}))
	defer srv.Close()

	policies := []struct {
		name string
		set  func(*Options)
	}{
		{"default", nil},
		{"-fr", func(o *Options) { o.FollowRedirects = true }},
		{"-fhr", func(o *Options) { o.FollowHostRedirects = true }},
	}
	for _, status := range []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		for _, policy := range policies {
			t.Run(fmt.Sprintf("%d/%s", status, policy.name), func(t *testing.T) {
				options := DefaultOptions
				options.CdnCheck = "false"
				options.Timeout = 5 * time.Second
				options.RetryMax = 0
				options.MaxRedirects = 10
				if policy.set != nil {
					policy.set(&options)
				}
				ht, err := New(&options)
				require.NoError(t, err)
				defer ht.Close()

				req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/"+strconv.Itoa(status), nil)
				require.NoError(t, err)
				resp, err := ht.Do(req, UnsafeOptions{})
				require.NoError(t, err)
				require.NotNil(t, resp)
				require.Equal(t, status, resp.StatusCode)
				require.Equal(t, malformed, http.Header(resp.Headers).Get("Location"))
				require.Equal(t, "moved", string(resp.Data))
				require.Len(t, resp.Chain, 1)
				require.Equal(t, status, resp.Chain[0].StatusCode)
			})
		}
	}
}

// The chain followed before the malformed redirect is still reported when
// following redirects.
func TestDo_MalformedLocationAfterValidRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/middle")
			w.WriteHeader(http.StatusMovedPermanently)
			_, _ = w.Write([]byte("start"))
		case "/middle":
			w.Header().Set("Location", "/sale/50%off")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("middle"))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.MaxRedirects = 10
	options.FollowRedirects = true
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/sale/50%off", http.Header(resp.Headers).Get("Location"))
	require.Equal(t, "middle", string(resp.Data))
	require.Len(t, resp.Chain, 2)
	require.Equal(t, http.StatusMovedPermanently, resp.Chain[0].StatusCode)
	require.Equal(t, srv.URL+"/middle", resp.Chain[0].Location)
	require.Equal(t, http.StatusFound, resp.Chain[1].StatusCode)
	require.Empty(t, resp.Chain[1].Location)
}

// The body kept for a malformed redirect is bounded like any other saved
// redirect body, and the reported response is not rejected as incomplete.
func TestDo_MalformedLocationSavedBodyIsBounded(t *testing.T) {
	const size = 2 * maxSavedRedirectBody
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/sale/50%off")
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(strings.Repeat("a", size)))
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.MaxRedirects = 10
	options.FollowRedirects = true
	options.MaxResponseBodySizeToRead = 0
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, resp.Data, maxSavedRedirectBody)
}

// A malformed redirect whose body ends early is still reported with the bytes
// read, instead of being cleared and dropped.
func TestDo_MalformedLocationWithTruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/sale/50%off")
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("moved"))
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/sale/50%off", http.Header(resp.Headers).Get("Location"))
	require.Equal(t, "moved", string(resp.Data))
	require.Contains(t, resp.RawHeaders, "Content-Length: 100")
	require.Contains(t, resp.Raw, "Content-Length: 100")
	require.Len(t, resp.Chain, 1)
	require.Contains(t, string(resp.Chain[0].Response), "Content-Length: 100")
}

// A malformed redirect with a truncated body after a valid redirect keeps the
// chain and reports the malformed response.
func TestDo_MalformedLocationAfterValidRedirectWithTruncatedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			w.Header().Set("Location", "/middle")
			w.WriteHeader(http.StatusMovedPermanently)
			_, _ = w.Write([]byte("start"))
		case "/middle":
			w.Header().Set("Location", "/sale/50%off")
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("moved"))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.MaxRedirects = 10
	options.FollowRedirects = true
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/sale/50%off", http.Header(resp.Headers).Get("Location"))
	require.Equal(t, "moved", string(resp.Data))
	require.Len(t, resp.Chain, 2)
	require.Equal(t, http.StatusMovedPermanently, resp.Chain[0].StatusCode)
	require.Equal(t, srv.URL+"/middle", resp.Chain[0].Location)
	require.Equal(t, http.StatusFound, resp.Chain[1].StatusCode)
}

// Normalizing the saved fallback body length must not change the
// Content-Length of the response kept in the chain.
func TestDo_HeadRedirectKeepsChainContentLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/next")
			w.Header().Set("Content-Length", "1234")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.FollowRedirects = true
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodHead, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Len(t, resp.Chain, 2)
	require.Contains(t, string(resp.Chain[0].Response), "Content-Length: 1234")
}

// A HEAD malformed redirect reports the declared Content-Length in the raw
// headers and the final chain item, even though no body is saved.
func TestDo_MalformedLocationHeadKeepsDeclaredContentLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/sale/50%off")
		w.Header().Set("Content-Length", "1234")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodHead, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Contains(t, resp.RawHeaders, "Content-Length: 1234")
	require.Contains(t, resp.Raw, "Content-Length: 1234")
	require.Len(t, resp.Chain, 1)
	require.Contains(t, string(resp.Chain[0].Response), "Content-Length: 1234")
}

// A malformed redirect that advertises a gzip body but sends plain bytes is
// retried with identity encoding, so the reported redirect keeps its body.
func TestDo_MalformedLocationGzipHeaderWithoutGzipBodyRetriesWithIdentity(t *testing.T) {
	const body = "plain-body-not-gzip"
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Location", "/sale/50%off")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
		}
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "/sale/50%off", http.Header(resp.Headers).Get("Location"))
	require.Equal(t, body, string(resp.Data))
	require.EqualValues(t, 2, requests.Load())
}
