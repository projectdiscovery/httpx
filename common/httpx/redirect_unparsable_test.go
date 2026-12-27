package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A Location that does not parse, such as "/sale/50%off", is rejected by
// net/http before any redirect policy runs, and the response that carried it
// is dropped with it. The redirect has to reach the caller anyway: the site
// answered, and reporting nothing at all for it is the one wrong answer.
func TestA3xxWithAnUnparsableLocationIsReported(t *testing.T) {
	const location = "/sale/50%off"

	for _, follow := range []bool{false, true} {
		options := DefaultOptions
		options.FollowRedirects = follow
		options.MaxRedirects = 10

		ht, err := New(&options)
		require.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", location)
			w.Header().Set("X-Served", "yes")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "redirecting")
		}))
		defer server.Close()

		req, err := retryablehttp.NewRequest(http.MethodGet, server.URL, nil)
		require.NoError(t, err)

		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err, "follow=%v: the redirect was dropped", follow)
		require.NotNil(t, resp)
		require.Equal(t, http.StatusFound, resp.StatusCode)
		require.Equal(t, location, resp.Headers["Location"][0], "the Location is reported as it arrived")
		require.Equal(t, "yes", resp.GetHeader("X-Served"))
		require.Contains(t, string(resp.Data), "redirecting", "the body of the redirect is kept")
	}
}

// A Location the client can parse is still followed as before, and the keeper
// stays out of its way.
func TestAParsableLocationIsStillFollowed(t *testing.T) {
	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 10

	ht, err := New(&options)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/final" {
			_, _ = io.WriteString(w, "landed")
			return
		}
		http.Redirect(w, r, "/final", http.StatusFound)
	}))
	defer server.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, string(resp.Data), "landed")
}
