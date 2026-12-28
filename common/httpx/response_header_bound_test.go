package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// the bound is spelled out rather than taken from the constant, so these tests
// fail on the code they were written for instead of failing to build
const headerBound = maxResponseHeaderBytes

func headerBoundClient(t *testing.T) *HTTPX {
	t.Helper()
	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(t, err)
	return ht
}

// A target decides how large its response headers are, and a redirect chain
// keeps every hop's headers alive, so a response whose headers pass the bound is
// refused rather than held.
func TestDo_RefusesResponseHeadersPastTheBound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("A", headerBound+1))
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	ht := headerBoundClient(t)
	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL, nil)
	require.NoError(t, err)

	_, err = ht.Do(req, UnsafeOptions{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "server response headers exceeded", "the refusal names the bound")
}

// A response under the bound is read as it was before.
func TestDo_ReadsResponseHeadersUnderTheBound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("A", 512<<10))
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	ht := headerBoundClient(t)
	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL, nil)
	require.NoError(t, err)

	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, "ok", string(resp.Data))
	require.Contains(t, string(resp.Chain[0].Response), strings.Repeat("A", 512<<10), "the response is still dumped into the chain")
}

// Every hop passes the same bound, so a chain stops where a hop passes it
// rather than holding that hop's headers.
func TestDo_StopsAChainAtAHopPastTheBound(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/big", http.StatusFound)
			return
		}
		w.Header().Set("X-Big", strings.Repeat("A", headerBound+1))
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.FollowRedirects = true
	options.MaxRedirects = 10
	ht, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode, "the chain stops at the hop that passed the bound")
	require.Len(t, resp.Chain, 1, "the refused hop is not kept in the chain")
}
