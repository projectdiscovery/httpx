package httpx

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// TestMaxRedirectsFollowsExactlyThatMany checks that -maxr N follows N
// redirects: previousRequests includes the original request, so the limit
// has to allow len(previousRequests) == N.
func TestMaxRedirectsFollowsExactlyThatMany(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		hop, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/hop"))
		if hop < 5 {
			http.Redirect(w, r, "/hop"+strconv.Itoa(hop+1), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("end"))
	}))
	defer ts.Close()

	policies := map[string]func(*Options){
		"-fr":  func(o *Options) { o.FollowRedirects = true },
		"-fhr": func(o *Options) { o.FollowHostRedirects = true },
	}
	for name, policy := range policies {
		for limit := 1; limit <= 6; limit++ {
			t.Run(name+"/maxr="+strconv.Itoa(limit), func(t *testing.T) {
				options := DefaultOptions
				options.CdnCheck = "false"
				options.Timeout = 5 * time.Second
				options.RetryMax = 0
				options.MaxRedirects = limit
				policy(&options)
				ht, err := New(&options)
				require.NoError(t, err)

				hits.Store(0)
				req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL+"/hop0", nil)
				require.NoError(t, err)
				resp, err := ht.Do(req, UnsafeOptions{})
				require.NoError(t, err)

				followed := min(limit, 5)
				require.Equal(t, int32(followed+1), hits.Load(), "requests sent: the first plus one per redirect followed")
				if limit >= 5 {
					require.Equal(t, http.StatusOK, resp.StatusCode)
				} else {
					require.Equal(t, http.StatusFound, resp.StatusCode)
				}
			})
		}
	}
}
