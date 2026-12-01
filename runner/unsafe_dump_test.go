package runner

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// -unsafe with -body must keep the body in the dumped request: the raw client
// consumes req.Body while sending, so dumping from req.Body afterwards loses it.
func TestAnalyze_unsafeDumpKeepsRequestBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	options := &Options{
		Threads:     1,
		RateLimit:   10,
		Retries:     0,
		Timeout:     5,
		Delay:       -1,
		Methods:     http.MethodPost,
		Unsafe:      true,
		RequestBody: "test-body-marker",
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	scanopts := r.GetScanOpts()
	result := r.analyze(r.HTTPX(), httpx.HTTP, httpx.Target{Host: srv.URL}, http.MethodPost, targetLine{Target: srv.URL}, &scanopts)
	require.NoError(t, result.Err)
	require.Contains(t, string(result.RequestRaw), "test-body-marker")
}
