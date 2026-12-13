package runner

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// -unsafe with -body must keep the body in the dumped request: the raw client
// consumes req.Body while sending, so dumping from req.Body afterwards loses it.
func TestAnalyze_unsafeDumpKeepsRequestBody(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{name: "single line", body: "test-body-marker"},
		{name: "CRLF line breaks", body: "a\r\nb"},
		{name: "bare LF line breaks", body: "a\nb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testUnsafeDumpBody(t, tt.body)
		})
	}
}

func testUnsafeDumpBody(t *testing.T, body string) {
	t.Helper()
	received := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		received <- string(got)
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
		RequestBody: body,
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	scanopts := r.GetScanOpts()
	result := r.analyze(r.HTTPX(), httpx.HTTP, httpx.Target{Host: srv.URL}, http.MethodPost, targetLine{Target: srv.URL}, &scanopts)
	require.NoError(t, result.Err)
	require.Equal(t, body, <-received, "server did not receive the request body")
	require.Contains(t, string(result.RequestRaw), "Content-Length: "+strconv.Itoa(len(body)))
	require.True(t, bytes.HasSuffix(result.RequestRaw, []byte(body)), "dumped body changed: %q", result.RequestRaw)
}
