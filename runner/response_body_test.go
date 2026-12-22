package runner

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// scanBody collects the results of a one-target scan with the given options
// against a server that answers body.
func scanBody(t *testing.T, body string, configure func(*Options)) []Result {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	var (
		mu      sync.Mutex
		results []Result
	)
	options := &Options{
		Threads:   1,
		RateLimit: 10,
		Retries:   0,
		Timeout:   5,
		Methods:   http.MethodGet,
		Delay:     -1,
		OnResult: func(r Result) {
			if r.Err != nil || r.URL == "" {
				return
			}
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
		InputTargetHost: []string{srv.URL},
	}
	configure(options)

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	mu.Lock()
	defer mu.Unlock()
	return append([]Result(nil), results...)
}

// TestResponseBodyInStdout covers the two output modes that need the body as a
// string: it is only copied for them, so both must still carry it.
func TestResponseBodyInStdout(t *testing.T) {
	body := strings.Repeat("body-content ", 100)

	t.Run("include-response", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {
			options.ResponseInStdout = true
		})
		require.Len(t, results, 1)
		require.Contains(t, results[0].ResponseBody, "body-content")
		require.Equal(t, "text/html", results[0].ContentType)
	})

	t.Run("include-response-base64", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {
			options.Base64ResponseInStdout = true
		})
		require.Len(t, results, 1)
		decoded, err := base64.StdEncoding.DecodeString(results[0].ResponseBody)
		require.NoError(t, err)
		require.Contains(t, string(decoded), "body-content")
	})

	t.Run("no output mode", func(t *testing.T) {
		results := scanBody(t, body, func(options *Options) {})
		require.Len(t, results, 1)
		require.Empty(t, results[0].ResponseBody)
	})
}

func TestBodyPreviewTruncatesByRunes(t *testing.T) {
	tests := []struct {
		name  string
		body  string
		limit int
		strip string
		want  string
	}{
		{name: "cjk plain", body: "\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8", limit: 4, want: "\u65e5\u672c\u8a9e\u30c6"},
		{name: "cjk html stripped", body: "<p>\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8</p>", limit: 4, strip: "html", want: "\u65e5\u672c\u8a9e\u30c6"},
		{name: "cjk shorter than limit", body: "\u65e5", limit: 2, want: "\u65e5"},
		{name: "emoji", body: "\U0001f600\U0001f389\U0001f680", limit: 2, want: "\U0001f600\U0001f389"},
		{name: "ascii", body: "abcdef", limit: 4, want: "abcd"},
		{name: "leading newline", body: "<p>\nhello</p>", limit: 4, strip: "html", want: "hell"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			results := scanBody(t, tc.body, func(options *Options) {
				options.ResponseBodyPreviewSize = tc.limit
				options.StripFilter = tc.strip
			})
			require.Len(t, results, 1)
			require.Equal(t, tc.want, results[0].BodyPreview)
			require.True(t, utf8.ValidString(results[0].BodyPreview))
		})
	}
}
