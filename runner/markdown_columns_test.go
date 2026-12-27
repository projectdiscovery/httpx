package runner

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// The markdown output has tech, wordpress and cpe columns, so a scan that writes one
// has to detect them, as a -json or -csv scan does.
func TestMarkdownOutputDetectsItsColumns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "Apache/2.4.58 (Ubuntu)")
		_, _ = io.WriteString(w, `<html><head><link rel="stylesheet" href="/wp-content/plugins/akismet/akismet.css"></head><body>Apache Tomcat</body></html>`)
	}))
	t.Cleanup(srv.Close)

	tests := []struct {
		name    string
		options func(*Options)
	}{
		{"json", func(o *Options) { o.JSONOutput = true }},
		{"csv", func(o *Options) { o.CSVOutput = true }},
		{"markdown", func(o *Options) { o.MarkDownOutput = true }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got Result
			options := &Options{
				Threads:          1,
				RateLimit:        10,
				Retries:          0,
				Timeout:          5,
				Delay:            -1,
				Methods:          http.MethodGet,
				NoFallbackScheme: true,
				DisableStdout:    true,
				InputTargetHost:  []string{srv.URL},
				OnResult:         func(result Result) { got = result },
			}
			tt.options(options)
			require.NoError(t, options.ValidateOptions())

			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()
			r.RunEnumeration()
			require.NoError(t, r.Err())

			require.NotEmpty(t, got.Technologies, "the %s output has a tech column", tt.name)
			require.NotNil(t, got.WordPress, "the %s output has a wordpress column", tt.name)
			require.NotEmpty(t, got.WordPress.Plugins, "the %s output has a wordpress column", tt.name)
			require.NotEmpty(t, got.CPE, "the %s output has a cpe column", tt.name)
		})
	}
}
