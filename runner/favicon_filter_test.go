package runner

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// -ffc and -mfc filter on the favicon hash, so the hash has to be computed for
// them even when -favicon was not given: without it -mfc matched nothing and the
// scan printed nothing, and -ffc filtered nothing.
func TestFaviconFiltersComputeTheHashTheyFilterOn(t *testing.T) {
	icon := testFaviconGIF
	var served atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(icon)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><link rel="icon" href="/favicon.ico"></head><body>hi</body></html>`)
	}))
	t.Cleanup(srv.Close)

	type scanResult struct {
		results int
		hash    string
		str     string
		served  int32
	}
	scan := func(configure func(*Options)) scanResult {
		results := 0
		hash := ""
		str := ""
		options := &Options{
			Threads:                   1,
			RateLimit:                 10,
			Retries:                   0,
			Timeout:                   5,
			Delay:                     -1,
			Methods:                   http.MethodGet,
			NoFallbackScheme:          true,
			DisableStdout:             true,
			InputTargetHost:           []string{srv.URL},
			MaxResponseBodySizeToRead: 1 << 20,
			MaxResponseBodySizeToSave: 1 << 20,
			OnResult: func(result Result) {
				results++
				hash = result.FavIconMMH3
				str = result.str
			},
		}
		configure(options)
		require.NoError(t, options.ValidateOptions())
		served.Store(0)
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())
		require.Positive(t, served.Load(), "the scan reached the fixture server")
		return scanResult{results: results, hash: hash, str: str, served: served.Load()}
	}

	withFavicon := scan(func(o *Options) { o.Favicon = true })
	hash := withFavicon.hash
	require.NotEmpty(t, hash, "the favicon hash of the fixture")
	require.Contains(t, withFavicon.str, hash, "-favicon prints the hash")

	filtered := scan(func(o *Options) { o.OutputFilterFavicon = []string{hash} })
	require.Zero(t, filtered.results, fmt.Sprintf("-ffc %s drops the response", hash))

	kept := scan(func(o *Options) { o.OutputFilterFavicon = []string{"0"} })
	require.Equal(t, 1, kept.results, "-ffc with another hash keeps the response")
	require.NotContains(t, kept.str, "[", "-ffc does not print the hash it filtered on")

	matched := scan(func(o *Options) { o.OutputMatchFavicon = []string{hash} })
	require.Equal(t, 1, matched.results, fmt.Sprintf("-mfc %s keeps the response", hash))
	require.NotContains(t, matched.str, "[", "-mfc does not print the hash it matched on")
}
