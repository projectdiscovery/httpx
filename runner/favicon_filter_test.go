package runner

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// -ffc and -mfc filter on the favicon hash, so the hash has to be computed for
// them even when -favicon was not given: without it -mfc matched nothing and the
// scan printed nothing, and -ffc filtered nothing.
func TestFaviconFiltersComputeTheHashTheyFilterOn(t *testing.T) {
	icon := testFaviconGIF
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(icon)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><link rel="icon" href="/favicon.ico"></head><body>hi</body></html>`)
	}))
	t.Cleanup(srv.Close)

	scan := func(configure func(*Options)) (int, string) {
		results := 0
		hash := ""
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
			},
		}
		configure(options)
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		require.NoError(t, r.Err())
		return results, hash
	}

	_, hash := scan(func(o *Options) { o.Favicon = true })
	require.NotEmpty(t, hash, "the favicon hash of the fixture")

	filtered, _ := scan(func(o *Options) { o.OutputFilterFavicon = []string{hash} })
	require.Zero(t, filtered, fmt.Sprintf("-ffc %s drops the response", hash))

	matched, _ := scan(func(o *Options) { o.OutputMatchFavicon = []string{hash} })
	require.Equal(t, 1, matched, fmt.Sprintf("-mfc %s keeps the response", hash))
}
