package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func makeBurpExportXML(urls ...string) string {
	xml := `<?xml version="1.0"?><items burpVersion="2023.1">`
	for _, u := range urls {
		xml += fmt.Sprintf(`<item><url><![CDATA[%s]]></url><request base64="false"></request><response base64="false"></response></item>`, u)
	}
	xml += `</items>`
	return xml
}

// TestInputModeWithGlobPattern verifies that -im burp parses each file matched
// by a glob pattern in -l instead of reading raw XML lines as targets, in both
// sorted and -stream modes.
func TestInputModeWithGlobPattern(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	firstURL := srv.URL + "/from-first"
	sharedURL := srv.URL + "/shared"
	secondURL := srv.URL + "/from-second"

	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "export1.xml"),
		[]byte(makeBurpExportXML(firstURL, sharedURL)),
		0o600,
	))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "export2.xml"),
		[]byte(makeBurpExportXML(sharedURL, secondURL)),
		0o600,
	))

	pattern := filepath.Join(dir, "*.xml")
	expected := []string{firstURL, sharedURL, secondURL}

	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "sorted", true: "stream"}[stream], func(t *testing.T) {
			var (
				mu   sync.Mutex
				urls []string
			)
			options := &Options{
				Threads:   1,
				RateLimit: 100,
				Retries:   0,
				Timeout:   5,
				Methods:   http.MethodGet,
				Delay:     -1,
				Stream:    stream,
				InputFile: pattern,
				InputMode: "burp",
				OnResult: func(r Result) {
					if r.Err != nil || r.URL == "" {
						return
					}
					mu.Lock()
					urls = append(urls, r.URL)
					mu.Unlock()
				},
			}
			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()
			r.RunEnumeration()

			mu.Lock()
			defer mu.Unlock()
			require.ElementsMatch(t, expected, urls,
				"every unique URL across glob-matched burp XML files must be probed")
		})
	}
}
