package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// The list a page can grow is capped, and the number it made is still reported.
func TestPageRequestsCapsTheListAndReportsTheTotal(t *testing.T) {
	requests := newPageRequests(3)
	for i := 0; i < 10; i++ {
		id := proto.NetworkRequestID(fmt.Sprintf("r%d", i))
		requests.start(id, NetworkRequest{RequestID: string(id), URL: "https://example.com/" + string(id), StatusCode: -1})
		require.LessOrEqual(t, len(requests.pending), 3, "the in-flight map is capped too")
		requests.respond(id, http.StatusOK)
		requests.finish(id)
	}

	kept, total, dropped := requests.snapshot()
	require.Len(t, kept, 3, "the kept list is capped")
	require.Equal(t, 10, total, "the page made 10 requests and that is reported")
	require.Equal(t, 7, dropped, "the 7 requests the cap did not keep are counted as dropped")
	require.Empty(t, requests.pending, "finished requests leave the in-flight map")
}

// A page that builds a DOM larger than the limit gets cut at the limit, and the
// cut happens in the page, so the scanner never holds more than it asked for.
func TestScreenshotBoundsTheBodyItReturns(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	const limit = 64 * 1024
	mux := http.NewServeMux()
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// the served page is small: the DOM is built in the renderer
		_, _ = fmt.Fprintf(w, `<html><body><div id="x"></div><script>
document.getElementById('x').textContent = 'A'.repeat(%d);
</script></body></html>`, 2*1024*1024)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	browser, err := NewBrowser("", true, nil)
	require.NoError(t, err)
	defer browser.Close()

	_, body, _, _, _, err := browser.ScreenshotWithBody(srv.URL+"/big", 45*time.Second, 200*time.Millisecond, nil, false, nil, limit)
	require.NoError(t, err)
	require.LessOrEqual(t, len(body), limit, "the body is cut at the limit")
	require.True(t, strings.Contains(body, "AAAA"), "the body that comes back is the document")
}

// A page that fires more requests than the cap gets its list cut, and the total
// it made is reported next to the list.
func TestScreenshotCapsCollectedRequests(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	previous := maxHeadlessNetworkRequests
	maxHeadlessNetworkRequests = 50
	defer func() { maxHeadlessNetworkRequests = previous }()

	mux := http.NewServeMux()
	mux.HandleFunc("/many", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><script>
for (let i = 0; i < 200; i++) { fetch('/r?' + i).catch(function(){}); }
</script></body></html>`)
	})
	mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	browser, err := NewBrowser("", true, nil)
	require.NoError(t, err)
	defer browser.Close()

	_, _, requests, total, _, err := browser.ScreenshotWithBody(srv.URL+"/many", 45*time.Second, 2*time.Second, nil, false, nil, 0)
	require.NoError(t, err)
	require.LessOrEqual(t, len(requests), 50, "the kept list is capped")
	require.Greater(t, total, len(requests), "the count says how many the page made")
}

// A page that replaces the built-in the cut uses cannot make the scanner hold
// more than the limit: the cut runs outside the page's own realm.
func TestScreenshotBoundsTheBodyAgainstAPageThatOverridesSlice(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	const limit = 4096
	mux := http.NewServeMux()
	mux.HandleFunc("/hostile", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><head><script>
String.prototype.slice = function () { return String(this); };
</script></head><body><div id="x"></div><script>
document.getElementById('x').textContent = 'A'.repeat(%d);
</script></body></html>`, 512*1024)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	browser, err := NewBrowser("", true, nil)
	require.NoError(t, err)
	defer browser.Close()

	_, body, _, _, _, err := browser.ScreenshotWithBody(srv.URL+"/hostile", 45*time.Second, 200*time.Millisecond, nil, false, nil, limit)
	require.NoError(t, err)
	require.LessOrEqual(t, len(body), limit, "a page that overrides slice still gets cut at the limit")
}

// The limit is a byte limit: a document of multibyte runes, which the page's
// own cut counts in UTF-16 units, comes back within it.
func TestScreenshotBoundsTheBodyInBytes(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	const limit = 4096
	mux := http.NewServeMux()
	mux.HandleFunc("/cjk", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<html><body><div id="x"></div><script>
document.getElementById('x').textContent = '\u4e2d'.repeat(%d);
</script></body></html>`, 64*1024)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	browser, err := NewBrowser("", true, nil)
	require.NoError(t, err)
	defer browser.Close()

	_, body, _, _, _, err := browser.ScreenshotWithBody(srv.URL+"/cjk", 45*time.Second, 200*time.Millisecond, nil, false, nil, limit)
	require.NoError(t, err)
	require.NotEmpty(t, body, "the page text is returned")
	require.Contains(t, body, "\u4e2d", "the body that comes back is the document")
	require.LessOrEqual(t, len(body), limit, "the limit is in bytes, not UTF-16 units")
	require.True(t, utf8.ValidString(body), "the cut does not split a rune")
}

// A redirect reuses the request ID of the request it follows, so at the limit
// its record is updated instead of dropped.
func TestPageRequestsUpdatesARedirectAtTheLimit(t *testing.T) {
	requests := newPageRequests(1)
	requests.start("r1", NetworkRequest{RequestID: "r1", URL: "https://example.com/old", StatusCode: -1})
	require.Len(t, requests.pending, 1)

	requests.start("r1", NetworkRequest{RequestID: "r1", URL: "https://example.com/new", StatusCode: -1})
	require.Len(t, requests.pending, 1, "the redirect does not add an entry")
	require.Equal(t, "https://example.com/new", requests.pending["r1"].URL, "the record follows the redirect")
}
