package runner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

	kept, total := requests.snapshot()
	require.Len(t, kept, 3, "the kept list is capped")
	require.Equal(t, 10, total, "the page made 10 requests and that is reported")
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

	_, body, _, _, err := browser.ScreenshotWithBody(srv.URL+"/big", 45*time.Second, 200*time.Millisecond, nil, false, nil, limit)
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

	_, _, requests, total, err := browser.ScreenshotWithBody(srv.URL+"/many", 45*time.Second, 2*time.Second, nil, false, nil, 0)
	require.NoError(t, err)
	require.LessOrEqual(t, len(requests), 50, "the kept list is capped")
	require.Greater(t, total, len(requests), "the count says how many the page made")
}
