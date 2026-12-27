package httpx

import (
	"context"
	"net/http"

	"github.com/projectdiscovery/retryablehttp-go"
)

const (
	// HTTP defines the plain http scheme
	HTTP = "http"
	// HTTPS defines the secure http scheme
	HTTPS = "https"
	// HTTPorHTTPS defines both http and https scheme in mutual exclusion
	HTTPorHTTPS = "http|https"
	// HTTPandHTTPS defines both http and https scheme
	HTTPandHTTPS = "http&https"
)

// SupportHTTP2 checks if the target host supports HTTP2. Only the response head
// matters, so bodies are closed without draining: after a 101 the body is the
// connection itself, no timeout covers reading it, and the server may never
// close it.
func (h *HTTPX) SupportHTTP2(protocol, method, targetURL string) bool {
	// http => supports HTTP1.1 => HTTP/2 (H2C)
	if protocol == HTTP {
		ctx, stop := h.withRequestDeadline(context.Background())
		defer stop()
		req, err := retryablehttp.NewRequestWithContext(ctx, method, targetURL, nil)
		if err != nil {
			return false
		}
		req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
		req.Header.Set("Upgrade", "h2c")
		req.Header.Set("HTTP2-Settings", "AAMAAABkAARAAAAAAAIAAAAA")
		httpresp, err := h.client.Do(req)
		if err != nil {
			return false
		}

		_ = httpresp.Body.Close()

		return httpresp.StatusCode == http.StatusSwitchingProtocols
	}

	// attempts a direct http2 connection
	ctx, stop := h.withHTTP2RequestDeadline(context.Background())
	defer stop()
	req, err := http.NewRequestWithContext(ctx, method, targetURL, nil)
	if err != nil {
		return false
	}

	httpresp, err := h.client2.Do(req)
	if err != nil {
		return false
	}

	_ = httpresp.Body.Close()

	return httpresp.Proto == "HTTP/2.0"
}
