package httpx

import (
	"net/http"
	"net/url"
	"testing"
)

// Host names are case-insensitive, so a redirect that only changes the case of
// the host stays on the same host and must be followed with -fhr.
func TestFollowHostRedirectsIgnoresHostCase(t *testing.T) {
	opts := DefaultOptions
	opts.FollowHostRedirects = true
	h, err := New(&opts)
	if err != nil {
		t.Fatal(err)
	}

	mk := func(raw string) *http.Request {
		u, _ := url.Parse(raw)
		return &http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}
	}
	via := []*http.Request{mk("http://example.com/a")}

	if err := h.client.HTTPClient.CheckRedirect(mk("http://EXAMPLE.com/b"), via); err != nil {
		t.Fatalf("redirect to the same host in another case was refused: %v", err)
	}
	if err := h.client.HTTPClient.CheckRedirect(mk("http://other.com/b"), via); err != http.ErrUseLastResponse {
		t.Fatalf("redirect to a different host must be refused, got %v", err)
	}
}
