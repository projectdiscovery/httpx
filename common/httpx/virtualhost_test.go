package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsVirtualHostPreservesRequestHost(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	h, err := New(&Options{})
	if err != nil {
		t.Fatalf("could not create httpx instance: %v", err)
	}
	req, err := h.NewRequest(http.MethodGet, server.URL)
	if err != nil {
		t.Fatalf("could not create request: %v", err)
	}
	originalHost := req.Host

	if _, err := h.IsVirtualHost(req, UnsafeOptions{}); err != nil {
		t.Fatalf("IsVirtualHost error: %v", err)
	}

	// The second probe rewrites req.Host to a random subdomain to detect
	// wildcard vhosts; the caller's request must come back untouched.
	if req.Host != originalHost {
		t.Fatalf("request host mutated by IsVirtualHost: want %q, got %q", originalHost, req.Host)
	}
}
