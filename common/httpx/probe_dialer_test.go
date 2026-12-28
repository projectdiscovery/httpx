package httpx

import "testing"

func TestProbeDialerRoute(t *testing.T) {
	proxied := DefaultOptions
	proxied.Proxy = "http://127.0.0.1:1"
	h, err := New(&proxied)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Close)

	direct := DefaultOptions
	hDirect, err := New(&direct)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(hDirect.Close)

	// ProxyFromEnvironment never proxies loopback, so this is a direct route
	t.Run("no proxy uses the shared dialer", func(t *testing.T) {
		d, err := hDirect.ProbeDialer("https://127.0.0.1/")
		if err != nil || d != hDirect.Dialer {
			t.Fatalf("expected the shared dialer, got %v, %v", d, err)
		}
	})

	t.Run("unparseable url is an error", func(t *testing.T) {
		d, err := h.ProbeDialer("https://bad host\x7f/")
		if err == nil || d != nil {
			t.Fatalf("expected an error and no dialer, got %v, %v", d, err)
		}
	})
}
