package runner

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/goflags"
	customport "github.com/projectdiscovery/httpx/common/customports"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// A target on port 443 that does not answer over HTTPS is probed again over
// HTTP on port 80. The retry has to ask for the same page, or the result
// describes the root page of the host under the input of another one.
//
// A proxy carries the requests so that ports 80 and 443 need no listener: a
// CONNECT is the HTTPS attempt, which is refused, and an absolute-URI GET is
// the HTTP one.
func TestSchemeFallbackKeepsTargetPath(t *testing.T) {
	anyScheme := map[int]string{443: httpx.HTTPorHTTPS}
	tests := []struct {
		name       string
		target     string
		ports      map[int]string
		requestURI string
		wantWire   string
		wantURL    string
		wantAuth   string
	}{
		{name: "path", target: "127.0.0.1:443/admin", wantWire: "http://127.0.0.1/admin", wantURL: "http://127.0.0.1:80/admin"},
		{name: "path and query", target: "127.0.0.1:443/admin?tab=users&id=1", wantWire: "http://127.0.0.1/admin?tab=users&id=1", wantURL: "http://127.0.0.1:80/admin?tab=users&id=1"},
		{name: "encoded path", target: "127.0.0.1:443/a%20b%2Fc", wantWire: "http://127.0.0.1/a%20b%2Fc", wantURL: "http://127.0.0.1:80/a%20b%2Fc"},
		{name: "path merged with -path", target: "127.0.0.1:443/api", requestURI: "/admin", wantWire: "http://127.0.0.1/api/admin", wantURL: "http://127.0.0.1:80/api/admin"},
		{name: "userinfo", target: "user:pass@127.0.0.1:443/admin", wantWire: "http://127.0.0.1/admin", wantURL: "http://user:pass@127.0.0.1:80/admin", wantAuth: "Basic dXNlcjpwYXNz"},
		{name: "ipv6 host", target: "[::1]:443/admin", wantWire: "http://[::1]/admin", wantURL: "http://[::1]:80/admin"},
		{name: "port from -ports", target: "127.0.0.1/admin", ports: anyScheme, wantWire: "http://127.0.0.1/admin", wantURL: "http://127.0.0.1:80/admin"},
		{name: "http target and port from -ports", target: "http://127.0.0.1/admin", ports: anyScheme, wantWire: "http://127.0.0.1/admin", wantURL: "http://127.0.0.1:80/admin"},
		{name: "no path", target: "127.0.0.1:443", wantWire: "http://127.0.0.1/", wantURL: "http://127.0.0.1:80"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			oldPorts := customport.Ports
			customport.Ports = tt.ports
			defer func() { customport.Ports = oldPorts }()

			var mu sync.Mutex
			var gotWire, gotAuth string
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				mu.Lock()
				gotWire, gotAuth = r.RequestURI, r.Header.Get("Authorization")
				mu.Unlock()
				_, _ = w.Write([]byte("ok"))
			}))
			defer proxy.Close()

			var results []Result
			options := &Options{
				Methods:         http.MethodGet,
				InputTargetHost: goflags.StringSlice{tt.target},
				RequestURIs:     tt.requestURI,
				Proxy:           proxy.URL,
				DisableStdout:   true,
				Threads:         1,
				RateLimit:       10,
				Timeout:         5,
				Delay:           -1,
				OnResult:        func(r Result) { results = append(results, r) },
			}
			require.NoError(t, options.ValidateOptions())

			r, err := New(options)
			require.NoError(t, err)
			r.RunEnumeration()
			r.Close()

			require.Len(t, results, 1)
			require.NoError(t, results[0].Err)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, tt.wantWire, gotWire)
			require.Equal(t, tt.wantURL, results[0].URL)
			require.Equal(t, tt.wantAuth, gotAuth)
		})
	}
}

// The switch from port 80 to 443 keeps the target too. Neither attempt gets an
// answer here, so the URL of the failed result shows what the retry asked for.
func TestSchemeFallbackToHTTPSKeepsUserinfo(t *testing.T) {
	var mu sync.Mutex
	var connects []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			panic(http.ErrAbortHandler)
		}
		mu.Lock()
		connects = append(connects, r.RequestURI)
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	var results []Result
	options := &Options{
		Methods:         http.MethodGet,
		InputTargetHost: goflags.StringSlice{"user@127.0.0.1:80"},
		Proxy:           proxy.URL,
		Probe:           true,
		DisableStdout:   true,
		Threads:         1,
		RateLimit:       10,
		Timeout:         5,
		Delay:           -1,
		OnResult:        func(r Result) { results = append(results, r) },
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	r.RunEnumeration()
	r.Close()

	require.Len(t, results, 1)
	require.True(t, results[0].Failed)
	require.Equal(t, "https://user@127.0.0.1:443", results[0].URL)
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, connects, "127.0.0.1:443")
}

// The port changes in either direction and the rest of the target stays as it
// was written, escapes included.
func TestWithPort(t *testing.T) {
	tests := []struct {
		target string
		port   string
		want   string
	}{
		{target: "example.com:443", port: "80", want: "example.com:80"},
		{target: "example.com:80", port: "443", want: "example.com:443"},
		{target: "example.com:80/admin?a=1#top", port: "443", want: "example.com:443/admin?a=1#top"},
		{target: "https://example.com:443/admin", port: "80", want: "https://example.com:80/admin"},
		{target: "user:pass@example.com:443/admin", port: "80", want: "user:pass@example.com:80/admin"},
		{target: "[2001:db8::443]:443/admin", port: "80", want: "[2001:db8::443]:80/admin"},
		{target: "example.com:443/?next=example.com:443", port: "80", want: "example.com:80/?next=example.com:443"},
		{target: "example.com:443/a%00b%2Fc%20d", port: "80", want: "example.com:80/a%00b%2Fc%20d"},
		{target: "example.com:443/100%", port: "80", want: "example.com:80/100%"},
		{target: "example.com:443?next=http://example.com:443/", port: "80", want: "example.com:80?next=http://example.com:443/"},
		{target: "example.com:443//admin", port: "80", want: "example.com:80//admin"},
		{target: "//example.com:443/admin", port: "80", want: "//example.com:80/admin"},
		{target: "example.com:443@example.com:443/admin", port: "80", want: "example.com:443@example.com:80/admin"},
		{target: "%D1%81%D0%B0%D0%B9%D1%82.example:443/admin", port: "80", want: "%D1%81%D0%B0%D0%B9%D1%82.example:80/admin"},
	}

	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			require.Equal(t, tt.want, withPort(tt.target, tt.port))
		})
	}
}
