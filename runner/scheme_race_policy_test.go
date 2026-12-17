package runner

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/networkpolicy"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// A portless input has no explicit port to compare, so the policy check on the
// alternate has to resolve the port the request will actually use.
func TestAlternateAllowedResolvesTheEffectivePort(t *testing.T) {
	deny80, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80}})
	require.NoError(t, err)
	deny443, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{443}})
	require.NoError(t, err)
	open, err := networkpolicy.New(networkpolicy.Options{})
	require.NoError(t, err)

	parse := func(raw string) *urlutil.URL {
		u, err := urlutil.ParseURL(raw, false)
		require.NoError(t, err)
		return u
	}

	for _, tc := range []struct {
		name   string
		policy *networkpolicy.NetworkPolicy
		input  string
		other  string
		want   bool
	}{
		{"portless input, alternate on an allowed default port", deny80, "example.com", "https://example.com", true},
		{"portless input, alternate on a denied default port", deny80, "example.com", "http://example.com", false},
		{"explicit ports, alternate denied", deny80, "example.com:8443", "http://example.com:80", false},
		{"explicit ports, alternate allowed", deny80, "example.com:8443", "https://example.com:443", true},
		{"portless input, https denied", deny443, "example.com", "https://example.com", false},
		{"no policy filters", open, "example.com", "http://example.com", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: tc.policy}, NetworkPolicy: tc.policy}}
			require.Equal(t, tc.want, r.alternateAllowed(parse(tc.input), parse(tc.other)))
		})
	}
}

// A portless input carries no port for the policy to check, so the endpoint the
// request will use has to be resolved from the scheme.
func TestEndpointAllowedResolvesTheEffectivePort(t *testing.T) {
	deny80, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80}})
	require.NoError(t, err)
	deny443, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{443}})
	require.NoError(t, err)

	parse := func(raw string) *urlutil.URL {
		u, err := urlutil.ParseURL(raw, false)
		require.NoError(t, err)
		return u
	}

	for _, tc := range []struct {
		name   string
		policy *networkpolicy.NetworkPolicy
		url    string
		want   bool
	}{
		{"portless http on a denied port", deny80, "http://example.com", false},
		{"portless https on a denied port", deny443, "https://example.com", false},
		{"portless https on an allowed port", deny80, "https://example.com", true},
		{"explicit port denied", deny80, "http://example.com:80", false},
		{"explicit port allowed", deny80, "http://example.com:8080", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: tc.policy}, NetworkPolicy: tc.policy}}
			require.Equal(t, tc.want, r.endpointAllowed(parse(tc.url)))
		})
	}
}

// Behind a proxy the request reaches the target port the policy never saw, so a
// portless input whose alternate is on a denied default port must not be sent.
func TestProbeSchemesDoesNotSendADeniedPortlessAlternate(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String()+" host="+r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80}})
	require.NoError(t, err)

	options := &Options{Proxy: proxy.URL, Timeout: 2, Retries: 0}
	r, err := New(options)
	require.NoError(t, err)
	r.hp = &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: np}, NetworkPolicy: np}

	hopts := httpx.DefaultOptions
	hopts.Proxy = proxy.URL
	hopts.Timeout = 2 * time.Second
	hopts.CdnCheck = "false"
	hopts.RetryMax = 0
	hopts.NetworkPolicy = np
	hp, err := httpx.New(&hopts)
	require.NoError(t, err)

	url, err := urlutil.ParseURL("https://example.invalid", false)
	require.NoError(t, err)
	target := httpx.Target{Host: "example.invalid"}
	_ = r.probeSchemes(target, &ScanOptions{}, hp, http.MethodGet, url, httpx.HTTPS, httpx.HTTP, 400*time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	for _, request := range seen {
		require.NotContains(t, request, "example.invalid:80", "the denied alternate reached the proxy")
		require.NotContains(t, request, "http://example.invalid/", "the denied alternate reached the proxy")
	}
}
