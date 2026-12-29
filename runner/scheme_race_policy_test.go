package runner

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

// An anchored allow rule matches the bare host, so the hostname has to be
// validated as it is and the effective port checked separately.
func TestEndpointAllowedKeepsAnchoredAllowRules(t *testing.T) {
	np, err := networkpolicy.New(networkpolicy.Options{
		AllowList:    []string{`^example\.com$`},
		DenyPortList: []int{80},
	})
	require.NoError(t, err)

	parse := func(raw string) *urlutil.URL {
		u, err := urlutil.ParseURL(raw, false)
		require.NoError(t, err)
		return u
	}
	r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: np}, NetworkPolicy: np}}

	require.True(t, r.endpointAllowed(parse("https://example.com")),
		"an anchored allow rule has to keep matching the bare host")
	require.False(t, r.endpointAllowed(parse("http://example.com")),
		"the effective port is still checked on its own")
	require.False(t, r.endpointAllowed(parse("https://other.example.org")),
		"the allow rule still decides which host is reachable")
}

// decidePolicy is the whole policy decision for one attempt: send, send on the
// other scheme, skip this attempt, or block the input.
func TestDecidePolicy(t *testing.T) {
	deny80, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80}})
	require.NoError(t, err)
	deny443, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{443}})
	require.NoError(t, err)
	denyBoth, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80, 443}})
	require.NoError(t, err)

	parse := func(raw string) *urlutil.URL {
		u, err := urlutil.ParseURL(raw, false)
		require.NoError(t, err)
		return u
	}

	for _, tc := range []struct {
		name        string
		policy      *networkpolicy.NetworkPolicy
		protocol    string
		inputScheme string
		guessed     bool
		url         string
		wantScheme  string
		want        policyDecision
	}{
		{"allowed endpoint is sent", deny80, httpx.HTTPS, "", true, "https://example.com", httpx.HTTPS, policySend},
		{"guessed scheme denied falls back to the other", deny443, httpx.HTTPS, "", true, "https://example.com", httpx.HTTP, policySendOtherScheme},
		{"guessed plaintext denied falls back to https", deny80, httpx.HTTP, "", true, "http://example.com", httpx.HTTPS, policySendOtherScheme},
		{"input that named the denied scheme is blocked", deny443, httpx.HTTPS, httpx.HTTPS, false, "https://example.com", httpx.HTTPS, policyBlockInput},
		{"a probe attempt on the denied scheme is skipped", deny443, httpx.HTTPS, httpx.HTTP, false, "https://example.com", httpx.HTTPS, policySkipAttempt},
		{"nothing allowed blocks the input", denyBoth, httpx.HTTPS, "", true, "https://example.com", httpx.HTTPS, policyBlockInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: tc.policy}, NetworkPolicy: tc.policy}}
			scheme, decision := r.decidePolicy(tc.protocol, tc.inputScheme, tc.guessed, parse(tc.url))
			require.Equal(t, tc.want, decision)
			require.Equal(t, tc.wantScheme, scheme)
		})
	}
}

// A bare host with an explicit default port whose guessed scheme the policy
// denies moves to the other scheme's default port, as the race and the
// sequential fallback do, and the policy is asked about that port.
func TestPolicySchemeSwitchMovesTheDefaultPort(t *testing.T) {
	onlyHTTPSOn443, err := networkpolicy.New(networkpolicy.Options{
		AllowSchemeList: []string{"https"},
		AllowPortList:   []int{443},
	})
	require.NoError(t, err)
	u, err := urlutil.ParseURL("http://example.com:80", false)
	require.NoError(t, err)
	r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: onlyHTTPSOn443}, NetworkPolicy: onlyHTTPSOn443}}
	scheme, decision := r.decidePolicy(httpx.HTTP, "", true, u)
	require.Equal(t, policySendOtherScheme, decision,
		"https on its own port 443 is allowed, so the input is not blocked")
	require.Equal(t, httpx.HTTPS, scheme)

	onlyHTTPOn80, err := networkpolicy.New(networkpolicy.Options{
		AllowSchemeList: []string{"http"},
		AllowPortList:   []int{80},
	})
	require.NoError(t, err)
	httpsURL, err := urlutil.ParseURL("https://example.com:443", false)
	require.NoError(t, err)
	r = &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: onlyHTTPOn80}, NetworkPolicy: onlyHTTPOn80}}
	scheme, decision = r.decidePolicy(httpx.HTTPS, "", true, httpsURL)
	require.Equal(t, policySendOtherScheme, decision,
		"http on its own port 80 is allowed, so the input is not blocked")
	require.Equal(t, httpx.HTTP, scheme)

	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host+" "+r.URL.String())
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	requests := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(seen, "\n")
	}

	denyHTTP, err := networkpolicy.New(networkpolicy.Options{DenySchemeList: []string{"http"}})
	require.NoError(t, err)
	_, _ = scanTargetsWith(t, []string{"example.invalid:80"}, 2, func(o *Options) {
		o.Proxy = proxy.URL
		o.Networkpolicy = denyHTTP
	})
	require.Contains(t, requests(), "CONNECT example.invalid:443",
		"the https attempt has to go to the https default port, not to :80")
	require.NotContains(t, requests(), "CONNECT example.invalid:80")

	mu.Lock()
	seen = nil
	mu.Unlock()

	denyHTTPS, err := networkpolicy.New(networkpolicy.Options{DenySchemeList: []string{"https"}})
	require.NoError(t, err)
	_, _ = scanTargetsWith(t, []string{"example.invalid:443"}, 2, func(o *Options) {
		o.Proxy = proxy.URL
		o.Networkpolicy = denyHTTPS
	})
	require.Contains(t, requests(), "http://example.invalid/",
		"the plaintext attempt has to go to the http default port, not to :443")
	require.NotContains(t, requests(), ":443")
}

// A bare host whose guessed scheme is denied has to be tried on the scheme the
// policy allows, and an input that names the denied scheme has to be blocked.
func TestDeniedSchemeFallsBackToTheAllowedOne(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String())
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	requests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}

	// Port 443 is denied, so the guessed https attempt cannot be sent and the
	// plaintext one is what the input gets.
	_, _ = scanTargetsWith(t, []string{"example.invalid"}, 2, func(o *Options) {
		o.Proxy = proxy.URL
		o.Exclude = []string{"443"}
	})
	for _, request := range requests() {
		require.NotContains(t, request, "CONNECT", "the denied https attempt was sent")
	}
	require.NotEmpty(t, requests(), "the allowed plaintext attempt has to be sent")

	mu.Lock()
	seen = nil
	mu.Unlock()

	mu.Lock()
	seen = nil
	mu.Unlock()

	// -probe sends the same input on both schemes. The denied https attempt is
	// skipped and the allowed plaintext one still reports, which is the case a
	// bare 127.0.0.1 with -exclude 443 covers.
	_, _ = scanTargetsWith(t, []string{"example.invalid"}, 2, func(o *Options) {
		o.Proxy = proxy.URL
		o.Exclude = []string{"443"}
		o.NoFallback = true
	})
	for _, request := range requests() {
		require.NotContains(t, request, "CONNECT", "the denied https attempt was sent")
	}
	require.NotEmpty(t, requests(), "the allowed plaintext attempt has to be sent")

	mu.Lock()
	seen = nil
	mu.Unlock()

	// The input names https, which the policy denies: nothing may be sent.
	_, _ = scanTargetsWith(t, []string{"https://example.invalid"}, 2, func(o *Options) {
		o.Proxy = proxy.URL
		o.Exclude = []string{"443"}
	})
	require.Empty(t, requests(), "an input whose own scheme is denied must not be sent")
}

// The sequential fallback switches to the other scheme's default port, so a
// policy that denies that endpoint has to stop the retry: the policy would
// otherwise send the request on the scheme this attempt already used.
func TestFallbackAllowedResolvesTheEffectivePort(t *testing.T) {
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
		name     string
		policy   *networkpolicy.NetworkPolicy
		url      string
		protocol string
		want     bool
	}{
		{"portless https, plaintext fallback on a denied port", deny80, "https://example.com", httpx.HTTPS, false},
		{"portless https, plaintext fallback on an allowed port", deny443, "https://example.com", httpx.HTTPS, true},
		{"portless http, tls fallback on a denied port", deny443, "http://example.com", httpx.HTTP, false},
		{"portless http, tls fallback on an allowed port", deny80, "http://example.com", httpx.HTTP, true},
		{"explicit 443, plaintext fallback on the denied default port", deny80, "https://example.com:443", httpx.HTTPS, false},
		{"explicit 80, tls fallback on the denied default port", deny443, "http://example.com:80", httpx.HTTP, false},
		{"explicit high port, fallback on the same port", deny80, "https://example.com:8443", httpx.HTTPS, true},
		{"no policy filters", open, "https://example.com", httpx.HTTPS, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: tc.policy}, NetworkPolicy: tc.policy}}
			require.Equal(t, tc.want, r.fallbackAllowed(parse(tc.url), tc.protocol))
		})
	}
}

// A request that changes state must not be replayed by the sequential fallback
// when the policy denies the scheme it switches to. With -timeout 0 and
// -exclude 80, a failed https attempt was retried on http, the policy switched
// that back to https, and the same POST went out twice.
func TestSequentialFallbackDoesNotReplayADeniedScheme(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String())
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	requests := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}

	// The proxy fails the https attempt, and -exclude 80 denies the plaintext
	// one, so nothing is left to send: the failure is reported once.
	_, _ = scanTargetsWith(t, []string{"example.invalid"}, 0, func(o *Options) {
		o.Proxy = proxy.URL
		o.Exclude = []string{"80"}
		o.Methods = http.MethodPost
		o.RequestBody = "a=1"
	})
	require.Len(t, requests(), 1, "the failed https POST was sent again: %v", requests())

	mu.Lock()
	seen = nil
	mu.Unlock()

	// The same scan without the exclusion keeps the fallback: the plaintext
	// attempt is the one sent after the https one fails.
	_, _ = scanTargetsWith(t, []string{"example.invalid"}, 0, func(o *Options) {
		o.Proxy = proxy.URL
		o.Methods = http.MethodPost
		o.RequestBody = "a=1"
	})
	require.Len(t, requests(), 2, "the allowed fallback was not sent: %v", requests())
	require.Contains(t, requests()[1], "http://example.invalid/", "the fallback has to be the plaintext attempt")
}

// A policy can carry scheme lists, and Validate takes a host, so a scheme the
// policy denies never reaches it: the scheme has to be checked on its own, and
// before the same-port shortcut that lets an alternate through.
func TestPolicySchemeListsAreEnforced(t *testing.T) {
	denyHTTP, err := networkpolicy.New(networkpolicy.Options{DenySchemeList: []string{"http"}})
	require.NoError(t, err)
	allowHTTPS, err := networkpolicy.New(networkpolicy.Options{AllowSchemeList: []string{"https"}})
	require.NoError(t, err)
	open, err := networkpolicy.New(networkpolicy.Options{})
	require.NoError(t, err)

	parse := func(raw string) *urlutil.URL {
		u, err := urlutil.ParseURL(raw, false)
		require.NoError(t, err)
		return u
	}

	for _, tc := range []struct {
		name      string
		policy    *networkpolicy.NetworkPolicy
		url       string
		endpoint  bool
		input     string
		other     string
		alternate bool
	}{
		{"denied scheme", denyHTTP, "http://example.com:8443", false, "", "", false},
		{"allowed scheme", denyHTTP, "https://example.com:8443", true, "", "", true},
		{"denied alternate on the same port", denyHTTP, "", false, "https://example.com:8443", "http://example.com:8443", false},
		{"allowed alternate on the same port", denyHTTP, "", false, "http://example.com:8443", "https://example.com:8443", true},
		{"allow list only", allowHTTPS, "http://example.com:8443", false, "https://example.com:8443", "http://example.com:8443", false},
		{"no scheme lists", open, "http://example.com:8443", true, "https://example.com:8443", "http://example.com:8443", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{hp: &httpx.HTTPX{Options: &httpx.Options{NetworkPolicy: tc.policy}, NetworkPolicy: tc.policy}}
			if tc.url != "" {
				require.Equal(t, tc.endpoint, r.endpointAllowed(parse(tc.url)))
			}
			if tc.input != "" {
				require.Equal(t, tc.alternate, r.alternateAllowed(parse(tc.input), parse(tc.other)))
			}
		})
	}
}

// A policy switch sends the attempt to the other scheme's default port, so the
// failure budget has to follow it: a host listed on both :80 and :443 is one
// endpoint, and a failure counted on :443 must skip the attempt rather than be
// checked against the port the input named.
func TestPolicySwitchCountsTheSwitchedPort(t *testing.T) {
	httpsOnly, err := networkpolicy.New(networkpolicy.Options{AllowSchemeList: []string{"https"}})
	require.NoError(t, err)
	r, err := New(&Options{HostMaxErrors: 1, Timeout: 2, Networkpolicy: httpsOnly})
	require.NoError(t, err)
	defer r.Close()

	// The endpoint the switch reaches is already known to be unresponsive. The
	// key is the one the runner builds for it: the host with the port it will be
	// probed on, then the custom ip.
	switched, err := urlutil.ParseURL("https://pinned.test:443", false)
	require.NoError(t, err)
	require.NoError(t, r.HostErrorsCache.Set(pinnedKey(net.JoinHostPort(switched.Host, switched.Port()), ""), 1))

	// A bare host, so the scheme is the policy's to pick and it moves to https
	// on 443.
	target := httpx.Target{Host: "pinned.test:80"}
	res := r.analyze(r.hp, httpx.HTTPorHTTPS, target, http.MethodGet, targetLine{Target: target.Host}, &r.scanopts)
	require.ErrorContains(t, res.Err, "previously unresponsive",
		"the budget of :443, the port the switch tries, decides whether this attempt is sent")
}
