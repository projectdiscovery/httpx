package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// newUnsafePolicyClient returns an -unsafe client whose network policy denies
// the given port.
func newUnsafePolicyClient(t *testing.T, deniedPort int) *HTTPX {
	t.Helper()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{deniedPort}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	return client
}

func serverPort(t *testing.T, server *httptest.Server) int {
	t.Helper()

	_, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portText)
	require.NoError(t, err)

	return port
}

// TestUnsafeRedirect_NetworkPolicyBlocksDeniedHop covers a target that
// redirects to an address the network policy denies. The hop must not be
// sent.
func TestUnsafeRedirect_NetworkPolicyBlocksDeniedHop(t *testing.T) {
	var deniedHits atomic.Int32
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, denied.URL+"/internal", http.StatusFound)
	}))
	defer allowed.Close()

	client := newUnsafePolicyClient(t, serverPort(t, denied))

	req, err := retryablehttp.NewRequest(http.MethodGet, allowed.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.Zero(t, deniedHits.Load(), "the redirect hop reached an address the network policy denies")
	// Like the default client, the redirect that could not be followed is
	// reported instead of the whole result being dropped.
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
}

// TestUnsafe_NetworkPolicyBlocksDeniedTarget covers a plain HTTP -unsafe
// request sent straight to a denied address.
func TestUnsafe_NetworkPolicyBlocksDeniedTarget(t *testing.T) {
	var deniedHits atomic.Int32
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	client := newUnsafePolicyClient(t, serverPort(t, denied))

	req, err := retryablehttp.NewRequest(http.MethodGet, denied.URL+"/", nil)
	require.NoError(t, err)

	_, err = client.Do(req, UnsafeOptions{})
	require.Error(t, err)
	require.Zero(t, deniedHits.Load(), "the request reached an address the network policy denies")
}

// TestUnsafeRedirect_NetworkPolicyAllowsPermittedHop makes sure a policy that
// does not deny the redirect target still lets the hop through.
func TestUnsafeRedirect_NetworkPolicyAllowsPermittedHop(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/next", http.StatusFound)
	}))
	defer start.Close()

	// Deny a port that neither server listens on.
	unused, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	unusedPort := unused.Addr().(*net.TCPAddr).Port
	require.NoError(t, unused.Close())

	client := newUnsafePolicyClient(t, unusedPort)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, int32(1), targetHits.Load())
}

// TestUnsafeRedirect_NetworkPolicyBlocksDeniedHTTPSHop covers the same
// redirect over HTTPS, where the unsafe dialer had no policy at all.
func TestUnsafeRedirect_NetworkPolicyBlocksDeniedHTTPSHop(t *testing.T) {
	var deniedHits atomic.Int32
	denied := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		deniedHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	allowed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, denied.URL+"/internal", http.StatusFound)
	}))
	defer allowed.Close()

	client := newUnsafePolicyClient(t, serverPort(t, denied))

	req, err := retryablehttp.NewRequest(http.MethodGet, allowed.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.Zero(t, deniedHits.Load(), "the HTTPS redirect hop reached an address the network policy denies")
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
}

// TestUnsafeRedirect_NetworkPolicyBlocksDeniedScheme covers a policy that
// denies a scheme. The dialer never sees the scheme, so each hop's URL is
// checked before it is sent.
func TestUnsafeRedirect_NetworkPolicyBlocksDeniedScheme(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()

	start := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/downgraded", http.StatusFound)
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenySchemeList: []string{"http"}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.Zero(t, plainHits.Load(), "the redirect downgraded to a scheme the network policy denies")
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
}

// TestSchemeAllowed_KeepsHostAllowRules covers a policy with both a scheme
// list and a host allow rule. Validate on the full URL matches the rule
// against the whole URL and refuses an allowed host, so only the scheme is
// checked before the dial.
func TestSchemeAllowed_KeepsHostAllowRules(t *testing.T) {
	np, err := networkpolicy.New(networkpolicy.Options{
		AllowList:       []string{`^example\.com$`},
		AllowSchemeList: []string{"http"},
	})
	require.NoError(t, err)

	require.True(t, np.Validate("example.com"))
	require.True(t, schemeAllowed(np, "http://example.com/"))
	require.True(t, schemeAllowed(np, "HTTP://example.com/"))
	require.False(t, schemeAllowed(np, "ftp://example.com/"))

	deny, err := networkpolicy.New(networkpolicy.Options{DenySchemeList: []string{"http"}})
	require.NoError(t, err)
	require.False(t, schemeAllowed(deny, "http://example.com/"))
	require.True(t, schemeAllowed(deny, "https://example.com/"))
	// rawhttp sends ftp:// as plain HTTP, so it must not slip past a deny on http.
	require.False(t, schemeAllowed(deny, "ftp://127.0.0.1:8080/internal"))

	require.True(t, schemeAllowed(nil, "http://example.com/"))

	// A reference without a scheme is sent over plain HTTP.
	httpsOnly, err := networkpolicy.New(networkpolicy.Options{AllowSchemeList: []string{"https"}})
	require.NoError(t, err)
	require.False(t, schemeAllowed(httpsOnly, "localhost:8080/internal"))
	require.True(t, schemeAllowed(httpsOnly, "https://localhost:8080/internal"))
}

// TestSchemeAllowed_SchemeLessURLWithQuery covers a scheme-less URL whose
// query contains a URL, so the query's :// must not be read as the scheme.
func TestSchemeAllowed_SchemeLessURLWithQuery(t *testing.T) {
	httpOnly, err := networkpolicy.New(networkpolicy.Options{AllowSchemeList: []string{"http"}})
	require.NoError(t, err)

	require.True(t, schemeAllowed(httpOnly, "localhost:8080/next?u=http://example.com"))
	require.True(t, schemeAllowed(httpOnly, "localhost:8080/next?u=https://example.com"))
	require.True(t, schemeAllowed(httpOnly, "http://localhost:8080/next?u=http://example.com"))
	require.False(t, schemeAllowed(httpOnly, "https://localhost:8080/next?u=http://example.com"))
	require.False(t, schemeAllowed(httpOnly, "ftp://localhost:8080/next"))
}

// TestUnsafeRedirect_DeniedHopKeepsBodyWithoutLimit covers a client with no
// body size limit. The redirect reported for a denied hop keeps its body.
func TestUnsafeRedirect_DeniedHopKeepsBodyWithoutLimit(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("hello"))
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{serverPort(t, denied)}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np
	options.MaxResponseBodySizeToRead = 0

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "hello", string(resp.Data))
}

// TestUnsafeRedirect_DeniedHopKeepsGzippedBody covers a gzip-encoded
// redirect whose decoded body is shorter than its compressed length.
func TestUnsafeRedirect_DeniedHopKeepsGzippedBody(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, err := zw.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	require.Greater(t, compressed.Len(), len("hello"))

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(compressed.Len()))
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write(compressed.Bytes())
	}))
	defer start.Close()

	client := newUnsafePolicyClient(t, serverPort(t, denied))

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "hello", string(resp.Data))
}

// TestUnsafeRedirect_DeniedHopTruncatesBodyToLimit covers the body cap on a
// redirect response reported after a denied hop.
func TestUnsafeRedirect_DeniedHopTruncatesBodyToLimit(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("hello"))
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{serverPort(t, denied)}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np
	options.MaxResponseBodySizeToRead = 3

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "hel", string(resp.Data))
}

// TestUnsafeRedirect_DeniedHopBoundsSavedBody covers the saved redirect body
// when the read limit is zero or larger than the bound.
func TestUnsafeRedirect_DeniedHopBoundsSavedBody(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2*maxSavedRedirectBody))
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{serverPort(t, denied)}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np
	options.MaxResponseBodySizeToRead = 0

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Len(t, resp.Data, maxSavedRedirectBody)
}

// TestRedirect_DeniedHopKeepsBodyWithoutLimit covers the default client with
// no body size limit. The redirect reported for a denied hop keeps its body.
func TestRedirect_DeniedHopKeepsBodyWithoutLimit(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("hello"))
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{serverPort(t, denied)}})
	require.NoError(t, err)

	options := DefaultOptions
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np
	options.MaxResponseBodySizeToRead = 0

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
	require.NoError(t, err)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "hello", string(resp.Data))
}

// TestRedirect_DeniedHopBoundsSavedBody covers the default client: the body
// kept for a denied hop is capped, whatever the read limit.
func TestRedirect_DeniedHopBoundsSavedBody(t *testing.T) {
	denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer denied.Close()

	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", denied.URL+"/internal")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 2*maxSavedRedirectBody))
	}))
	defer start.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{serverPort(t, denied)}})
	require.NoError(t, err)

	for _, limit := range []int64{0, 1 << 20} {
		options := DefaultOptions
		options.FollowRedirects = true
		options.CdnCheck = "false"
		options.Timeout = 5 * time.Second
		options.RetryMax = 0
		options.NetworkPolicy = np
		options.MaxResponseBodySizeToRead = limit

		client, err := New(&options)
		require.NoError(t, err)

		req, err := retryablehttp.NewRequest(http.MethodGet, start.URL+"/start", nil)
		require.NoError(t, err)

		resp, err := client.Do(req, UnsafeOptions{})
		client.Close()
		require.NoError(t, err)
		require.Equal(t, http.StatusFound, resp.StatusCode)
		require.Len(t, resp.Data, maxSavedRedirectBody)
	}
}

// TestUnsafe_CloseClosesUnsafeDialer makes sure HTTPX.Close releases the
// unsafe dialer and the DNS entries it cached.
func TestUnsafe_CloseClosesUnsafeDialer(t *testing.T) {
	dnsAddr := startTestDNS(t, "127.0.0.1")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	np, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{1}})
	require.NoError(t, err)

	options := DefaultOptions
	options.Unsafe = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.NetworkPolicy = np
	options.Resolvers = []string{dnsAddr}

	client, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(client.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://pinned.test:"+strconv.Itoa(serverPort(t, server))+"/", nil)
	require.NoError(t, err)
	_, err = client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, client.unsafeDialer)
	_, err = client.unsafeDialer.GetDNSDataFromCache("pinned.test")
	require.NoError(t, err, "the unsafe dialer did not resolve the name")

	retryDialer := client.getUnsafeRetryDialer()
	require.NotNil(t, retryDialer)
	conn, err := retryDialer.Dial(context.Background(), "tcp", "pinned.test:"+strconv.Itoa(serverPort(t, server)))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	_, err = retryDialer.GetDNSDataFromCache("pinned.test")
	require.NoError(t, err, "the unsafe retry dialer did not resolve the name")

	client.Close()
	_, err = client.unsafeDialer.GetDNSDataFromCache("pinned.test")
	require.Error(t, err, "HTTPX.Close did not close the unsafe dialer")
	_, err = retryDialer.GetDNSDataFromCache("pinned.test")
	require.Error(t, err, "HTTPX.Close did not close the unsafe retry dialer")
}

// TestNetworkPolicyHasFilters covers nil, empty and restrictive policies.
func TestNetworkPolicyHasFilters(t *testing.T) {
	require.False(t, NetworkPolicyHasFilters(nil))

	empty, err := networkpolicy.New(networkpolicy.Options{})
	require.NoError(t, err)
	require.False(t, NetworkPolicyHasFilters(empty))

	restricted, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{8080}})
	require.NoError(t, err)
	require.True(t, NetworkPolicyHasFilters(restricted))
}

// TestUnsafe_CustomResolversWithNetworkPolicy covers -r in unsafe mode. A
// name that only the custom resolver knows must resolve, over HTTP and HTTPS,
// and the policy must judge the address it resolves to, so a private address
// behind a public-looking name is still denied.
func TestUnsafe_CustomResolversWithNetworkPolicy(t *testing.T) {
	dnsAddr := startTestDNS(t, "127.0.0.1")

	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	for _, tc := range []struct {
		name   string
		policy networkpolicy.Options
		allow  bool
	}{
		// a rule that does not match makes plain HTTP use the unsafe dialer too
		{name: "unused port denied", policy: networkpolicy.Options{DenyPortList: []int{1}}, allow: true},
		{name: "resolved address denied", policy: networkpolicy.Options{DenyList: []string{"127.0.0.1"}}, allow: false},
	} {
		for _, server := range []*httptest.Server{plain, secure} {
			scheme := "http"
			if server == secure {
				scheme = "https"
			}
			t.Run(tc.name+"/"+scheme, func(t *testing.T) {
				np, err := networkpolicy.New(tc.policy)
				require.NoError(t, err)

				options := DefaultOptions
				options.Unsafe = true
				options.CdnCheck = "false"
				options.Timeout = 5 * time.Second
				options.RetryMax = 0
				options.NetworkPolicy = np
				options.Resolvers = []string{dnsAddr}
				client, err := New(&options)
				require.NoError(t, err)
				t.Cleanup(client.Close)

				hits.Store(0)
				target := scheme + "://pinned.test:" + strconv.Itoa(serverPort(t, server)) + "/"
				req, err := retryablehttp.NewRequest(http.MethodGet, target, nil)
				require.NoError(t, err)
				resp, err := client.Do(req, UnsafeOptions{})
				if tc.allow {
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, resp.StatusCode)
					require.EqualValues(t, 1, hits.Load(), "the custom resolver's answer was not used")
				} else {
					require.Error(t, err)
					require.Zero(t, hits.Load(), "a name resolving to a denied address was reached")
				}
			})
		}
	}
}
