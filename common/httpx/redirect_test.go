package httpx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// mockAuthProvider is a simple in-memory AuthProvider for tests
type mockAuthProvider struct {
	strategies map[string][]authx.AuthStrategy
}

func (m *mockAuthProvider) LookupAddr(addr string) []authx.AuthStrategy {
	return m.strategies[addr]
}

func (m *mockAuthProvider) LookupURL(u *url.URL) []authx.AuthStrategy {
	host := u.Hostname()
	if s, ok := m.strategies[host]; ok {
		return s
	}
	return m.strategies[u.Host]
}

func (m *mockAuthProvider) LookupURLX(u *urlutil.URL) []authx.AuthStrategy {
	host := u.Host
	if s, ok := m.strategies[host]; ok {
		return s
	}
	return nil
}

func TestRedirect_CustomCookies_NotLeakedToOtherHost(t *testing.T) {
	var targetCookieReceived string

	// Target server (different host)
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCookieReceived = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("target ok"))
	}))
	defer targetServer.Close()

	// Initial server redirects to targetServer
	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	options := DefaultOptions
	options.FollowRedirects = true
	options.Timeout = 5 * time.Second
	options.CustomHeaders = map[string][]string{
		"Cookie": {"session=secret123"},
	}

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", strings.Replace(initialServer.URL, "127.0.0.1", "localhost", 1), nil)
	require.NoError(t, err)
	client.SetCustomHeaders(req, client.CustomHeaders)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Verify the target server did NOT receive the custom cookie
	require.Empty(t, targetCookieReceived, "custom cookie should not be leaked on redirect to different host")
}

func TestRedirect_CustomCookies_PreservedOnSameHost(t *testing.T) {
	var targetCookieReceived string

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, ts.URL+"/target", http.StatusFound)
			return
		}
		targetCookieReceived = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	options := DefaultOptions
	options.FollowRedirects = true
	options.Timeout = 5 * time.Second
	options.CustomHeaders = map[string][]string{
		"Cookie": {"session=secret123"},
	}

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL+"/redirect", nil)
	require.NoError(t, err)
	client.SetCustomHeaders(req, client.CustomHeaders)

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Verify the same-host target DID receive the custom cookie
	require.Contains(t, targetCookieReceived, "session=secret123", "custom cookie should be preserved on same host redirect")
}

func TestRedirect_AuthProvider_HeadersAppliedPerHostRules(t *testing.T) {
	var targetAuthHeaderReceived string

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAuthHeaderReceived = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("target ok"))
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	initialHost := initialServer.Listener.Addr().String()
	targetHost := targetServer.Listener.Addr().String()
	initialHostname := strings.Split(initialHost, ":")[0]
	targetHostname := strings.Split(targetHost, ":")[0]

	// Configure mock auth provider:
	// initialServer has secret "initial-secret", targetServer has secret "target-secret"
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			initialHost: {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "initial-secret"}},
				}),
			},
			initialHostname: {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "initial-secret"}},
				}),
			},
			targetHost: {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "target-secret"}},
				}),
			},
			targetHostname: {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "target-secret"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)

	// Apply initial strategies
	if strategies := mockAuth.LookupURL(req.URL.URL); len(strategies) > 0 {
		for _, s := range strategies {
			s.ApplyOnRR(req)
		}
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// The target host must receive target-secret, NOT initial-secret!
	require.Equal(t, "target-secret", targetAuthHeaderReceived, "redirect host should receive its own auth secret")
}

func TestRedirect_QueryAuth_TargetParamPreserved(t *testing.T) {
	var targetQueryToken string

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetQueryToken = r.URL.Query().Get("token")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL+"?token=target-token", http.StatusFound)
	}))
	defer initialServer.Close()

	initialHost := initialServer.Listener.Addr().String()

	// Initial server has a query auth strategy for "token"
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			initialHost: {
				authx.NewQueryAuthStrategy(&authx.Secret{
					Params: []authx.KV{{Key: "token", Value: "initial-token"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)

	if strategies := mockAuth.LookupURL(req.URL.URL); len(strategies) > 0 {
		for _, s := range strategies {
			s.ApplyOnRR(req)
		}
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Target token provided by Location redirect must be preserved
	require.Equal(t, "target-token", targetQueryToken)
}

// A -H cookie that shares its name with a secret-file cookie must survive a
// same-host redirect to a URL the secret does not cover: the secret cleanup
// removes cookies by name, and the -H cookie has to come back after it.
func TestRedirect_CustomCookie_KeptWhenSameNameSecretRemoved(t *testing.T) {
	var targetCookies []*http.Cookie
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	// the secret covers only the initial server's host:port
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			initialServer.Listener.Addr().String(): {
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "shared", Value: "SECRET-VALUE"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{
		"Cookie": {"shared=H-VALUE"},
	}

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)
	client.SetCustomHeaders(req, client.CustomHeaders)
	for _, s := range mockAuth.LookupURL(req.URL.URL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	var values []string
	for _, c := range targetCookies {
		if c.Name == "shared" {
			values = append(values, c.Value)
		}
	}
	require.Equal(t, []string{"H-VALUE"}, values, "redirect target cookies: %v", targetCookies)
}

func TestUnsafeRedirect_HeaderScope(t *testing.T) {
	var targetCookie, targetAuth string
	var initialCookie, initialAuth string

	var initialServer *httptest.Server
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/back" {
			backURL := strings.Replace(initialServer.URL, "127.0.0.1", "localhost", 1) + "/target"
			http.Redirect(w, r, backURL, http.StatusFound)
			return
		}
		targetCookie = r.Header.Get("Cookie")
		targetAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	initialServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-target":
			http.Redirect(w, r, targetServer.URL+"/target", http.StatusFound)
		case "/to-back":
			http.Redirect(w, r, targetServer.URL+"/back", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "/target", http.StatusFound)
		default:
			initialCookie = r.Header.Get("Cookie")
			initialAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer initialServer.Close()

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.CustomHeaders = map[string][]string{
		"Cookie":        {"session=secret123"},
		"Authorization": {"Bearer secret-token"},
	}
	client, err := New(&options)
	require.NoError(t, err)
	defer client.Dialer.Close()

	initialLocalhost := strings.Replace(initialServer.URL, "127.0.0.1", "localhost", 1)

	t.Run("other host drops custom headers", func(t *testing.T) {
		targetCookie, targetAuth = "", ""
		req, err := retryablehttp.NewRequest(http.MethodGet, initialLocalhost+"/to-target", nil)
		require.NoError(t, err)
		client.SetCustomHeaders(req, client.CustomHeaders)

		resp, err := client.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Empty(t, targetCookie)
		require.Empty(t, targetAuth)
	})

	t.Run("return to initial host keeps custom headers", func(t *testing.T) {
		targetCookie, targetAuth = "", ""
		initialCookie, initialAuth = "", ""
		req, err := retryablehttp.NewRequest(http.MethodGet, initialLocalhost+"/to-back", nil)
		require.NoError(t, err)
		client.SetCustomHeaders(req, client.CustomHeaders)

		resp, err := client.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Empty(t, targetCookie)
		require.Empty(t, targetAuth)
		require.Contains(t, initialCookie, "session=secret123")
		require.Equal(t, "Bearer secret-token", initialAuth)
	})

	t.Run("same host keeps custom headers", func(t *testing.T) {
		initialCookie, initialAuth = "", ""
		req, err := retryablehttp.NewRequest(http.MethodGet, initialServer.URL+"/same", nil)
		require.NoError(t, err)
		client.SetCustomHeaders(req, client.CustomHeaders)

		resp, err := client.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.Contains(t, initialCookie, "session=secret123")
		require.Equal(t, "Bearer secret-token", initialAuth)
	})
}

func TestUnsafeRedirect_AuthProviderPerHost(t *testing.T) {
	var initialSecret, targetSecret string
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		initialSecret = r.Header.Get("X-Initial-Secret")
		targetSecret = r.Header.Get("X-Target-Secret")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"localhost": {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Initial-Secret", Value: "initial"}},
				}),
			},
			"127.0.0.1": {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Target-Secret", Value: "target"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.Unsafe = true
	options.FollowRedirects = true
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	options.AuthProvider = mockAuth
	client, err := New(&options)
	require.NoError(t, err)
	defer client.Dialer.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, strings.Replace(initialServer.URL, "127.0.0.1", "localhost", 1), nil)
	require.NoError(t, err)
	for _, strategy := range mockAuth.LookupURL(req.URL.URL) {
		strategy.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Empty(t, initialSecret, "initial host secret should be removed on redirect")
	require.Equal(t, "target", targetSecret, "redirect host should receive its own secret")
}

// In unsafe mode the runner stores a -H line as the raw "Name: value" header
// key. Cross-host redirects must drop those keys too, leaving other raw lines.
func TestUnsafeRedirect_RawCredentialHeadersDropped(t *testing.T) {
	h := &HTTPX{Options: &Options{Unsafe: true}}
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://a.example/", nil)
	require.NoError(t, err)
	headers := map[string][]string{
		"Cookie: session=secret":  {""},
		"Authorization: Bearer x": {""},
		"X-Keep: yes":             {""},
	}
	h.SetCustomHeaders(req, headers)

	next, _ := h.unsafeRedirectHeaders(context.Background(), req.Header, "a.example", nil, "http://b.example/next")
	require.False(t, HasHeader(next, "Cookie"), "raw Cookie line should be dropped: %v", next)
	require.False(t, HasHeader(next, "Authorization"), "raw Authorization line should be dropped: %v", next)
	require.True(t, HasHeader(next, "X-Keep"), "unrelated raw header should stay: %v", next)

	same, _ := h.unsafeRedirectHeaders(context.Background(), req.Header, "a.example", nil, "http://a.example/next")
	require.True(t, HasHeader(same, "Cookie"))
	require.True(t, HasHeader(same, "Authorization"))
	require.True(t, HasHeader(same, "X-Keep"))
}

func TestUnsafeRedirect_CustomCookieRestoredAfterSecretRemoval(t *testing.T) {
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"b.example": {
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "session", Value: "secret"}},
				}),
			},
		},
	}
	options := DefaultOptions
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{"Cookie": {"session=custom"}}
	options.parseCustomCookies()
	h := &HTTPX{Options: &options}
	headers := http.Header{"Cookie": {"session=custom"}}
	prevA, err := urlutil.ParseURL("http://a.example/one", true)
	require.NoError(t, err)
	prevB, err := urlutil.ParseURL("http://b.example/two", true)
	require.NoError(t, err)
	previous := []*url.URL{prevA.URL, prevB.URL}

	next, _ := h.unsafeRedirectHeaders(context.Background(), headers, "a.example", previous, "http://a.example/three")
	require.Equal(t, []string{"session=custom"}, next.Values("Cookie"))

	mockAuth.strategies["a.example"] = []authx.AuthStrategy{
		authx.NewCookiesAuthStrategy(&authx.Secret{
			Cookies: []authx.Cookie{{Key: "session", Value: "from-secret"}},
		}),
	}
	next, _ = h.unsafeRedirectHeaders(context.Background(), headers, "a.example", previous, "http://a.example/three")
	require.Equal(t, []string{"session=from-secret"}, next.Values("Cookie"))
}

func TestUnsafeRedirect_RawCustomCookieRestoredAfterSecretRemoval(t *testing.T) {
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"a.example": {
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "session", Value: "secret"}},
				}),
			},
		},
	}
	options := DefaultOptions
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{"Cookie: session=custom": {""}}
	options.parseCustomCookies()
	require.Len(t, options.customCookies, 1)
	h := &HTTPX{Options: &options}
	headers := http.Header{"Cookie: session=custom": {""}}
	prevA, err := urlutil.ParseURL("http://a.example/one", true)
	require.NoError(t, err)

	next, _ := h.unsafeRedirectHeaders(context.Background(), headers, "a.example", []*url.URL{prevA.URL}, "http://sub.a.example/two")
	require.Equal(t, []string{"session=custom"}, next.Values("Cookie"))

	mockAuth.strategies["sub.a.example"] = []authx.AuthStrategy{
		authx.NewCookiesAuthStrategy(&authx.Secret{
			Cookies: []authx.Cookie{{Key: "session", Value: "dest"}},
		}),
	}
	next, _ = h.unsafeRedirectHeaders(context.Background(), headers, "a.example", []*url.URL{prevA.URL}, "http://sub.a.example/two")
	require.Equal(t, []string{"session=dest"}, next.Values("Cookie"))
}

func TestUnsafeRedirect_DestinationCookieReplacesCustom(t *testing.T) {
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"sub.a.example": {
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "session", Value: "dest"}},
				}),
			},
		},
	}
	options := DefaultOptions
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{"Cookie": {"session=custom; theme=dark"}}
	options.parseCustomCookies()
	h := &HTTPX{Options: &options}
	headers := http.Header{"Cookie": {"session=custom; theme=dark"}}
	prevA, err := urlutil.ParseURL("http://a.example/one", true)
	require.NoError(t, err)

	next, _ := h.unsafeRedirectHeaders(context.Background(), headers, "a.example", []*url.URL{prevA.URL}, "http://sub.a.example/two")
	require.Len(t, next.Values("Cookie"), 1, "cookie header: %v", next.Values("Cookie"))
	cookies := (&http.Request{Header: next}).Cookies()
	values := make(map[string][]string)
	for _, cookie := range cookies {
		values[cookie.Name] = append(values[cookie.Name], cookie.Value)
	}
	require.Equal(t, []string{"dest"}, values["session"])
	require.Equal(t, []string{"dark"}, values["theme"])
}

func TestUnsafeRedirect_CustomAuthorizationKeptOnReturn(t *testing.T) {
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"b.example": {
				authx.NewBasicAuthStrategy(&authx.Secret{Username: "user", Password: "pass"}),
			},
		},
	}
	options := DefaultOptions
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{"Authorization": {"Bearer custom"}}
	options.parseCustomCookies()
	h := &HTTPX{Options: &options}
	headers := http.Header{"Authorization": {"Bearer custom"}}
	prevA, err := urlutil.ParseURL("http://a.example/one", true)
	require.NoError(t, err)
	prevB, err := urlutil.ParseURL("http://b.example/two", true)
	require.NoError(t, err)

	next, _ := h.unsafeRedirectHeaders(context.Background(), headers, "a.example", []*url.URL{prevA.URL, prevB.URL}, "http://a.example/three")
	require.Equal(t, []string{"Bearer custom"}, next.Values("Authorization"))
}

func TestUnsafeRedirect_RawCredentialHeadersReplaced(t *testing.T) {
	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"sub.a.example": {
				authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "secret"}),
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "session", Value: "dest"}},
				}),
			},
		},
	}
	options := DefaultOptions
	options.Unsafe = true
	options.AuthProvider = mockAuth
	h := &HTTPX{Options: &options}
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://a.example/", nil)
	require.NoError(t, err)
	h.SetCustomHeaders(req, map[string][]string{
		"Authorization: Bearer custom":       {""},
		"Cookie: session=custom; theme=dark": {""},
		"X-Keep: yes":                        {""},
	})
	prevA, err := urlutil.ParseURL("http://a.example/one", true)
	require.NoError(t, err)

	next, _ := h.unsafeRedirectHeaders(context.Background(), req.Header, "a.example", []*url.URL{prevA.URL}, "http://sub.a.example/two")
	require.Equal(t, []string{"Bearer secret"}, next.Values("Authorization"))
	require.Len(t, next.Values("Cookie"), 1, "cookie header: %v", next.Values("Cookie"))
	cookies := (&http.Request{Header: next}).Cookies()
	values := make(map[string][]string)
	for _, cookie := range cookies {
		values[cookie.Name] = append(values[cookie.Name], cookie.Value)
	}
	require.Equal(t, []string{"dest"}, values["session"])
	require.Equal(t, []string{"dark"}, values["theme"])
	require.Equal(t, []string{""}, next["X-Keep: yes"])
	for key := range next {
		name, _, hasColon := strings.Cut(key, ":")
		if hasColon {
			require.False(t, strings.EqualFold(strings.TrimSpace(name), "Authorization"), "raw key left: %q", key)
			require.False(t, strings.EqualFold(strings.TrimSpace(name), "Cookie"), "raw key left: %q", key)
		}
	}
}

func TestFollowHostRedirects_AuthProvider_QueryReapplied(t *testing.T) {
	var targetQueryToken string

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, ts.URL+"/target", http.StatusFound)
			return
		}
		targetQueryToken = r.URL.Query().Get("token")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			ts.Listener.Addr().String(): {
				authx.NewQueryAuthStrategy(&authx.Secret{
					Params: []authx.KV{{Key: "token", Value: "secret-token"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowHostRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL+"/redirect", nil)
	require.NoError(t, err)
	for _, s := range mockAuth.LookupURL(req.URL.URL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	require.Equal(t, "secret-token", targetQueryToken, "query auth should be re-applied on same-host redirect")
}

func TestFollowHostRedirects_AuthProvider_HeadersScopedPerOrigin(t *testing.T) {
	var targetAuthHeaderReceived string

	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetAuthHeaderReceived = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			initialServer.Listener.Addr().String(): {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "initial-secret"}},
				}),
			},
			targetServer.Listener.Addr().String(): {
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-Api-Key", Value: "target-secret"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowHostRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)
	for _, s := range mockAuth.LookupURL(req.URL.URL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	require.Equal(t, "target-secret", targetAuthHeaderReceived, "same-host redirect to another port should apply destination auth")
}

func TestFollowHostRedirects_CustomCookie_KeptWhenSameNameSecretRemoved(t *testing.T) {
	var targetCookies []*http.Cookie
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetCookies = r.Cookies()
		w.WriteHeader(http.StatusOK)
	}))
	defer targetServer.Close()

	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			initialServer.Listener.Addr().String(): {
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "shared", Value: "SECRET-VALUE"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowHostRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth
	options.CustomHeaders = map[string][]string{
		"Cookie": {"shared=H-VALUE"},
	}

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)
	client.SetCustomHeaders(req, client.CustomHeaders)
	for _, s := range mockAuth.LookupURL(req.URL.URL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	var values []string
	for _, c := range targetCookies {
		if c.Name == "shared" {
			values = append(values, c.Value)
		}
	}
	require.Equal(t, []string{"H-VALUE"}, values, "redirect target cookies: %v", targetCookies)
}

func TestFollowHostRedirects_AuthProvider_QueryParamNotDuplicated(t *testing.T) {
	var targetRawQuery string

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, ts.URL+"/target?token=target-token", http.StatusFound)
			return
		}
		targetRawQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	mockAuth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			ts.Listener.Addr().String(): {
				authx.NewQueryAuthStrategy(&authx.Secret{
					Params: []authx.KV{{Key: "token", Value: "secret-token"}},
				}),
			},
		},
	}

	options := DefaultOptions
	options.FollowHostRedirects = true
	options.Timeout = 5 * time.Second
	options.AuthProvider = mockAuth

	client, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL+"/redirect", nil)
	require.NoError(t, err)
	for _, s := range mockAuth.LookupURL(req.URL.URL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	require.Equal(t, "token=target-token", targetRawQuery, "existing redirect query parameter should be kept without appending the secret again")
}
