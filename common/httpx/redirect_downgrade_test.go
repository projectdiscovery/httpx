package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestRedirect_HTTPSDowngrade_StripsAuthAndCookies(t *testing.T) {
	for _, tc := range []struct {
		name            string
		followRedirects bool
		followHost      bool
	}{
		{name: "FollowRedirects", followRedirects: true},
		{name: "FollowHostRedirects", followHost: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotAuth, gotCookie, gotAPIKey string
			httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth = r.Header.Get("Authorization")
				gotCookie = r.Header.Get("Cookie")
				gotAPIKey = r.Header.Get("X-API-Key")
				w.WriteHeader(http.StatusOK)
			}))
			defer httpTarget.Close()

			targetURL, err := url.Parse(httpTarget.URL)
			require.NoError(t, err)

			httpsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, httpTarget.URL+"/plain", http.StatusFound)
			}))
			defer httpsOrigin.Close()

			originURL, err := url.Parse(httpsOrigin.URL)
			require.NoError(t, err)

			auth := &mockAuthProvider{
				strategies: map[string][]authx.AuthStrategy{
					originURL.Hostname(): {
						authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "topsecret"}),
						authx.NewHeadersAuthStrategy(&authx.Secret{
							Headers: []authx.KV{{Key: "X-API-Key", Value: "key123"}},
						}),
						authx.NewCookiesAuthStrategy(&authx.Secret{
							Cookies: []authx.Cookie{{Key: "auth", Value: "val123"}},
						}),
					},
				},
			}

			opts := DefaultOptions
			opts.FollowRedirects = tc.followRedirects
			opts.FollowHostRedirects = tc.followHost
			opts.Timeout = 5 * time.Second
			opts.AuthProvider = auth
			opts.CustomHeaders = map[string][]string{
				"Cookie": {"session=customsecret"},
			}

			client, err := New(&opts)
			require.NoError(t, err)
			require.Equal(t, originURL.Hostname(), targetURL.Hostname())

			req, err := retryablehttp.NewRequest(http.MethodGet, httpsOrigin.URL+"/start", nil)
			require.NoError(t, err)
			client.SetCustomHeaders(req, client.CustomHeaders)
			for _, s := range auth.LookupURL(originURL) {
				s.ApplyOnRR(req)
			}

			resp, err := client.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.NotNil(t, resp)

			require.Empty(t, gotAuth, "Authorization must not be sent after HTTPS->HTTP downgrade")
			require.Empty(t, gotCookie, "Cookie must not be sent after HTTPS->HTTP downgrade")
			require.Empty(t, gotAPIKey, "AuthProvider header must not be sent after HTTPS->HTTP downgrade")
		})
	}
}

func TestPrepareUnsafeRedirect_HTTPSDowngrade_StripsCredentials(t *testing.T) {
	opts := DefaultOptions
	originURL, err := url.Parse("https://example.com/start")
	require.NoError(t, err)

	opts.AuthProvider = &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			"example.com": {
				authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "topsecret"}),
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-API-Key", Value: "key123"}},
				}),
			},
		},
	}
	opts.CustomHeaders = map[string][]string{
		"Cookie": {"session=customsecret"},
	}
	client, err := New(&opts)
	require.NoError(t, err)

	inHeaders := http.Header{
		"Authorization":       {"Bearer topsecret"},
		"Proxy-Authorization": {"Basic cHJveHk="},
		"Cookie":              {"session=customsecret"},
		"X-API-Key":           {"key123"},
		"X-Trace":             {"keep"},
	}
	outHeaders, _ := client.unsafeRedirectHeaders(
		t.Context(),
		inHeaders,
		"example.com",
		[]*url.URL{originURL},
		"http://example.com/plain",
	)
	require.Empty(t, outHeaders.Get("Authorization"))
	require.Empty(t, outHeaders.Get("Proxy-Authorization"))
	require.Empty(t, outHeaders.Get("Cookie"))
	// HeadersAuthStrategy writes the raw key without canonicalizing, so inspect the underlying map.
	require.Empty(t, map[string][]string(outHeaders)["X-API-Key"])
	require.Equal(t, "keep", outHeaders.Get("X-Trace"))
}

func TestRedirect_RespectHSTS_KeepsCredentials(t *testing.T) {
	var gotAuth, gotCookie, gotAPIKey string
	httpsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotAPIKey = r.Header.Get("X-API-Key")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsTarget.Close()

	targetURL, err := url.Parse(httpsTarget.URL)
	require.NoError(t, err)
	httpLocation := "http://" + targetURL.Host + "/upgraded"

	httpsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		http.Redirect(w, r, httpLocation, http.StatusFound)
	}))
	defer httpsOrigin.Close()

	originURL, err := url.Parse(httpsOrigin.URL)
	require.NoError(t, err)

	auth := &mockAuthProvider{
		strategies: map[string][]authx.AuthStrategy{
			originURL.Hostname(): {
				authx.NewBearerTokenAuthStrategy(&authx.Secret{Token: "topsecret"}),
				authx.NewHeadersAuthStrategy(&authx.Secret{
					Headers: []authx.KV{{Key: "X-API-Key", Value: "key123"}},
				}),
				authx.NewCookiesAuthStrategy(&authx.Secret{
					Cookies: []authx.Cookie{{Key: "auth", Value: "val123"}},
				}),
			},
		},
	}

	opts := DefaultOptions
	opts.FollowRedirects = true
	opts.RespectHSTS = true
	opts.Timeout = 5 * time.Second
	opts.AuthProvider = auth
	opts.CustomHeaders = map[string][]string{
		"Cookie": {"session=customsecret"},
	}

	client, err := New(&opts)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, httpsOrigin.URL+"/start", nil)
	require.NoError(t, err)
	client.SetCustomHeaders(req, client.CustomHeaders)
	for _, s := range auth.LookupURL(originURL) {
		s.ApplyOnRR(req)
	}

	resp, err := client.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	require.Equal(t, "Bearer topsecret", gotAuth)
	require.Contains(t, gotCookie, "session=customsecret")
	require.Contains(t, gotCookie, "auth=val123")
	require.Equal(t, "key123", gotAPIKey)
}
