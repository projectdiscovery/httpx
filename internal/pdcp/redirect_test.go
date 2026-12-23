package pdcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// The upload sets the API key and team id as custom headers, which net/http
// copies to every redirect target. A redirect to another host must not
// receive them; a redirect on the same host still must.
func TestUploadClientKeepsKeyOnTheUploadHost(t *testing.T) {
	gotKey := map[string]string{}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey["other"] = r.Header.Get(pdcpauth.ApiKeyHeaderName) + "|" + r.Header.Get(teamIDHeader)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/landed", http.StatusTemporaryRedirect)
		case "/landed":
			gotKey["same"] = r.Header.Get(pdcpauth.ApiKeyHeaderName) + "|" + r.Header.Get(teamIDHeader)
		default:
			// 127.0.0.1 and localhost are different hosts to net/http
			target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/stolen"
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
		}
	}))
	defer origin.Close()

	client := newUploadClient()
	for _, c := range []*http.Client{client.HTTPClient, client.HTTPClient2} {
		if tr, ok := c.Transport.(*http.Transport); ok {
			tr.Proxy = nil
		}
	}
	for _, path := range []string{"/same", "/cross"} {
		req, err := http.NewRequest(http.MethodPost, origin.URL+path, strings.NewReader("{}"))
		require.NoError(t, err)
		req.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
		req.Header.Set(teamIDHeader, "team")
		resp, err := client.HTTPClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}
	require.Equal(t, "secret|team", gotKey["same"])
	require.Equal(t, "|", gotKey["other"])
}

func TestCheckUploadRedirectDropsKeyOnDowngrade(t *testing.T) {
	hop := func(from, to string) http.Header {
		origin, err := http.NewRequest(http.MethodGet, from, nil)
		require.NoError(t, err)
		next, err := http.NewRequest(http.MethodGet, to, nil)
		require.NoError(t, err)
		next.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
		require.NoError(t, checkUploadRedirect(next, []*http.Request{origin}))
		return next.Header
	}
	require.Empty(t, hop("https://api.example.com/a", "http://api.example.com/b").Get(pdcpauth.ApiKeyHeaderName))
	require.Equal(t, "secret", hop("https://api.example.com/a", "https://v2.api.example.com/b").Get(pdcpauth.ApiKeyHeaderName))
}

func TestCheckUploadRedirectKeepsKeyOffAfterLeavingTheHost(t *testing.T) {
	newReq := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		return r
	}
	// upload host -> another host -> back to the upload host: the last hop
	// goes where the other host chose, so it must not carry the key
	next := newReq("https://api.example.com/chosen")
	next.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
	next.Header.Set(teamIDHeader, "team")
	via := []*http.Request{newReq("https://api.example.com/a"), newReq("https://other.example/b")}
	require.NoError(t, checkUploadRedirect(next, via))
	require.Empty(t, next.Header.Get(pdcpauth.ApiKeyHeaderName))
	require.Empty(t, next.Header.Get(teamIDHeader))

	// a chain that stays on the upload host keeps it
	stay := newReq("https://api.example.com/c")
	stay.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
	require.NoError(t, checkUploadRedirect(stay, []*http.Request{newReq("https://api.example.com/a"), newReq("https://v2.api.example.com/b")}))
	require.Equal(t, "secret", stay.Header.Get(pdcpauth.ApiKeyHeaderName))
}

func TestIsDomainOrSubdomain(t *testing.T) {
	require.True(t, isDomainOrSubdomain("api.example.com", "api.example.com"))
	require.True(t, isDomainOrSubdomain("v2.API.example.com.", "api.example.com"))
	require.False(t, isDomainOrSubdomain("evilapi.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("1.2.3.4", "2.3.4"))
	require.False(t, isDomainOrSubdomain("2001:db8::1%.api.example.com", "api.example.com"))
	require.False(t, isDomainOrSubdomain("İ.example.com", "i.example.com"))
}
