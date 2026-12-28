package pdcp

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pdcpauth "github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

// The upload sets the API key and team id as custom headers, which net/http
// copies to every redirect target. A redirect to another host must not
// receive them; a redirect on the same host still must. Both clients of the
// upload are checked, and the body must survive the 307.
func TestUploadClientKeepsKeyOnTheUploadHost(t *testing.T) {
	type seen struct{ key, body string }
	var mu sync.Mutex
	got := map[string]seen{}
	record := func(name string, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got[name] = seen{key: r.Header.Get(pdcpauth.ApiKeyHeaderName) + "|" + r.Header.Get(teamIDHeader), body: string(body)}
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record("other", r)
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/landed", http.StatusTemporaryRedirect)
		case "/landed":
			record("same", r)
		default:
			// other.test is dialled to the other server below, so it is a
			// different host to net/http on every platform
			port := other.Listener.Addr().(*net.TCPAddr).Port
			http.Redirect(w, r, fmt.Sprintf("http://other.test:%d/stolen", port), http.StatusTemporaryRedirect)
		}
	}))
	defer origin.Close()

	client := newUploadClient()
	clients := map[string]*http.Client{"HTTPClient": client.HTTPClient, "HTTPClient2": client.HTTPClient2}
	for name, c := range clients {
		require.NotNil(t, c, name)
		require.NotNil(t, c.CheckRedirect, name)
		tr, ok := c.Transport.(*http.Transport)
		require.True(t, ok, name)
		tr = tr.Clone()
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, _, err := net.SplitHostPort(addr); err == nil && host == "other.test" {
				addr = other.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		c := &http.Client{Transport: tr, CheckRedirect: c.CheckRedirect, Timeout: 10 * time.Second}
		t.Run(name, func(t *testing.T) {
			mu.Lock()
			got = map[string]seen{}
			mu.Unlock()
			for _, path := range []string{"/same", "/cross"} {
				req, err := http.NewRequest(http.MethodPost, origin.URL+path, strings.NewReader(`{"x":1}`))
				require.NoError(t, err)
				req.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
				req.Header.Set(teamIDHeader, "team")
				resp, err := c.Do(req)
				require.NoError(t, err)
				_ = resp.Body.Close()
			}
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, seen{key: "secret|team", body: `{"x":1}`}, got["same"])
			require.Equal(t, seen{key: "|", body: `{"x":1}`}, got["other"])
		})
	}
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

// A downgrade anywhere in the chain drops the key for good, also when the
// chain started on plain http: http, then https, then http again.
func TestCheckUploadRedirectDropsKeyOnAnyDowngrade(t *testing.T) {
	newReq := func(u string) *http.Request {
		r, err := http.NewRequest(http.MethodGet, u, nil)
		require.NoError(t, err)
		return r
	}
	check := func(chain ...string) string {
		via := make([]*http.Request, 0, len(chain)-1)
		for _, u := range chain[:len(chain)-1] {
			via = append(via, newReq(u))
		}
		next := newReq(chain[len(chain)-1])
		next.Header.Set(pdcpauth.ApiKeyHeaderName, "secret")
		next.Header.Set(teamIDHeader, "team")
		require.NoError(t, checkUploadRedirect(next, via))
		return next.Header.Get(pdcpauth.ApiKeyHeaderName) + "|" + next.Header.Get(teamIDHeader)
	}
	require.Equal(t, "|", check("http://api.example.com/a", "https://api.example.com/b", "http://api.example.com/c"))
	require.Equal(t, "|", check("https://api.example.com/a", "http://api.example.com/b", "https://api.example.com/c"))
	require.Equal(t, "|", check("http://api.example.com/a", "https://api.example.com/b", "http://api.example.com/c", "https://api.example.com/d"))
	// an http upload host was plain text from the start and keeps working
	require.Equal(t, "secret|team", check("http://api.example.com/a", "http://api.example.com/b"))
	require.Equal(t, "secret|team", check("http://api.example.com/a", "https://api.example.com/b"))
}
