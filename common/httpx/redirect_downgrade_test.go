package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/httpx/common/authprovider"
	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// downgradeFixture serves a redirect from a TLS origin to a plain http
// destination on the same host, and records what the destination received.
// The host is the same, so nothing but the scheme tells the two hops apart.
func downgradeFixture(t *testing.T, unsafeMode bool, provider authprovider.AuthProvider, headers map[string][]string) func() http.Header {
	return downgradeChainFixture(t, unsafeMode, provider, headers, 0)
}

// downgradeChainFixture is downgradeFixture with plain hops in between: with one
// plain hop the chain is https -> http -> http, so the second hop comes from a
// plain connection and the credentials must stay off it.
func downgradeChainFixture(t *testing.T, unsafeMode bool, provider authprovider.AuthProvider, headers map[string][]string, plainHops int) func() http.Header {
	t.Helper()

	var seen http.Header
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	next := destination.URL
	for i := 0; i < plainHops; i++ {
		target := next
		middle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusFound)
		}))
		t.Cleanup(middle.Close)
		next = middle.URL
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	options.AuthProvider = provider
	options.CustomHeaders = headers
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(http.MethodGet, origin.URL)
	require.NoError(t, err)
	h.SetCustomHeaders(req, h.CustomHeaders)
	_, err = h.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	return func() http.Header { return seen }
}

// tlsRedirectFixture is the control: the redirect stays on TLS, so the same
// headers must still arrive.
func tlsRedirectFixture(t *testing.T, unsafeMode bool) func() http.Header {
	t.Helper()

	var seen http.Header
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	options.CustomHeaders = map[string][]string{
		"X-Api-Key":  {"SECRET-API-KEY"},
		"X-Trace-Id": {"trace-1"},
	}
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(http.MethodGet, origin.URL)
	require.NoError(t, err)
	h.SetCustomHeaders(req, h.CustomHeaders)
	_, err = h.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	return func() http.Header { return seen }
}

// A hop that leaves TLS keeps the host and loses the protection, so the
// credential given for the target does not travel in clear after it, and a
// header that carries none does.
func TestCredentialDoesNotFollowASchemeDowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := downgradeFixture(t, unsafeMode, nil, map[string][]string{
			"X-Api-Key":  {"SECRET-API-KEY"},
			"X-Trace-Id": {"trace-1"},
			"Accept":     {"application/json"},
		})
		headers := seen()
		require.Empty(t, headers.Get("X-Api-Key"), "the credential was sent in clear after the downgrade (unsafe=%v)", unsafeMode)
		require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a header that carries no credential stays (unsafe=%v)", unsafeMode)
		require.Equal(t, "application/json", headers.Get("Accept"), "a plain header stays (unsafe=%v)", unsafeMode)
	}
}

// A cookie and an authorization header the client copied from the previous hop
// are credentials too.
func TestCopiedCredentialsDoNotFollowASchemeDowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := downgradeFixture(t, unsafeMode, nil, map[string][]string{
			"Cookie":        {"session=SECRET-COOKIE"},
			"Authorization": {"Bearer SECRET-TOKEN"},
			"X-Trace-Id":    {"trace-1"},
		})
		headers := seen()
		require.Empty(t, headers.Get("Cookie"), "the cookie was sent in clear after the downgrade (unsafe=%v)", unsafeMode)
		require.Empty(t, headers.Get("Authorization"), "the authorization header was sent in clear after the downgrade (unsafe=%v)", unsafeMode)
		require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a plain header stays (unsafe=%v)", unsafeMode)
	}
}

// appliedKeyStrategy is a secrets-file entry that applies a credential.
type appliedKeyStrategy struct{}

func (appliedKeyStrategy) Apply(req *http.Request)  { req.Header.Set("X-Api-Key", "destination-key") }
func (appliedKeyStrategy) Remove(req *http.Request) { req.Header.Del("X-Api-Key") }

func (appliedKeyStrategy) ApplyOnRR(req *retryablehttp.Request) {
	req.Header.Set("X-Api-Key", "destination-key")
}

func (appliedKeyStrategy) RemoveOnRR(req *retryablehttp.Request) { req.Header.Del("X-Api-Key") }

// secretFileProvider is a secrets file that applies a credential to every host.
type secretFileProvider struct{ authprovider.AuthProvider }

func (secretFileProvider) LookupURL(*url.URL) []authx.AuthStrategy {
	return []authx.AuthStrategy{appliedKeyStrategy{}}
}

// The auth the client applies for the destination is a credential like any
// other: a hop that leaves TLS carries none of it.
func TestAppliedAuthDoesNotFollowASchemeDowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := downgradeFixture(t, unsafeMode, secretFileProvider{}, nil)
		headers := seen()
		require.NotNil(t, headers, "the hop was never sent, so the empty header proves nothing (unsafe=%v)", unsafeMode)
		require.Empty(t, headers.Get("X-Api-Key"), "the client applied a credential to a hop in clear (unsafe=%v)", unsafeMode)
	}
}

// The control: while the hop stays on TLS the same headers arrive, so the rule
// above is about the downgrade and not about redirects in general.
func TestCredentialFollowsARedirectThatStaysOnTLS(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := tlsRedirectFixture(t, unsafeMode)
		headers := seen()
		require.Equal(t, "SECRET-API-KEY", headers.Get("X-Api-Key"), "the credential was dropped on a hop that stayed on TLS (unsafe=%v)", unsafeMode)
		require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a plain header stays (unsafe=%v)", unsafeMode)
	}
}

// The downgrade holds for the rest of the chain: a second hop that comes from a
// plain connection does not make the credentials safe to send again.
func TestCredentialDoesNotFollowAChainedDowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := downgradeChainFixture(t, unsafeMode, nil, map[string][]string{
			"X-Api-Key":  {"SECRET-API-KEY"},
			"X-Trace-Id": {"trace-1"},
		}, 1)
		headers := seen()
		require.Empty(t, headers.Get("X-Api-Key"), "the credential came back on the second plain hop (unsafe=%v)", unsafeMode)
		require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a header that carries no credential stays (unsafe=%v)", unsafeMode)
	}
}

// The client-applied secret and the -H cookies stay off the second plain hop
// too: they are what the strategies re-attach after a hop.
func TestAppliedAuthDoesNotFollowAChainedDowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := downgradeChainFixture(t, unsafeMode, secretFileProvider{}, map[string][]string{
			"Cookie": {"session=SECRET-COOKIE"},
		}, 1)
		headers := seen()
		require.NotNil(t, headers, "the chain was never followed, so the empty header proves nothing (unsafe=%v)", unsafeMode)
		require.Empty(t, headers.Get("X-Api-Key"), "the client applied a credential on the second plain hop (unsafe=%v)", unsafeMode)
		require.Empty(t, headers.Get("Cookie"), "the cookie came back on the second plain hop (unsafe=%v)", unsafeMode)
	}
}

// The rule holds after the chain returns to TLS: a plaintext response chose
// where the chain went, so it can point at another TLS endpoint on the same
// hostname that it controls, and the credentials stay off.
func TestCredentialDoesNotComeBackWhenTheChainReturnsToTLS(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := tlsTailChainFixture(t, unsafeMode)
		headers := seen()
		require.Empty(t, headers.Get("X-Api-Key"), "the credential came back on the TLS hop after a plaintext one (unsafe=%v)", unsafeMode)
		require.Equal(t, "trace-1", headers.Get("X-Trace-Id"), "a header that carries no credential stays (unsafe=%v)", unsafeMode)
	}
}

// tlsTailChainFixture serves https -> http -> https on one host and records what
// the last hop received.
func tlsTailChainFixture(t *testing.T, unsafeMode bool) func() http.Header {
	t.Helper()

	var seen http.Header
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	t.Cleanup(plain.Close)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	options.CustomHeaders = map[string][]string{
		"X-Api-Key":  {"SECRET-API-KEY"},
		"X-Trace-Id": {"trace-1"},
	}
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(http.MethodGet, origin.URL)
	require.NoError(t, err)
	h.SetCustomHeaders(req, h.CustomHeaders)
	_, err = h.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	return func() http.Header { return seen }
}

// downgradeRun serves a TLS origin that redirects to a plain destination on the
// same host, sends one request, and returns the status that came back, what the
// plain hop received, and whether it was reached at all.
func downgradeRun(t *testing.T, unsafeMode bool, originFor func(destURL string) http.HandlerFunc, method, body string) (int, http.Header, bool) {
	t.Helper()

	var seen http.Header
	var hit bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	origin := httptest.NewTLSServer(originFor(destination.URL))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(method, origin.URL+"/start")
	require.NoError(t, err)
	if body != "" {
		req.Body = io.NopCloser(strings.NewReader(body))
		req.ContentLength = int64(len(body))
		// Without GetBody, net/http refuses a 307 or a 308 itself and the
		// downgrade guard would never be the thing that stopped the replay.
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(body)), nil
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := h.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	return resp.StatusCode, seen, hit
}

// A Location can carry credentials as userinfo, and net/http turns them into an
// Authorization header of its own before the transport runs, so the header strip
// has to clear them as well.
func TestLocationUserinfoDoesNotFollowADowngrade(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		_, seen, hit := downgradeRun(t, unsafeMode, func(destURL string) http.HandlerFunc {
			u, err := url.Parse(destURL)
			require.NoError(t, err)
			u.User = url.UserPassword("locuser", "locpass")
			return func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, u.String(), http.StatusFound)
			}
		}, http.MethodGet, "")
		require.True(t, hit, "the hop is still followed (unsafe=%v)", unsafeMode)
		require.Empty(t, seen.Get("Authorization"), "Location userinfo became an Authorization header in clear (unsafe=%v)", unsafeMode)
	}
}

// net/http keeps the method and the body across a 307 or a 308, so a downgraded
// hop would replay the body in clear. The redirect is refused instead, and the
// redirecting response is what comes back.
func TestDowngradedBodyIsNotReplayed(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			status, _, hit := downgradeRun(t, unsafeMode, func(destURL string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, destURL+"/landing", code)
				}
			}, http.MethodPost, "user=a&password=hunter2")
			require.False(t, hit, "the body was replayed in clear (unsafe=%v, code=%d)", unsafeMode, code)
			require.Equal(t, code, status, "the redirecting response is what gets reported (unsafe=%v, code=%d)", unsafeMode, code)
		}
	}
}

// A body of unknown length is still a body: net/http replays it across a 307 or
// a 308 when it has a GetBody, so the downgraded hop is refused for it too.
func TestDowngradedBodyOfUnknownLengthIsNotReplayed(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		var hit bool
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hit = true
		}))
		t.Cleanup(destination.Close)
		origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destination.URL+"/landing", http.StatusTemporaryRedirect)
		}))
		t.Cleanup(origin.Close)

		options := DefaultOptions
		options.FollowRedirects = true
		options.MaxRedirects = 5
		options.Unsafe = unsafeMode
		h, err := New(&options)
		require.NoError(t, err)
		t.Cleanup(h.Close)

		req, err := h.NewRequest(http.MethodPost, origin.URL+"/start")
		require.NoError(t, err)
		const body = "user=a&password=hunter2"
		req.Body = io.NopCloser(strings.NewReader(body))
		// unknown length, as a streamed body has: net/http replays it on a 307
		req.ContentLength = 0
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(body)), nil
		}
		resp, err := h.Do(req, UnsafeOptions{})
		require.NoError(t, err)

		require.False(t, hit, "the body was replayed in clear (unsafe=%v)", unsafeMode)
		require.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode, "the redirecting response is what gets reported (unsafe=%v)", unsafeMode)
	}
}

// With RespectHSTS the redirecting response can upgrade the Location back to
// https, and then nothing travels in clear: the credentials stay.
func TestHSTSUpgradeKeepsTheCredentials(t *testing.T) {
	var seen http.Header
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// HSTS makes the plain Location a TLS hop again.
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Location", "http://"+strings.TrimPrefix(destination.URL, "https://")+"/landing")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.RespectHSTS = true
	options.CustomHeaders = map[string][]string{"X-Api-Key": {"SECRET-API-KEY"}}
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(http.MethodGet, origin.URL+"/start")
	require.NoError(t, err)
	h.SetCustomHeaders(req, h.CustomHeaders)
	_, err = h.Do(req, UnsafeOptions{})
	require.NoError(t, err)

	require.Equal(t, "SECRET-API-KEY", seen.Get("X-Api-Key"), "an HSTS upgrade is not a downgrade, so the credential stays")
}
