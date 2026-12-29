package httpx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/httpx/common/authprovider"
	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/rawhttp"
	"github.com/projectdiscovery/retryablehttp-go"

	"github.com/stretchr/testify/require"
)

// redirectCustomHeaderFixture serves a redirect from one host to another and
// records what the destination received.
func redirectCustomHeaderFixture(t *testing.T, destinationHost string, unsafeMode bool) func() http.Header {
	return redirectCustomHeaderFixtureWithProvider(t, destinationHost, unsafeMode, nil)
}

func redirectCustomHeaderFixtureWithProvider(t *testing.T, destinationHost string, unsafeMode bool, provider authprovider.AuthProvider) func() http.Header {
	t.Helper()

	var seen http.Header
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		location := destination.URL
		if destinationHost != "" {
			_, port, err := net.SplitHostPort(strings.TrimPrefix(destination.URL, "http://"))
			require.NoError(t, err)
			location = "http://" + net.JoinHostPort(destinationHost, port)
		}
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	options.AuthProvider = provider
	options.CustomHeaders = map[string][]string{
		"X-Api-Key": {"SECRET-API-KEY"},
		"Accept":    {"application/json"},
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

// A header supplied with -H belongs to the target: a redirect that leaves the
// target's host does not carry it to the new one.
func TestCustomHeaderDoesNotFollowACrossHostRedirect(t *testing.T) {
	seen := redirectCustomHeaderFixture(t, "localhost", false)
	headers := seen()
	require.Empty(t, headers.Get("X-Api-Key"), "the target's own header reached another host")
	require.Equal(t, "application/json", headers.Get("Accept"), "a header that carries no credential stays")
}

// A redirect on the same host keeps the header the user supplied for it.
func TestCustomHeaderStaysOnASameHostRedirect(t *testing.T) {
	seen := redirectCustomHeaderFixture(t, "", false)
	headers := seen()
	require.Equal(t, "SECRET-API-KEY", headers.Get("X-Api-Key"), "a same-host redirect kept the header")
}

// The raw path builds its own hops, so it needs the same rule: a header given
// for the target does not follow a redirect to another host.
func TestCustomHeaderDoesNotFollowACrossHostRedirectUnsafe(t *testing.T) {
	seen := redirectCustomHeaderFixture(t, "localhost", true)
	headers := seen()
	require.Empty(t, headers.Get("X-Api-Key"), "the target's own header reached another host on the raw path")
	require.Equal(t, "application/json", headers.Get("Accept"), "a header that carries no credential stays")
}

// A redirect on the same host keeps the header on the raw path too.
func TestCustomHeaderStaysOnASameHostRedirectUnsafe(t *testing.T) {
	seen := redirectCustomHeaderFixture(t, "", true)
	headers := seen()
	require.Equal(t, "SECRET-API-KEY", headers.Get("X-Api-Key"), "a same-host redirect kept the header")
}

// destinationKeyStrategy is a secrets-file entry for the redirect destination.
type destinationKeyStrategy struct{}

func (destinationKeyStrategy) Apply(req *http.Request) {
	req.Header.Set("X-Api-Key", "destination-key")
}

func (destinationKeyStrategy) ApplyOnRR(req *retryablehttp.Request) {
	req.Header.Set("X-Api-Key", "destination-key")
}

func (destinationKeyStrategy) Remove(req *http.Request) {
	req.Header.Del("X-Api-Key")
}

func (destinationKeyStrategy) RemoveOnRR(req *retryablehttp.Request) {
	req.Header.Del("X-Api-Key")
}

type destinationKeyProvider struct{ authprovider.AuthProvider }

func (destinationKeyProvider) LookupURL(u *url.URL) []authx.AuthStrategy {
	if u != nil && u.Hostname() == "localhost" {
		return []authx.AuthStrategy{destinationKeyStrategy{}}
	}
	return nil
}

// The destination's own secret survives the strip when it shares a name with a
// header given for the target: the target's value goes, the destination's stays.
func TestCustomHeaderStripKeepsTheDestinationSecret(t *testing.T) {
	for _, unsafeMode := range []bool{false, true} {
		seen := redirectCustomHeaderFixtureWithProvider(t, "localhost", unsafeMode, destinationKeyProvider{})
		headers := seen()
		require.Equal(t, "destination-key", headers.Get("X-Api-Key"),
			"the destination's own credential was removed with the target's (unsafe=%v)", unsafeMode)
	}
}

// redirectWithHeaders serves a redirect to a destination host and returns what
// the destination received, for the header shapes that need their own input.
// Go keeps the Host line out of the header map, so the request host is returned
// with it.
func redirectWithHeaders(t *testing.T, location func(destinationURL string) string, headers map[string][]string, unsafeMode bool) func() (http.Header, string) {
	t.Helper()

	var seen http.Header
	var seenHost string
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		seenHost = r.Host
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(destination.Close)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", location(destination.URL))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	options := DefaultOptions
	options.FollowRedirects = true
	options.MaxRedirects = 5
	options.Unsafe = unsafeMode
	options.CustomHeaders = headers
	h, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(h.Close)

	req, err := h.NewRequest(http.MethodGet, origin.URL)
	require.NoError(t, err)
	h.SetCustomHeaders(req, h.CustomHeaders)
	_, err = h.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	return func() (http.Header, string) { return seen, seenHost }
}

func crossHostLocation(destinationURL string) string {
	_, port, err := net.SplitHostPort(strings.TrimPrefix(destinationURL, "http://"))
	if err != nil {
		return destinationURL
	}
	return "http://" + net.JoinHostPort("localhost", port)
}

// Content-Encoding describes the body a hop replays, so the raw path keeps it:
// without it the destination cannot decode a body the target's request carried.
func TestCustomHeaderStripKeepsContentEncodingUnsafe(t *testing.T) {
	seen := redirectWithHeaders(t, crossHostLocation,
		map[string][]string{"X-Api-Key": {"SECRET-API-KEY"}, "Content-Encoding": {"gzip"}}, true)
	headers, _ := seen()
	require.Equal(t, "gzip", headers.Get("Content-Encoding"), "the body encoding is kept")
	require.Empty(t, headers.Get("X-Api-Key"), "the credential is not sent on")
}

// A Host supplied with -H names the target, so the destination is asked for its
// own host rather than the target's: rawhttp writes no Host line of its own in
// this run.
func TestCustomHostDoesNotFollowACrossHostRedirectUnsafe(t *testing.T) {
	// rawhttp writes a Host line of its own only while this is on, and the
	// runner turns it off for a scan, so the test turns it off too: otherwise
	// the client would supply the destination's Host whatever the strip does.
	rawhttp.AutomaticHostHeader(false)
	t.Cleanup(func() { rawhttp.AutomaticHostHeader(true) })

	seen := redirectWithHeaders(t, crossHostLocation, map[string][]string{"Host": {"origin.example"}}, true)
	_, host := seen()
	require.NotEqual(t, "origin.example", host, "the target's Host reached another host")
	require.True(t, strings.HasPrefix(host, "localhost:"), "the hop is asked for the destination's own host, port included: %q", host)
}
