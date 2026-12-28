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
	req.Request.Header.Set("X-Api-Key", "destination-key")
}

func (destinationKeyStrategy) Remove(req *http.Request) {
	req.Header.Del("X-Api-Key")
}

func (destinationKeyStrategy) RemoveOnRR(req *retryablehttp.Request) {
	req.Request.Header.Del("X-Api-Key")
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
