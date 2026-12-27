package httpx

import (
	"io"
	"net/http"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// TestSetRequestBodyIsReplayable checks the form a body is set in: the length
// matches it, and GetBody hands the client a fresh reader so a retry and a
// 307/308 redirect send the same bytes again.
func TestSetRequestBodyIsReplayable(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodPost, "http://example.com", nil)
	require.NoError(t, err)

	const body = "a=1&b=2"
	require.NoError(t, SetRequestBody(req, body))
	require.Equal(t, int64(len(body)), req.ContentLength)
	require.NotNil(t, req.GetBody)

	first, err := req.GetBody()
	require.NoError(t, err)
	read, err := io.ReadAll(first)
	require.NoError(t, err)
	require.Equal(t, body, string(read))

	// the reader a retry gets is independent of the one already read
	second, err := req.GetBody()
	require.NoError(t, err)
	read, err = io.ReadAll(second)
	require.NoError(t, err)
	require.Equal(t, body, string(read))
}

// TestSetRequestBodyClearsAnEmptyBody checks that a probe without -body
// announces no length and no reader, so net/http does not try to send one.
func TestSetRequestBodyClearsAnEmptyBody(t *testing.T) {
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com", nil)
	require.NoError(t, err)
	req.ContentLength = 3
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(nil), nil }

	require.NoError(t, SetRequestBody(req, ""))
	require.Zero(t, req.ContentLength)
	require.Nil(t, req.Body)
	require.Nil(t, req.GetBody)
}
