package httpx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func testResponse(req *http.Request, status int, location, body, proto string) *http.Response {
	header := http.Header{}
	if location != "" {
		header.Set("Location", location)
	}
	protoMajor, protoMinor := 1, 1
	if proto == "HTTP/2.0" {
		protoMajor, protoMinor = 2, 0
	}
	return &http.Response{
		Status:        http.StatusText(status),
		StatusCode:    status,
		Proto:         proto,
		ProtoMajor:    protoMajor,
		ProtoMinor:    protoMinor,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// A request that timed out can be sent again with a fresh deadline.
func TestDoReusedRequestAfterTimeoutGetsFreshDeadline(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 50 * time.Millisecond
	options.ClientTimeout = 500 * time.Millisecond
	options.FollowRedirects = true
	options.MaxRedirects = 10

	ht, err := New(&options)
	require.NoError(t, err)

	var calls atomic.Int32
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return testResponse(req, http.StatusOK, "", "ok", "HTTP/1.1"), nil
	})

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/start", nil)
	require.NoError(t, err)
	_, err = ht.Do(req, UnsafeOptions{})
	require.Error(t, err)

	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.EqualValues(t, 2, calls.Load())
}

// A redirect target that times out returns the saved redirecting response.
func TestRedirectTargetTimeoutReturnsSavedResponse(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 50 * time.Millisecond
	options.ClientTimeout = 300 * time.Millisecond
	options.FollowRedirects = true
	options.MaxRedirects = 10

	ht, err := New(&options)
	require.NoError(t, err)

	var calls atomic.Int32
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			return testResponse(req, http.StatusFound, "/next", "moved", "HTTP/1.1"), nil
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusFound, resp.StatusCode)
	require.Equal(t, "moved", string(resp.Data))
	require.EqualValues(t, 2, calls.Load())
}

// A zero timeout means no timeout, even when redirect headroom is configured.
func TestNewKeepsZeroTimeoutUnlimited(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 0
	options.ClientTimeout = 10 * time.Second
	options.FollowRedirects = true

	ht, err := New(&options)
	require.NoError(t, err)

	require.Zero(t, ht.client.HTTPClient.Timeout)
	require.NotNil(t, ht.client.HTTPClient2)
	require.Zero(t, ht.client.HTTPClient2.Timeout)
	require.Zero(t, ht.client2.Timeout)

	sawDeadline := false
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		_, sawDeadline = req.Context().Deadline()
		return testResponse(req, http.StatusOK, "", "", "HTTP/1.1"), nil
	})
	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.False(t, sawDeadline, "a zero timeout request got a deadline")
}

// The redirect headroom belongs only to requests that actually redirect.
func TestRedirectHeadroomOnlyAppliesAfterRedirect(t *testing.T) {
	newClient := func(t *testing.T) *HTTPX {
		t.Helper()
		options := DefaultOptions
		options.CdnCheck = "false"
		options.RetryMax = 0
		options.Timeout = 5 * time.Second
		options.ClientTimeout = 17 * time.Second
		options.FollowRedirects = true
		options.MaxRedirects = 10
		ht, err := New(&options)
		require.NoError(t, err)
		return ht
	}

	t.Run("no redirect keeps timeout", func(t *testing.T) {
		ht := newClient(t)
		var remaining time.Duration
		ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			require.True(t, ok)
			remaining = time.Until(deadline)
			return testResponse(req, http.StatusOK, "", "", "HTTP/1.1"), nil
		})
		req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/", nil)
		require.NoError(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Greater(t, remaining, 3*time.Second, "non-redirecting request got the redirect headroom")
		require.LessOrEqual(t, remaining, 5*time.Second)
	})

	t.Run("redirect extends deadline", func(t *testing.T) {
		ht := newClient(t)
		var deadlines []time.Duration
		ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			deadline, ok := req.Context().Deadline()
			require.True(t, ok)
			deadlines = append(deadlines, time.Until(deadline))
			if req.URL.Path == "/start" {
				return testResponse(req, http.StatusFound, "/next", "", "HTTP/1.1"), nil
			}
			return testResponse(req, http.StatusOK, "", "", "HTTP/1.1"), nil
		})
		req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/start", nil)
		require.NoError(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.NotNil(t, resp)
		require.Len(t, deadlines, 2)
		require.Greater(t, deadlines[0], 3*time.Second)
		require.LessOrEqual(t, deadlines[0], 5*time.Second)
		require.Greater(t, deadlines[1], 15*time.Second, "redirect did not get the client headroom")
		require.LessOrEqual(t, deadlines[1], 17*time.Second)
	})
}

// A redirect hook failure is an error, not the closed redirect response.
func TestDoRedirectHookErrorReturned(t *testing.T) {
	for name, body := range map[string]string{
		"empty body": "",
		"body":       "moved",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			options := DefaultOptions
			options.CdnCheck = "false"
			options.RetryMax = 0
			options.Timeout = 5 * time.Second
			options.FollowRedirects = true
			options.MaxRedirects = 10
			options.OnRedirect = func(ctx context.Context) error {
				cancel()
				<-ctx.Done()
				return ctx.Err()
			}

			ht, err := New(&options)
			require.NoError(t, err)
			ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
				return testResponse(req, http.StatusFound, "/next", body, "HTTP/1.1"), nil
			})

			req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/start", nil)
			require.NoError(t, err)
			resp, err := ht.Do(req, UnsafeOptions{})
			require.Nil(t, resp)
			require.ErrorIs(t, err, context.Canceled)
		})
	}
}

// Redirects followed by the HTTP/2 probe take a rate-limit slot like any other.
func TestSupportHTTP2CallsRedirectHook(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 2 * time.Second

	var redirects atomic.Int32
	var requests atomic.Int32
	options.OnRedirect = func(context.Context) error {
		redirects.Add(1)
		return nil
	}

	ht, err := New(&options)
	require.NoError(t, err)
	ht.client2.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests.Add(1)
		if req.URL.Path == "/start" {
			return testResponse(req, http.StatusFound, "/next", "", "HTTP/1.1"), nil
		}
		require.Equal(t, "/next", req.URL.Path)
		return testResponse(req, http.StatusOK, "", "", "HTTP/2.0"), nil
	})

	require.True(t, ht.SupportHTTP2(HTTPS, http.MethodGet, "https://example.invalid/start"))
	require.EqualValues(t, 2, requests.Load())
	require.EqualValues(t, 1, redirects.Load())
}

// The slot wait runs after the redirecting response is drained, so a slow
// limiter does not hold its body, and before the redirect is sent.
func TestRedirectHookRunsAfterThePreviousResponseIsDrained(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 5 * time.Second
	options.FollowRedirects = true
	options.MaxRedirects = 10

	var drained []bool
	options.OnRedirect = func(ctx context.Context) error {
		// keepRedirectResponse stores what it drained on the request's
		// lastRedirect, so a body already there means it ran first.
		last, ok := ctx.Value(lastRedirectKey{}).(*lastRedirect)
		drained = append(drained, ok && last.resp != nil && string(last.body) == "moved")
		return nil
	}

	ht, err := New(&options)
	require.NoError(t, err)

	var hops atomic.Int32
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if hops.Add(1) == 1 {
			return testResponse(req, http.StatusFound, "/next", "moved", "HTTP/1.1"), nil
		}
		return testResponse(req, http.StatusOK, "", "done", "HTTP/1.1"), nil
	})

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.invalid/start", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp)

	require.Len(t, drained, 1)
	require.True(t, drained[0], "the redirecting response must be drained before the slot is taken")
}

// A slot wait longer than Timeout must not end the HTTP/2 probe, even with both
// redirect flags off and no ClientTimeout headroom at all.
func TestHTTP2ProbeSlotWaitOutlivesTimeout(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 300 * time.Millisecond
	options.ClientTimeout = 0
	options.FollowRedirects = false
	options.FollowHostRedirects = false
	// The runner sets this to the interval its limiter grants a slot in.
	options.RedirectHeadroom = 100 * time.Millisecond

	var requests atomic.Int32
	options.OnRedirect = func(context.Context) error {
		time.Sleep(600 * time.Millisecond)
		return nil
	}

	ht, err := New(&options)
	require.NoError(t, err)
	ht.client2.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		// The transport honours the deadline the probe carries, so a hop that
		// lost it fails here the way a real connection would.
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		if requests.Add(1) == 1 {
			return testResponse(req, http.StatusFound, "/next", "", "HTTP/1.1"), nil
		}
		require.Equal(t, "/next", req.URL.Path)
		return testResponse(req, http.StatusOK, "", "", "HTTP/2.0"), nil
	})

	start := time.Now()
	require.True(t, ht.SupportHTTP2(HTTPS, http.MethodGet, "https://example.invalid/start"))
	require.EqualValues(t, 2, requests.Load())
	require.GreaterOrEqual(t, time.Since(start), 600*time.Millisecond)
}

// A cancellation after the headers arrive still stops the body read of a reused
// request, because the caller's bridge outlives getResponse.
func TestCallerCancellationStopsBodyRead(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = 3 * time.Second
	options.ClientTimeout = 6 * time.Second

	ht, err := New(&options)
	require.NoError(t, err)

	var hits atomic.Int32
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) == 1 {
			return testResponse(req, http.StatusOK, "", "ok", "HTTP/1.1"), nil
		}
		resp := testResponse(req, http.StatusOK, "", "", "HTTP/1.1")
		resp.Body = &blockingBody{ctx: req.Context()}
		return resp, nil
	})

	req, err := ht.NewRequest(http.MethodGet, "http://example.invalid/start")
	require.NoError(t, err)
	_, err = ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)

	// The caller wraps the context the first send left behind and gives up
	// after the second send's headers are in.
	callerCtx, cancel := context.WithCancel(req.Context())
	defer cancel()
	req.WithContext(callerCtx)

	resp, err := ht.getResponse(req, UnsafeOptions{}, req.Context())
	require.NoError(t, err)
	require.NotNil(t, resp)

	cancel()
	start := time.Now()
	_, err = io.Copy(io.Discard, resp.Body)
	require.Error(t, err)
	require.Less(t, time.Since(start), time.Second, "the read must stop on cancellation, not on the deadline")
}

// blockingBody holds the body open until the request's context ends.
type blockingBody struct {
	ctx context.Context
}

func (b *blockingBody) Read(p []byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *blockingBody) Close() error { return nil }

// trackingBody records that the redirecting response was closed.
type trackingBody struct {
	reader io.Reader
	closed atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) { return b.reader.Read(p) }

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

// Both HTTP/2 probe paths must drain the redirecting response before they take
// the rate-limit slot, so a slow body cannot hold the send.
func TestProbeRedirectBodiesAreDrainedBeforeTheSlot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol string
	}{
		{"h2c", HTTP},
		{"direct https", HTTPS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := DefaultOptions
			options.CdnCheck = "false"
			options.RetryMax = 0
			options.Timeout = 2 * time.Second
			options.FollowRedirects = true
			options.MaxRedirects = 10

			body := &trackingBody{reader: strings.NewReader("moved")}
			var closedAtSlot atomic.Bool
			var slots atomic.Int32
			options.OnRedirect = func(context.Context) error {
				slots.Add(1)
				closedAtSlot.Store(body.closed.Load())
				return nil
			}

			ht, err := New(&options)
			require.NoError(t, err)

			var requests atomic.Int32
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if requests.Add(1) == 1 {
					resp := testResponse(req, http.StatusFound, "/next", "", "HTTP/1.1")
					resp.Body = body
					return resp, nil
				}
				if tc.protocol == HTTP {
					return testResponse(req, http.StatusSwitchingProtocols, "", "", "HTTP/1.1"), nil
				}
				return testResponse(req, http.StatusOK, "", "", "HTTP/2.0"), nil
			})
			ht.client.HTTPClient.Transport = transport
			ht.client2.Transport = transport

			require.True(t, ht.SupportHTTP2(tc.protocol, http.MethodGet, "http://example.invalid/start"))
			require.EqualValues(t, 1, slots.Load(), "the redirect should take one slot")
			require.True(t, closedAtSlot.Load(), "the redirecting response must be drained before the slot is taken")
		})
	}
}

// errorBody fails the body read with the error the gzip retry is looking for.
type errorBody struct{ err error }

func (b *errorBody) Read([]byte) (int, error) { return 0, b.err }

func (b *errorBody) Close() error { return nil }

// The gzip retry sends again, and the context it starts from has to be the one
// the caller gave Do: a stopped internal deadline reports no error, so a caller
// that cancels during the retry would otherwise be answered with the saved
// redirect of the retry's own 302.
func TestGzipRetryKeepsTheCallerContext(t *testing.T) {
	options := DefaultOptions
	options.CdnCheck = "false"
	options.RetryMax = 0
	options.Timeout = time.Second
	options.ClientTimeout = 3 * time.Second
	options.FollowRedirects = true
	options.MaxRedirects = 10

	ht, err := New(&options)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var calls atomic.Int32
	ht.client.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch calls.Add(1) {
		case 1:
			resp := testResponse(req, http.StatusOK, "", "", "HTTP/1.1")
			resp.Body = &errorBody{err: errors.New("gzip: invalid header")}
			return resp, nil
		case 2:
			return testResponse(req, http.StatusFound, "/next", "moved", "HTTP/1.1"), nil
		default:
			// The caller gives up while the redirect target is pending.
			cancel()
			return nil, errors.New("redirect target unreachable")
		}
	})

	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, "http://example.invalid/start", nil)
	require.NoError(t, err)

	resp, err := ht.Do(req, UnsafeOptions{})
	require.Error(t, err, "a cancelled caller must not be answered with the saved redirect")
	require.Nil(t, resp)
	require.EqualValues(t, 3, calls.Load(), "the gzip retry and the redirect both have to be sent")
}

// stalledBody blocks until the test releases it, the way a redirect body that
// never arrives does.
type stalledBody struct {
	release chan struct{}
	closed  atomic.Bool
}

func (b *stalledBody) Read([]byte) (int, error) {
	<-b.release
	return 0, io.EOF
}

func (b *stalledBody) Close() error {
	b.closed.Store(true)
	return nil
}

// A redirect body the probe does not need and the client would skip for its
// size has to be closed, not read, or a stalled one holds the probe until its
// deadline and the redirect destination is never reached.
func TestProbeRedirectDoesNotWaitForALargeBody(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol string
	}{
		{"h2c", HTTP},
		{"direct https", HTTPS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := DefaultOptions
			options.CdnCheck = "false"
			options.RetryMax = 0
			options.Timeout = 5 * time.Second
			options.FollowRedirects = true
			options.MaxRedirects = 10

			body := &stalledBody{release: make(chan struct{})}
			defer close(body.release)

			var closedAtSlot atomic.Bool
			options.OnRedirect = func(context.Context) error {
				closedAtSlot.Store(body.closed.Load())
				return nil
			}

			ht, err := New(&options)
			require.NoError(t, err)

			var requests atomic.Int32
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if requests.Add(1) == 1 {
					resp := testResponse(req, http.StatusFound, "/next", "", "HTTP/1.1")
					resp.Body = body
					resp.ContentLength = 1 << 20
					return resp, nil
				}
				if tc.protocol == HTTP {
					return testResponse(req, http.StatusSwitchingProtocols, "", "", "HTTP/1.1"), nil
				}
				return testResponse(req, http.StatusOK, "", "", "HTTP/2.0"), nil
			})
			ht.client.HTTPClient.Transport = transport
			ht.client2.Transport = transport

			start := time.Now()
			ok := ht.SupportHTTP2(tc.protocol, http.MethodGet, "http://example.invalid/start")
			require.True(t, ok, "the redirect destination has to be reached")
			require.Less(t, time.Since(start), 2*time.Second, "a large redirect body must not be read")
			require.True(t, closedAtSlot.Load(), "the body is closed before the slot is taken")
			require.EqualValues(t, 2, requests.Load())
		})
	}
}
