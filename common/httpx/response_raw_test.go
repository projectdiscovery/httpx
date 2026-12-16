package httpx

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// TestRawResponseIsHeadersPlusBody pins the shape of the raw response: it is
// the header section followed by the body, and the header section is what
// RawHeaders holds.
func TestRawResponseIsHeadersPlusBody(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 1000)
	for _, test := range []struct {
		name  string
		sized bool
	}{
		{"sized", true},
		{"chunked", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				if test.sized {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				}
				_, _ = w.Write(body)
			}))
			defer srv.Close()

			resp := doLocal(t, newLocalHTTPX(t), srv.URL)

			require.Equal(t, body, resp.Data, "the body must be read whole")
			require.Equal(t, resp.RawHeaders, resp.Raw[:len(resp.RawHeaders)],
				"the raw response must start with the dumped headers")
			if test.sized {
				require.Equal(t, resp.RawHeaders+string(body), resp.Raw,
					"the raw response must be the headers followed by the body")
			} else {
				// a chunked response keeps its framing: the raw response is one a
				// reader parses back to the same body
				require.Contains(t, resp.RawHeaders, "Transfer-Encoding: chunked")
				parsed, err := http.ReadResponse(bufio.NewReader(strings.NewReader(resp.Raw)), nil)
				require.NoError(t, err, "the raw response must be a parsable response")
				parsedBody, err := io.ReadAll(parsed.Body)
				require.NoError(t, err)
				require.Equal(t, body, parsedBody)
			}
		})
	}
}

// TestRawResponseOfSkippedBody covers the status codes whose body is not read:
// the raw response is the header section alone.
func TestRawResponseOfSkippedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"abc"`)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()

	resp := doLocal(t, newLocalHTTPX(t), srv.URL)

	require.Equal(t, http.StatusNotModified, resp.StatusCode)
	require.Empty(t, resp.Data)
	require.Equal(t, resp.RawHeaders, resp.Raw)
}

// TestReadResponseBodyReservesAdvertisedLength locks in the reservation of the
// advertised length: growing the buffer while reading a body of a known size
// copies it once more than needed.
func TestReadResponseBodyReservesAdvertisedLength(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 1<<20)

	got, err := readResponseBody(bytes.NewReader(body), int64(len(body)), 0)
	require.NoError(t, err)
	require.Equal(t, body, got)

	// the buffer itself and the one reservation it makes
	reader := bytes.NewReader(body)
	allocs := testing.AllocsPerRun(10, func() {
		reader.Reset(body)
		_, _ = readResponseBody(reader, int64(len(body)), 0)
	})
	require.LessOrEqual(t, allocs, float64(2),
		"reading a body of a known length must reserve it once, got %v allocs/op", allocs)
}

// TestReadResponseBodyDoesNotReserveAnAdvertisedLie keeps a server that
// advertises a huge body from making the client reserve it before sending
// anything.
func TestReadResponseBodyDoesNotReserveAnAdvertisedLie(t *testing.T) {
	body := []byte("small")
	got, err := readResponseBody(bytes.NewReader(body), 1<<40, 0)
	require.NoError(t, err)
	require.Equal(t, body, got)
}

// TestDoCopiesTheBodyOnce guards the response path against reading the body
// more than once: it used to be read into a dump buffer, serialized with the
// headers into a second one, and then read again into the response data. The
// per-request overhead (a connection of its own, the dialer history) does not
// scale with the body, so the marginal allocation between two body sizes is
// what the copies show up in.
func TestDoCopiesTheBodyOnce(t *testing.T) {
	marginal := func(size int) uint64 {
		body := bytes.Repeat([]byte("a"), size)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write(body)
		}))
		defer srv.Close()

		ht := newLocalHTTPX(t)
		do := func() {
			req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
			require.NoError(t, err)
			resp, err := ht.Do(req, UnsafeOptions{})
			require.NoError(t, err)
			require.Len(t, resp.Data, size)
		}
		// warm up, and check the raw response outside the measured loop: the
		// comparison copies the body itself
		do()
		warm, err := func() (*Response, error) {
			req, reqErr := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
			require.NoError(t, reqErr)
			return ht.Do(req, UnsafeOptions{})
		}()
		require.NoError(t, err)
		require.Equal(t, warm.RawHeaders+string(body), warm.Raw)

		const runs = 20
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for i := 0; i < runs; i++ {
			do()
		}
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / runs
	}

	const small, large = 64 << 10, 320 << 10
	smallAlloc, largeAlloc := marginal(small), marginal(large)
	perByte := float64(largeAlloc-smallAlloc) / float64(large-small)
	require.Less(t, perByte, float64(3),
		"each body byte allocated %.1f bytes (%d for %d, %d for %d): the body is copied more than the two times a single read costs",
		perByte, smallAlloc, small, largeAlloc, large)
}

// TestHeadResponseReservesNoBody guards a HEAD response from reserving the
// length it announces: it carries no body, so the reservation is wasted.
func TestHeadResponseReservesNoBody(t *testing.T) {
	require.Zero(t, bodySizeHint(http.MethodHead, 8<<20))
	require.Equal(t, int64(4096), bodySizeHint(http.MethodGet, 4096))
}

// TestTruncatedChunkedBodyKeepsTheBytes covers a chunked response the server
// closes before its last chunk: the bytes it did send are still a response, as
// they were when the whole response was dumped before being read.
func TestTruncatedChunkedBodyKeepsTheBytes(t *testing.T) {
	const sent = "hello world"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
		_, _ = buf.WriteString(strconv.FormatInt(int64(len(sent)), 16) + "\r\n" + sent + "\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	ht := newLocalHTTPX(t)
	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err, "the bytes the server sent are a response")
	require.Equal(t, sent, string(resp.Data))
}

func BenchmarkDoResponseBody(b *testing.B) {
	const size = 1 << 20
	body := bytes.Repeat([]byte("a"), size)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 5 * time.Second
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(b, err)

	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
		require.NoError(b, err)
		if _, err := ht.Do(req, UnsafeOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

// TestShortBodyOfAdvertisedLengthIsAnError covers a response that announces a
// Content-Length it does not send: the whole-response dump failed it with
// "ContentLength=x with Body length y", and reading the body once does not make
// a broken response a good one. The unsafe path reads through rawhttp, whose
// LimitReader ends a short body as a clean EOF rather than as the error the
// standard library reports, so both paths are checked.
func TestShortBodyOfAdvertisedLengthIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 20\r\n\r\nhello")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name   string
		unsafe bool
	}{
		{"client", false},
		{"unsafe", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 5 * time.Second
			options.RetryMax = 0
			options.Unsafe = tc.unsafe
			ht, err := New(&options)
			require.NoError(t, err)
			req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
			require.NoError(t, err)
			_, err = ht.Do(req, UnsafeOptions{})
			require.Error(t, err, "a body shorter than its Content-Length must not be reported as a response")
		})
	}
}

// TestHeadChunkedResponseHasNoBodySection covers a HEAD response that announces
// chunked framing: it carries no body, so its raw form is the headers the server
// sent, without a terminating chunk the server never wrote.
func TestHeadChunkedResponseHasNoBodySection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	ht := newLocalHTTPX(t)
	req, err := retryablehttp.NewRequest(http.MethodHead, srv.URL, nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.Equal(t, resp.RawHeaders, resp.Raw, "a HEAD response is its headers alone")
}

// TestChunkedTrailerIsKept covers the trailer values a chunked response sends
// after its last chunk: the dump wrote them, so the assembled raw response
// keeps them and parses back to the same trailer.
func TestChunkedTrailerIsKept(t *testing.T) {
	const sent = "hello"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n")
		_, _ = buf.WriteString(strconv.FormatInt(int64(len(sent)), 16) + "\r\n" + sent + "\r\n")
		_, _ = buf.WriteString("0\r\nX-Checksum: done\r\n\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	resp := doLocal(t, newLocalHTTPX(t), srv.URL)
	require.Equal(t, sent, string(resp.Data))
	require.Contains(t, resp.Raw, "X-Checksum: done", "the trailer values the server sent are part of the raw response")

	parsed, err := http.ReadResponse(bufio.NewReader(strings.NewReader(resp.Raw)), nil)
	require.NoError(t, err)
	parsedBody, err := io.ReadAll(parsed.Body)
	require.NoError(t, err)
	require.Equal(t, sent, string(parsedBody))
	require.Equal(t, "done", parsed.Trailer.Get("X-Checksum"))
}

// TestChunkedBodyIsOnePayloadChunk covers the framing the dump produced: the
// body was rewound into a bytes.Reader, which writes itself to the chunked
// writer in one call, so a match that spans a chunk boundary sees the body
// whole instead of with framing inside it.
func TestChunkedBodyIsOnePayloadChunk(t *testing.T) {
	// one byte past a 32 KiB copy buffer, so a chunk-per-copy split would land
	// inside the marker
	body := strings.Repeat("x", 32764) + "BEGIN-END"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
		_, _ = buf.WriteString(strconv.FormatInt(int64(len(body)), 16) + "\r\n" + body + "\r\n0\r\n\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	resp := doLocal(t, newLocalHTTPX(t), srv.URL)
	require.Equal(t, body, string(resp.Data))
	require.Contains(t, resp.Raw, "BEGIN-END", "the body is one payload chunk, so a match across it still lands")

	parsed, err := http.ReadResponse(bufio.NewReader(strings.NewReader(resp.Raw)), nil)
	require.NoError(t, err)
	parsedBody, err := io.ReadAll(parsed.Body)
	require.NoError(t, err)
	require.Equal(t, body, string(parsedBody))
}

// TestTrailerDeclarationNamesEveryTrailer covers the Trailer header the dump
// wrote: reading the body adds the trailers the response did not declare, and
// the header section named them all.
func TestTrailerDeclarationNamesEveryTrailer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nTrailer: X-Declared\r\n\r\n")
		_, _ = buf.WriteString("2\r\nhi\r\n0\r\nX-Declared: a\r\nX-Extra: b\r\n\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	resp := doLocal(t, newLocalHTTPX(t), srv.URL)
	require.Contains(t, resp.Raw, "Trailer: X-Declared,X-Extra",
		"the raw response names every trailer it carries")
	require.Contains(t, resp.RawHeaders, "Trailer: X-Declared",
		"the headers alone are the ones the server declared")
	require.Contains(t, resp.Raw, "X-Extra: b")

	parsed, err := http.ReadResponse(bufio.NewReader(strings.NewReader(resp.Raw)), nil)
	require.NoError(t, err)
	_, err = io.ReadAll(parsed.Body)
	require.NoError(t, err)
	require.Equal(t, "b", parsed.Trailer.Get("X-Extra"))
}

// TestUndeclaredTrailerIsDeclaredAfterTransferEncoding covers where the dump put
// a trailer the response did not declare: right after Transfer-Encoding, before
// the headers the server sent, so order-sensitive matches see the same bytes.
func TestUndeclaredTrailerIsDeclaredAfterTransferEncoding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nX-Z: 1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
		_, _ = buf.WriteString("2\r\nhi\r\n0\r\nX-T: 9\r\n\r\n")
		require.NoError(t, buf.Flush())
		_ = conn.Close()
	}))
	defer srv.Close()

	resp := doLocal(t, newLocalHTTPX(t), srv.URL)
	require.Contains(t, resp.Raw, "Transfer-Encoding: chunked\r\nTrailer: X-T\r\nContent-Type: text/plain")
}

// TestBodyCutByTheClientTimeoutKeepsItsBytes covers a body that stops at the
// client's timeout: an SSE stream or a slow chunked download that runs past
// -timeout. The bytes the server sent before the deadline are a response, which
// is what the full dump returned for a chunked or close-delimited body.
func TestBodyCutByTheClientTimeoutKeepsItsBytes(t *testing.T) {
	const sent = "data: hello\n\n"
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		require.NoError(t, err)
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		_, _ = buf.WriteString(strconv.FormatInt(int64(len(sent)), 16) + "\r\n" + sent + "\r\n")
		require.NoError(t, buf.Flush())
		// hold the stream open, so the client's timeout is what ends the read
		<-release
		_ = conn.Close()
	}))
	defer srv.Close()
	defer close(release)

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 300 * time.Millisecond
	options.RetryMax = 0
	ht, err := New(&options)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err, "a body cut by the client timeout is a response, not an error")
	require.Equal(t, sent, string(resp.Data), "the bytes the server sent before the timeout are kept")
}

type testRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f testRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type closeCountingBody struct {
	reader io.Reader
	closed bool
}

func (b *closeCountingBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *closeCountingBody) Close() error {
	b.closed = true
	return nil
}

type failingBodyReader struct{}

func (failingBodyReader) Read([]byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

// TestCappedResponseKeepsShortBody covers a response whose advertised length
// exceeds the read cap while its actual body ends below it: the read is capped
// by the advertised length, so the short body is the response the server sent.
func TestCappedResponseKeepsShortBody(t *testing.T) {
	const advertised = 1000
	const sent = "0123456789"

	options := DefaultOptions
	options.CdnCheck = "false"
	options.Timeout = 2 * time.Second
	options.RetryMax = 0
	options.MaxResponseBodySizeToRead = 100
	ht, err := New(&options)
	require.NoError(t, err)
	defer ht.Dialer.Close()

	rt := testRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			Status:        "200 OK",
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Length": {strconv.Itoa(advertised)}, "Content-Type": {"text/plain"}},
			ContentLength: advertised,
			Body:          io.NopCloser(strings.NewReader(sent)),
			Request:       req,
		}, nil
	})
	ht.client.HTTPClient.Transport = rt
	ht.client.HTTPClient2.Transport = rt

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com", nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err, "a body shorter than its advertised length below the read cap is still a response")
	require.NotNil(t, resp)
	require.Equal(t, sent, string(resp.Data))
}

// TestZeroReadCapClosesBodyOnEarlyReturn covers a rejection before the normal
// close when no read cap is configured.
func TestZeroReadCapClosesBodyOnEarlyReturn(t *testing.T) {
	for _, tc := range []struct {
		name          string
		contentLength int64
		reader        func() io.Reader
	}{
		{"short body", 20, func() io.Reader { return strings.NewReader("hello") }},
		{"read error", 0, func() io.Reader { return failingBodyReader{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := DefaultOptions
			options.CdnCheck = "false"
			options.Timeout = 2 * time.Second
			options.RetryMax = 0
			options.MaxResponseBodySizeToRead = 0
			ht, err := New(&options)
			require.NoError(t, err)
			defer ht.Dialer.Close()

			body := &closeCountingBody{reader: tc.reader()}
			rt := testRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				header := http.Header{"Content-Type": {"text/plain"}}
				if tc.contentLength > 0 {
					header.Set("Content-Length", strconv.FormatInt(tc.contentLength, 10))
				}
				return &http.Response{
					Status:        "200 OK",
					StatusCode:    http.StatusOK,
					Proto:         "HTTP/1.1",
					ProtoMajor:    1,
					ProtoMinor:    1,
					Header:        header,
					ContentLength: tc.contentLength,
					Body:          body,
					Request:       req,
				}, nil
			})
			ht.client.HTTPClient.Transport = rt
			ht.client.HTTPClient2.Transport = rt

			req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.com", nil)
			require.NoError(t, err)
			_, err = ht.Do(req, UnsafeOptions{})
			require.Error(t, err)
			require.True(t, body.closed, "the body must be closed when the response is rejected")
		})
	}
}
