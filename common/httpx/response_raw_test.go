package httpx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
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
			require.Equal(t, resp.RawHeaders+string(body), resp.Raw,
				"the raw response must be the headers followed by the body")
			require.Equal(t, resp.RawHeaders, resp.Raw[:len(resp.RawHeaders)],
				"the raw response must start with the dumped headers")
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
	allocs := testing.AllocsPerRun(10, func() {
		_, _ = readResponseBody(bytes.NewReader(body), int64(len(body)), 0)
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
