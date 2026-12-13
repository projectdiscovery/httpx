package httpx

import (
	"bytes"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDecodeDataAllocatesLittle covers the fixed cost of decoding one response:
// the quoted-charset cleanup used to build a strings.Replacer on every response
// with a Content-Type header, which allocates a few kilobytes of trie for a
// parameter that is almost never quoted.
func TestDecodeDataAllocatesLittle(t *testing.T) {
	body := []byte("<html><head><title>hello</title></head></html>")
	headers := http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}

	const runs = 200
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		if _, err := DecodeData(body, headers); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)

	perCall := (after.TotalAlloc - before.TotalAlloc) / runs
	require.Less(t, perCall, uint64(1024),
		"decoding a response body must not build a replacer for its content type, %d bytes/op", perCall)
}

// TestMetaCharsetIsFoundDeepInTheBody covers the meta tag walk: the charset a
// page declares can sit anywhere in it, and bounding the search around the "<"
// that starts the tag must not lose it.
func TestMetaCharsetIsFoundDeepInTheBody(t *testing.T) {
	body := append(bytes.Repeat([]byte("<p>filler</p>\n"), 20_000), []byte(`<meta charset="iso-8859-1"><title>caf`+"\xe9"+`</title>`)...)
	headers := http.Header{"Content-Type": []string{"text/html"}}

	decoded, err := DecodeData(body, headers)
	require.NoError(t, err)
	require.Contains(t, string(decoded), "café", "the charset of a meta tag late in the page is honoured")
}

// TestMetaCharsetIgnoresALongerWord covers the boundary the pattern puts after
// the tag name: <metadata> is not a meta tag, and its charset attribute is not
// one either.
func TestMetaCharsetIgnoresALongerWord(t *testing.T) {
	body := []byte(`<metadata charset="iso-8859-1"><title>caf` + "\xe9" + `</title>`)
	decoded, err := DecodeData(body, http.Header{"Content-Type": []string{"text/html"}})
	require.NoError(t, err)
	require.Equal(t, body, decoded, "a charset attribute of <metadata> is not the page's charset")
}

// TestMetaCharsetIsReadInAnyCase covers the tag name and attribute case: the
// pattern matches them either way, so the walk in front of it has to as well.
func TestMetaCharsetIsReadInAnyCase(t *testing.T) {
	body := []byte(`<META CHARSET="iso-8859-1"><title>caf` + "\xe9" + `</title>`)
	decoded, err := DecodeData(body, http.Header{"Content-Type": []string{"text/html"}})
	require.NoError(t, err)
	require.Contains(t, string(decoded), "café")
}

func decodeBenchBody(size int) []byte {
	body := bytes.Repeat([]byte("<p>hello world</p>"), size/18+1)
	return body[:size]
}

// BenchmarkDecodeDataLargePage covers the meta tag prescan of a page that
// declares no charset in its header, which is where the pattern used to walk
// the whole body through the regexp engine.
func BenchmarkDecodeDataLargePage(b *testing.B) {
	body := decodeBenchBody(1 << 20)
	headers := http.Header{"Content-Type": []string{"text/html"}}
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := DecodeData(body, headers); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkDecodeDataSmallPage covers the fixed cost of a small response.
func BenchmarkDecodeDataSmallPage(b *testing.B) {
	body := decodeBenchBody(2 << 10)
	headers := http.Header{"Content-Type": []string{"text/html"}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := DecodeData(body, headers); err != nil {
			b.Fatal(err)
		}
	}
}

// TestMetaCharsetStaysLinearOnUnclosedTags covers a page that is a run of
// unclosed meta tags: every one of them starts a window, and the walk has to
// move past what it examined instead of rescanning the rest of the page from
// the next "<", which is quadratic.
func TestMetaCharsetStaysLinearOnUnclosedTags(t *testing.T) {
	body := bytes.Repeat([]byte("<meta "), (1<<20)/6)
	headers := http.Header{"Content-Type": []string{"text/html"}}

	started := time.Now()
	decoded, err := DecodeData(body, headers)
	elapsed := time.Since(started)
	require.NoError(t, err)
	require.Equal(t, body, decoded, "no charset is declared, so the page is returned as it is")
	require.Less(t, elapsed, 2*time.Second,
		"a page of unclosed meta tags took %s, which is the quadratic walk", elapsed)
}
