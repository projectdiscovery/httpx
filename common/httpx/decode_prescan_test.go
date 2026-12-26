package httpx

import (
	"bytes"
	"net/http"
	"runtime"
	"strings"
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

// TestMetaCharsetTagNameBoundary covers the characters that can follow "<meta":
// white space, "/" and ">" end the tag name, anything else makes it the name of
// another element.
func TestMetaCharsetTagNameBoundary(t *testing.T) {
	for _, name := range []string{"meta-data", "meta:data", "meta.data", "meta_data", "meta2"} {
		body := []byte(`<` + name + ` charset="gbk">`)
		require.Empty(t, metaCharset(body), "<%s> is not a meta tag", name)
		require.Equal(t, "iso-8859-1", metaCharset(append(body, `<meta charset="iso-8859-1">`...)),
			"the meta tag after <%s> declares the charset", name)
	}
	for _, quoted := range []string{
		`<meta-data charset="utf-8" data="<meta charset=gbk>">`,
		`<meta-data charset="utf-8" data="> <meta charset=gbk>">`,
		`<meta-data data = '> <meta charset=gbk>'>`,
		`<meta-data data=it's>`,
		`<meta-data data=x='>`,
		`<meta-data ='>`,
	} {
		require.Empty(t, metaCharset([]byte(quoted)), "%s declares no charset", quoted)
		require.Equal(t, "iso-8859-1", metaCharset([]byte(quoted+`<meta charset="iso-8859-1"><p title='x'>`)),
			"the meta tag after %s declares the charset", quoted)
	}
	// a quote inside an unquoted value opens nothing
	require.Equal(t, "gbk", metaCharset([]byte(`<meta-data data=x='><meta charset=gbk><p title='x'>`)))
	// nor does a quote that is never closed hide the rest of the page
	require.Equal(t, "gbk", metaCharset([]byte(`<meta-data data="><meta charset=gbk>`)))
	for _, separator := range []string{" ", "\t", "\n", "\f", "\r", "/"} {
		body := []byte("<meta" + separator + `charset="gbk">`)
		require.Equal(t, "gbk", metaCharset(body), "%q ends the tag name", separator)
	}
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

// TestMetaCharsetFindsACharsetAfterALongAttribute covers a closed tag whose
// charset sits far from its "<": the search is bounded by the tag's ">", not by
// a fixed window, so a long attribute before the charset does not hide it.
func TestMetaCharsetFindsACharsetAfterALongAttribute(t *testing.T) {
	body := []byte(`<meta content="` + strings.Repeat("a", 1100) + `" charset=gbk>`)
	require.Equal(t, "gbk", metaCharset(body))

	page := append([]byte(`<html><head>`), body...)
	page = append(page, []byte(`</head><body>`+"\xbb\xfa\xc6\xf7"+`</body></html>`)...)
	decoded, err := DecodeData(page, http.Header{"Content-Type": []string{"text/html"}})
	require.NoError(t, err)
	require.Contains(t, string(decoded), "机器", "a charset after a long attribute is the page's charset")
}

// TestMetaCharsetFindsATagInsideATag covers a meta tag that starts inside
// another: the search of the outer tag covers it, so its charset is read.
func TestMetaCharsetFindsATagInsideATag(t *testing.T) {
	body := []byte("<meta " + strings.Repeat(" ", 1016) + "<meta charset=iso-8859-1 >")
	require.Equal(t, "iso-8859-1", metaCharset(body))
}

// TestMetaCharsetReadsAValueInATagWithNoEnd covers a page whose last tag is
// never closed: the value is complete, so the missing ">" is not a boundary.
func TestMetaCharsetReadsAValueInATagWithNoEnd(t *testing.T) {
	body := []byte("<meta " + strings.Repeat(" ", 1000) + "charset=iso-8859-15 ")
	require.Equal(t, "iso-8859-15", metaCharset(body))
}

// TestMetaCharsetReadsAValueAtTheEndOfThePage covers a page that ends with its
// charset value: the value is complete, so the end of the page is not a
// boundary either.
func TestMetaCharsetReadsAValueAtTheEndOfThePage(t *testing.T) {
	body := []byte("<meta " + strings.Repeat(" ", 1000) + "charset=iso-8859-15")
	require.Equal(t, "iso-8859-15", metaCharset(body))
}

// TestMetaCharsetReadsAValueBeforeALongTagEnd covers a tag whose ">" sits far
// past its charset: the value is read, not rejected for where the tag ends.
func TestMetaCharsetReadsAValueBeforeALongTagEnd(t *testing.T) {
	body := []byte(`<meta charset="iso-8859-1"` + strings.Repeat(" ", 1100) + `><title>caf` + "\xe9" + `</title>`)
	require.Equal(t, "iso-8859-1", metaCharset(body))
}
