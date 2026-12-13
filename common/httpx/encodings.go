package httpx

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/transform"
)

// Credits: https://gist.github.com/zhangbaohe/c691e1da5bbdc7f41ca5

// Decodegbk converts GBK to UTF-8
func Decodegbk(s []byte) ([]byte, error) {
	I := bytes.NewReader(s)
	O := transform.NewReader(I, simplifiedchinese.GBK.NewDecoder())
	d, e := io.ReadAll(O)
	if e != nil {
		return nil, e
	}
	return d, nil
}

// Decodebig5 converts BIG5 to UTF-8
func Decodebig5(s []byte) ([]byte, error) {
	I := bytes.NewReader(s)
	O := transform.NewReader(I, traditionalchinese.Big5.NewDecoder())
	d, e := io.ReadAll(O)
	if e != nil {
		return nil, e
	}
	return d, nil
}

// Encodebig5 converts UTF-8 to BIG5
func Encodebig5(s []byte) ([]byte, error) {
	I := bytes.NewReader(s)
	O := transform.NewReader(I, traditionalchinese.Big5.NewEncoder())
	d, e := io.ReadAll(O)
	if e != nil {
		return nil, e
	}
	return d, nil
}

func DecodeKorean(s []byte) ([]byte, error) {
	koreanDecoder := korean.EUCKR.NewDecoder()
	return koreanDecoder.Bytes(s)
}

// charsetParamIs reports whether contentType declares exactly this charset.
// contentType is already lowercased and unquoted.
func charsetParamIs(contentType, charset string) bool {
	for _, param := range strings.Split(contentType, ";") {
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if found && strings.TrimSpace(name) == "charset" && strings.TrimRight(strings.TrimSpace(value), ",.") == charset {
			return true
		}
	}
	return false
}

// charsetParam returns the value of the charset parameter of contentType, or
// an empty string. contentType is already lowercased and unquoted.
func charsetParam(contentType string) string {
	for _, param := range strings.Split(contentType, ";") {
		name, value, found := strings.Cut(strings.TrimSpace(param), "=")
		if found && strings.TrimSpace(name) == "charset" {
			return strings.TrimRight(strings.TrimSpace(value), ",.")
		}
	}
	return ""
}

// decodeCharset converts data from the charset named by label to UTF-8. Data
// is returned as is when the label is empty, names UTF-8 or is not known.
func decodeCharset(data []byte, label string) ([]byte, error) {
	if label == "" {
		return data, nil
	}
	encoding, name := charset.Lookup(label)
	if encoding == nil || name == "utf-8" {
		return data, nil
	}
	return encoding.NewDecoder().Bytes(data)
}

// DecodeData converts a response body that is not UTF-8 to UTF-8, using the
// charset declared in the Content-Type header or in the page itself.
func DecodeData(data []byte, headers http.Header) ([]byte, error) {
	// A charset named by the header wins over the page. An unknown label, or
	// no Content-Type at all, falls through to the page.
	headerCharsetKnown := false
	if contentTypes, ok := headers["Content-Type"]; ok {
		contentType := strings.ToLower(strings.Join(contentTypes, ";"))
		// the charset parameter value can be a quoted string (charset="gbk")
		if strings.ContainsAny(contentType, `"'`) {
			contentType = strings.Map(dropQuotes, contentType)
		}

		switch {
		case charsetParamIs(contentType, "gb2312"), charsetParamIs(contentType, "gbk"):
			return Decodegbk(data)
		case charsetParamIs(contentType, "euc-kr"):
			return DecodeKorean(data)
		case charsetParamIs(contentType, "big5"):
			return Decodebig5(data)
		}

		// Any other charset declared in the header, such as iso-8859-1. A label
		// that is not a charset is ignored, and the page is looked at instead.
		if label := charsetParam(contentType); label != "" {
			if encoding, name := charset.Lookup(label); encoding != nil {
				headerCharsetKnown = true
				if name != "utf-8" {
					return encoding.NewDecoder().Bytes(data)
				}
			}
		}
	}
	if headerCharsetKnown {
		return data, nil
	}

	// Charset declared in a meta tag. This runs when the header is missing too.
	mcontentType := metaCharset(data)
	switch mcontentType {
	case "gb2312", "gbk":
		return Decodegbk(data)
	case "big5":
		return Decodebig5(data)
	}
	return decodeCharset(data, mcontentType)
}

// dropQuotes removes the quotes around a charset parameter value.
func dropQuotes(r rune) rune {
	if r == '"' || r == '\'' {
		return -1
	}
	return r
}

// metaTagWindow bounds how much of the page is read from a "<" that starts a
// meta tag. The pattern cannot cross a ">", so a window that holds the tag is
// enough; this only leaves out an unterminated tag whose charset sits more than
// this far from its start. It also bounds the work: each window is examined
// once and the walk moves past it.
const metaTagWindow = 1024

// charsetLabelRoom is how much more of the page is read when a charset value
// runs into the edge of the window: no charset name is longer than this.
const charsetLabelRoom = 64

// metaCharset returns the charset declared by the first meta tag of the page
// that declares one, lowercased and stripped of the trailing separators, or ""
// when the page declares none.
//
// It walks the "<" of the page and runs the pattern only on one that starts a
// meta tag: the pattern is case-insensitive, so searching the whole page with
// it walks every byte through the regexp engine, which on a large page costs
// more than reading the body does.
func metaCharset(data []byte) string {
	for rest := data; len(rest) > 0; {
		start := bytes.IndexByte(rest, '<')
		if start < 0 {
			return ""
		}
		rest = rest[start:]
		if !isMetaTagStart(rest) {
			rest = rest[1:]
			continue
		}
		// the window ends at the tag's ">", and at the bound when the tag is not
		// terminated within it: the pattern cannot cross a ">" anyway
		window := rest
		if len(window) > metaTagWindow {
			window = window[:metaTagWindow]
		}
		cut := len(rest) > len(window)
		if end := bytes.IndexByte(window, '>'); end >= 0 {
			window = window[:end+1]
			cut = false
		}
		idx := reContentType.FindSubmatchIndex(window)
		if idx != nil && cut && idx[3] == len(window) && len(rest) > len(window) {
			// the value runs into the bound: read a little more, so a value the
			// bound cut is not taken for a shorter charset that it starts with
			window = rest[:min(len(rest), len(window)+charsetLabelRoom)]
			idx = reContentType.FindSubmatchIndex(window)
			// the window is only cut when bytes of the page are still unread
			cut = len(window) < len(rest)
		}
		if idx != nil && (!cut || idx[3] < len(window)) {
			// a value that ends before the bound is complete, whether or not the
			// tag it belongs to runs past it
			return strings.TrimRight(strings.ToLower(string(window[idx[2]:idx[3]])), ",.")
		}
		// the pattern saw everything in the window, a meta tag that starts
		// inside it included: move past what was examined instead of rescanning
		// it from the next "<", which would make a body of unclosed tags
		// quadratic. A "<" the bound cut is kept, as it can start a tag of its
		// own whose declaration sits within the bound.
		advance := len(window)
		if cut {
			if last := bytes.LastIndexByte(window, '<'); last > 0 {
				advance = last
			} else {
				advance = 1
			}
		}
		rest = rest[advance:]
	}
	return ""
}

// isMetaTagStart reports whether tag begins a meta tag: "<meta" in any case,
// followed by what the pattern's word boundary needs.
func isMetaTagStart(tag []byte) bool {
	const name = "meta"
	if len(tag) < 1+len(name) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := tag[1+i] | 0x20
		if c != name[i] {
			return false
		}
	}
	if len(tag) > 1+len(name) {
		c := tag[1+len(name)]
		// a word character after the name makes it a longer word
		if c == '_' || ('0' <= c && c <= '9') || ('a' <= c|0x20 && c|0x20 <= 'z') {
			return false
		}
	}
	return true
}
