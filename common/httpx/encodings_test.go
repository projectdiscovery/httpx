package httpx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestDecodeDataDeclaredCharset(t *testing.T) {
	shiftJIS, err := japanese.ShiftJIS.NewEncoder().Bytes([]byte("<title>日本語</title>"))
	require.NoError(t, err)
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("<title>中文</title>"))
	require.NoError(t, err)

	tests := []struct {
		name        string
		contentType string
		body        []byte
		want        string
	}{
		{
			name:        "iso-8859-1 in the Content-Type header",
			contentType: "text/html; charset=iso-8859-1",
			body:        []byte("<title>caf\xe9</title>"),
			want:        "<title>café</title>",
		},
		{
			name:        "windows-1252 in the Content-Type header",
			contentType: "text/html; charset=windows-1252",
			body:        []byte("<title>price \x80 5</title>"),
			want:        "<title>price € 5</title>",
		},
		{
			name:        "quoted charset and upper case",
			contentType: `text/html; charset="ISO-8859-1"`,
			body:        []byte("<title>na\xefve</title>"),
			want:        "<title>naïve</title>",
		},
		{
			name:        "shift_jis in the Content-Type header",
			contentType: "text/html; charset=shift_jis",
			body:        shiftJIS,
			want:        "<title>日本語</title>",
		},
		{
			name:        "charset only in a meta tag",
			contentType: "text/html",
			body:        []byte(`<meta charset="iso-8859-1"><title>caf` + "\xe9" + `</title>`),
			want:        `<meta charset="iso-8859-1"><title>café</title>`,
		},
		{
			name: "charset only in a meta tag and no Content-Type",
			body: []byte(`<meta charset="iso-8859-1"><title>caf` + "\xe9" + `</title>`),
			want: `<meta charset="iso-8859-1"><title>café</title>`,
		},
		{
			name:        "single quoted charset in the Content-Type header",
			contentType: "text/html; charset='iso-8859-1'",
			body:        []byte("<title>caf\xe9</title>"),
			want:        "<title>café</title>",
		},
		{
			name:        "unquoted charset in a meta tag",
			contentType: "text/html",
			body:        []byte(`<meta charset=iso-8859-1><title>caf` + "\xe9" + `</title>`),
			want:        `<meta charset=iso-8859-1><title>café</title>`,
		},
		{
			name:        "an unknown header charset falls back to the page",
			contentType: "text/html; charset=not-a-charset",
			body:        append([]byte(`<meta charset="iso-8859-1"><title>caf`), []byte("\xe9</title>")...),
			want:        `<meta charset="iso-8859-1"><title>café</title>`,
		},
		{
			name:        "the header wins over the page",
			contentType: "text/html; charset=utf-8",
			body:        []byte(`<meta charset="iso-8859-1"><title>café</title>`),
			want:        `<meta charset="iso-8859-1"><title>café</title>`,
		},
		{
			name:        "charset text outside a meta tag is ignored",
			contentType: "text/html",
			body:        []byte(`<script>var s = "charset=utf-8";</script><meta charset="iso-8859-1"><title>caf` + "\xe9" + `</title>`),
			want:        `<script>var s = "charset=utf-8";</script><meta charset="iso-8859-1"><title>café</title>`,
		},
		{
			name:        "charset in a meta http-equiv tag",
			contentType: "text/html",
			body:        []byte(`<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"><title>caf` + "\xe9" + `</title>`),
			want:        `<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1"><title>café</title>`,
		},
		{
			name:        "gbk is still decoded",
			contentType: "text/html; charset=gbk",
			body:        gbk,
			want:        "<title>中文</title>",
		},
		{
			name:        "utf-8 is left alone",
			contentType: "text/html; charset=utf-8",
			body:        []byte("<title>café 日本語</title>"),
			want:        "<title>café 日本語</title>",
		},
		{
			name:        "no charset is left alone",
			contentType: "text/html",
			body:        []byte("<title>caf\xe9</title>"),
			want:        "<title>caf\xe9</title>",
		},
		{
			name:        "unknown charset is left alone",
			contentType: "text/html; charset=not-a-charset",
			body:        []byte("<title>caf\xe9</title>"),
			want:        "<title>caf\xe9</title>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.contentType != "" {
				headers.Set("Content-Type", tt.contentType)
			}
			got, err := DecodeData(tt.body, headers)
			require.NoError(t, err)
			require.Equal(t, tt.want, string(got))
		})
	}
}

func TestExtractTitleDeclaredCharset(t *testing.T) {
	headers := http.Header{"Content-Type": []string{"text/html; charset=iso-8859-1"}}
	data, err := DecodeData([]byte("<html><head><title>caf\xe9</title></head></html>"), headers)
	require.NoError(t, err)

	require.Equal(t, "café", ExtractTitle(&Response{Data: data, Raw: string(data)}))
}

func TestDecodeDataCaseInsensitiveHeaderAndExactCharsets(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("<title>中文标题</title>"))
	require.NoError(t, err)

	t.Run("header with spaces around equals", func(t *testing.T) {
		headers := http.Header{"Content-Type": []string{"text/html; charset = gbk"}}
		got, err := DecodeData(gbk, headers)
		require.NoError(t, err)
		require.Equal(t, "<title>中文标题</title>", string(got))
	})

	t.Run("charset with trailing comma or period is decoded", func(t *testing.T) {
		headers := http.Header{"Content-Type": []string{"text/html; charset=GBK,"}}
		got, err := DecodeData(gbk, headers)
		require.NoError(t, err)
		require.Equal(t, "<title>中文标题</title>", string(got))

		latin1Headers := http.Header{"Content-Type": []string{"text/html; charset=iso-8859-1."}}
		got, err = DecodeData([]byte("<title>caf\xe9</title>"), latin1Headers)
		require.NoError(t, err)
		require.Equal(t, "<title>café</title>", string(got))
	})

	t.Run("unknown charset sharing gbk prefix is not decoded as gbk", func(t *testing.T) {
		headers := http.Header{"Content-Type": []string{"text/html; charset=gbk2"}}
		got, err := DecodeData(gbk, headers)
		require.NoError(t, err)
		require.Equal(t, gbk, got)
	})

	t.Run("euc-kr substring in another parameter does not corrupt utf-8", func(t *testing.T) {
		utf8Body := []byte("<title>한국어</title>")
		headers := http.Header{"Content-Type": []string{"text/html; boundary=euc-kr; charset=utf-8"}}
		got, err := DecodeData(utf8Body, headers)
		require.NoError(t, err)
		require.Equal(t, string(utf8Body), string(got))
	})

	t.Run("unknown meta charset sharing gbk or big5 prefix is left alone", func(t *testing.T) {
		bodyGBK := append([]byte(`<meta charset="gbk2">`), gbk...)
		got, err := DecodeData(bodyGBK, http.Header{})
		require.NoError(t, err)
		require.Equal(t, bodyGBK, got)

		bodyBig5 := []byte(`<meta charset="big50"><title>` + "\xa4\xa4\xa4\xe5</title>")
		got, err = DecodeData(bodyBig5, http.Header{})
		require.NoError(t, err)
		require.Equal(t, bodyBig5, got)
	})
}

// The content length of a response without a Content-Length header is the size
// of the body as it was sent, not of its UTF-8 conversion.
func TestDoContentLengthOfNonUTF8Body(t *testing.T) {
	// U+4E2D U+6587 takes 4 bytes in GBK and 6 in UTF-8
	body := bytes.Repeat([]byte{0xD6, 0xD0, 0xCE, 0xC4}, 40)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=gbk")
		if r.URL.Path == "/fixed" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		} else {
			// flushing before the body makes the response chunked
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write(body)
	}))
	defer ts.Close()

	ht, err := New(&DefaultOptions)
	require.NoError(t, err)
	defer ht.Close()

	for _, path := range []string{"/fixed", "/chunked"} {
		req, err := ht.NewRequest(http.MethodGet, ts.URL+path)
		require.NoError(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err)
		require.Equal(t, strings.Repeat("中文", 40), string(resp.Data), path)
		require.Equal(t, len(body), resp.ContentLength, path)
	}
}

func TestDecodeDataIgnoresTagsWithMetaPrefix(t *testing.T) {
	gbk, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte("<meta-data charset=\"gbk\"><title>中文标题</title>"))
	require.NoError(t, err)

	got, err := DecodeData(gbk, http.Header{})
	require.NoError(t, err)
	require.Equal(t, gbk, got, "custom tags beginning with meta must not declare a page charset")
}
