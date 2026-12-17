package httpx

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetaRefreshURLForms(t *testing.T) {
	ht, err := New(&DefaultOptions)
	require.NoError(t, err)

	tests := map[string]string{
		`<meta http-equiv="refresh" content="0;url=https://plain.refresh.example.com/">`:               "plain.refresh.example.com",
		`<meta http-equiv="refresh" content="0; url='https://single.refresh.example.com/'">`:           "single.refresh.example.com",
		`<meta http-equiv="refresh" content='0; URL="https://double.refresh.example.com/"'>`:           "double.refresh.example.com",
		`<meta http-equiv="refresh" content="5 ; url = https://spaced.refresh.example.com/next">`:      "spaced.refresh.example.com",
		`<meta http-equiv="Refresh" content="0,URL='https://comma.refresh.example.com/'">`:             "comma.refresh.example.com",
		`<meta http-equiv="refresh" content="5 url=https://space.refresh.example.com/">`:               "space.refresh.example.com",
		`<meta http-equiv="refresh" content="0 URL=https://upper.refresh.example.com/target">`:         "upper.refresh.example.com",
		`<meta http-equiv="refresh" content="url=https://nodelay.refresh.example.com/">`:               "nodelay.refresh.example.com",
		`<meta http-equiv="refresh" content="URL=https://commaurl.refresh.example.com/a,b">`:           "commaurl.refresh.example.com",
		`<meta http-equiv="refresh" content="0;example.com/?url=https://nested.refresh.example.com/">`: "nested.refresh.example.com",
	}
	for meta, want := range tests {
		t.Run(want, func(t *testing.T) {
			body := `<html><head>` + meta + `</head><body></body></html>`
			bd := ht.BodyDomainGrab(&Response{Data: []byte(body), Raw: body, Input: "example.org"})
			require.Contains(t, bd.Fqdns, want)
		})
	}
}

func TestMetaRefreshURL(t *testing.T) {
	tests := map[string]string{
		"0;url=https://a.example.com/":     "https://a.example.com/",
		"0; URL='https://a.example.com/x'": "https://a.example.com/x",
		`0;url="https://a.example.com/"`:   "https://a.example.com/",
		"3 ; url = https://a.example.com/": "https://a.example.com/",
		"0, url='https://a.example.com/'":  "https://a.example.com/",
		"0;https://a.example.com/":         "https://a.example.com/",
		"0;url=":                           "",
		"0; url='https://a.example.com/x":  "https://a.example.com/x",

		// forms that worked before quoted and spaced values were supported
		"5 url=https://a.example.com/":                     "https://a.example.com/",
		"0 URL=https://a.example.com/target":               "https://a.example.com/target",
		"url=https://a.example.com/":                       "https://a.example.com/",
		"URL=https://a.example.com/a,b":                    "https://a.example.com/a,b",
		"  URL = 'https://a.example.com/a,b' ":             "https://a.example.com/a,b",
		"0;url=https://a.example.com/a;b":                  "https://a.example.com/a;b",
		"0.5;url=https://a.example.com/":                   "https://a.example.com/",
		"5url=https://a.example.com/":                      "https://a.example.com/",
		"0; junk url=https://a.example.com/":               "https://a.example.com/",
		"0;https://a.example.com/?x=url=y":                 "https://a.example.com/?x=url=y",
		"0;example.com/?url=https://b.example.com/":        "https://b.example.com/",
		"0;example.com/?next=https://b.example.com/":       "example.com/?next=https://b.example.com/",
		"0;http://localhost/?x=url=https://b.example.com/": "https://b.example.com/",
		"0;//a.example.com/?x=url=y":                       "//a.example.com/?x=url=y",
		"url=":                                             "",
		"5":                                                "",
	}
	for content, want := range tests {
		require.Equal(t, want, metaRefreshURL(content), content)
	}
}

func TestMetaRefreshURLUnicodeCaseFolding(t *testing.T) {
	// U+023A ('Ⱥ') grows from 2 UTF-8 bytes to 3 bytes under strings.ToLower,
	// while U+0130 ('İ') shrinks from 2 bytes to 1 byte.
	require.Equal(t, "", metaRefreshURL("ȺȺȺurl="))
	require.Equal(t, "https://a.example.com/", metaRefreshURL("Ⱥurl=https://a.example.com/"))
	require.Equal(t, "https://a.example.com/", metaRefreshURL("İurl=https://a.example.com/"))

	ht, err := New(&DefaultOptions)
	require.NoError(t, err)
	body := `<html><head><meta http-equiv="refresh" content="ȺȺȺurl="></head></html>`
	require.NotPanics(t, func() {
		ht.BodyDomainGrab(&Response{Data: []byte(body), Raw: body, Input: "example.org"})
	})
}
