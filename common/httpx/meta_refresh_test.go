package httpx

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetaRefreshURLForms(t *testing.T) {
	ht, err := New(&DefaultOptions)
	require.NoError(t, err)

	tests := map[string]string{
		`<meta http-equiv="refresh" content="0;url=https://plain.refresh.example.com/">`:          "plain.refresh.example.com",
		`<meta http-equiv="refresh" content="0; url='https://single.refresh.example.com/'">`:      "single.refresh.example.com",
		`<meta http-equiv="refresh" content='0; URL="https://double.refresh.example.com/"'>`:      "double.refresh.example.com",
		`<meta http-equiv="refresh" content="5 ; url = https://spaced.refresh.example.com/next">`: "spaced.refresh.example.com",
		`<meta http-equiv="Refresh" content="0,URL='https://comma.refresh.example.com/'">`:        "comma.refresh.example.com",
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
		"0":                                "",
		"0;url=":                           "",
		"0; url='https://a.example.com/x":  "https://a.example.com/x",
	}
	for content, want := range tests {
		require.Equal(t, want, metaRefreshURL(content), content)
	}
}
