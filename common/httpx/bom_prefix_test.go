package httpx

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBodyPrefixBOMFollowedByWhitespace(t *testing.T) {
	require.True(t, looksLikeHTML([]byte("\xEF\xBB\xBF\r\n<!DOCTYPE html><html></html>")))
	require.True(t, looksLikeJavaScript([]byte("\xEF\xBB\xBF\n\"use strict\";"), ""))

	ht, err := New(&DefaultOptions)
	require.NoError(t, err)
	html := `<html><body><p>Contact: "support.team"</p><a href="https://link.example-app.com/x">x</a></body></html>`
	for _, prefix := range []string{"", "\xEF\xBB\xBF", "\xEF\xBB\xBF\n"} {
		body := prefix + html
		bd := ht.BodyDomainGrab(&Response{Data: []byte(body), Raw: body})
		require.Equal(t, []string{"example-app.com"}, bd.Domains, "prefix %q", prefix)
		require.Equal(t, []string{"link.example-app.com"}, bd.Fqdns, "prefix %q", prefix)
	}
}
