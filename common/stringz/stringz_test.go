package stringz

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeScheme(t *testing.T) {
	tests := map[string]string{
		"HTTP://example.com":          "http://example.com",
		"Https://example.com:8443/a":  "https://example.com:8443/a",
		"WS://example.com/socket":     "ws://example.com/socket",
		"http://example.com":          "http://example.com",
		"https://example.com":         "https://example.com",
		"example.com":                 "example.com",
		"example.com:8080/path":       "example.com:8080/path",
		"//example.com/protocol-rel":  "//example.com/protocol-rel",
		"1http://example.com":         "1http://example.com",
		"http://user:pa//ss@host.com": "http://user:pa//ss@host.com",
		"":                            "",
	}
	for input, expected := range tests {
		t.Run(input, func(t *testing.T) {
			require.Equal(t, expected, NormalizeScheme(input))
		})
	}
}

func TestURLDefaultPortPreservesEncoding(t *testing.T) {
	require.Equal(t, "http://example.com:80/api/%20test?keep=1#part%20one",
		AddURLDefaultPort("http://example.com/api/%20test?keep=1#part%20one"))
	require.Equal(t, "https://example.com:443/%20test?keep=1",
		AddURLDefaultPort("https://example.com/%20test?keep=1"))
	require.Equal(t, "http://example.com:80/a|b",
		AddURLDefaultPort("http://example.com/a|b"))
	require.Equal(t, "http://[::1]:80/a|b?keep=1",
		AddURLDefaultPort("http://[::1]/a|b?keep=1"))
	require.Equal(t, "http://user:pass@example.com:80/a|b",
		AddURLDefaultPort("http://user:pass@example.com/a|b"))
	require.Equal(t, "http://example.com:80?keep=1",
		AddURLDefaultPort("http://example.com?keep=1"))
	require.Equal(t, "http://example.com:80#part%20one",
		AddURLDefaultPort("http://example.com#part%20one"))
	require.Equal(t, "http://example.com:80",
		AddURLDefaultPort("http://example.com"))
	require.Equal(t, "https://example.com:443",
		AddURLDefaultPort("https://example.com"))
	require.Equal(t, "http://127.0.0.1:8080/api/%20test?keep=1",
		AddURLDefaultPort("http://127.0.0.1:8080/api/%20test?keep=1"))
	require.Equal(t, "https://example.com:80/a|b",
		AddURLDefaultPort("https://example.com:80/a|b"))
	require.Equal(t, "http://example.com:443/a|b",
		AddURLDefaultPort("http://example.com:443/a|b"))
	require.Equal(t, "example.com",
		AddURLDefaultPort("example.com"))

	require.Equal(t, "http://example.com/api/%20test?keep=1#part%20one",
		RemoveURLDefaultPort("http://example.com:80/api/%20test?keep=1#part%20one"))
	require.Equal(t, "https://example.com/%20test?keep=1",
		RemoveURLDefaultPort("https://example.com:443/%20test?keep=1"))
	require.Equal(t, "http://example.com/a|b",
		RemoveURLDefaultPort("http://example.com:80/a|b"))
	require.Equal(t, "https://[::1]/a|b?keep=1",
		RemoveURLDefaultPort("https://[::1]:443/a|b?keep=1"))
	require.Equal(t, "http://user:pass@example.com/a|b",
		RemoveURLDefaultPort("http://user:pass@example.com:80/a|b"))
	require.Equal(t, "http://example.com#part%20one",
		RemoveURLDefaultPort("http://example.com:80#part%20one"))
	require.Equal(t, "http://example.com",
		RemoveURLDefaultPort("http://example.com:80"))
	require.Equal(t, "https://example.com",
		RemoveURLDefaultPort("https://example.com:443"))
	require.Equal(t, "http://127.0.0.1:8080/api/%20test?keep=1",
		RemoveURLDefaultPort("http://127.0.0.1:8080/api/%20test?keep=1"))
	require.Equal(t, "https://example.com:80/a|b",
		RemoveURLDefaultPort("https://example.com:80/a|b"))
	require.Equal(t, "http://example.com:443/a|b",
		RemoveURLDefaultPort("http://example.com:443/a|b"))
	require.Equal(t, "example.com",
		RemoveURLDefaultPort("example.com"))
}

func TestIsBase64Icon(t *testing.T) {
	valid := []string{
		"data:image/png;base64,iVBORw0KGgo=",
		"DATA:image/x-icon;BASE64,AAAB",
		"data:image/svg+xml;charset=utf-8;base64,PHN2Zz4=",
	}
	for _, tc := range valid {
		require.True(t, IsBase64Icon(tc), "expected valid base64 icon: %q", tc)
	}

	invalid := []string{
		"",
		"image/png,v2.ico",
		"image/png;base64,iVBORw0KGgo=",
		"data:image/svg+xml,<svg/>",
		"data:image/svg+xml;charset=utf-8,%3Csvg%3E",
		"data:text/html;base64,PGh0bWw+",
		"data:image/png;base64,",
		"data:image/png;base64,   ",
		"https://example.com/favicon.ico",
	}
	for _, tc := range invalid {
		require.False(t, IsBase64Icon(tc), "expected invalid base64 icon: %q", tc)
	}
}

func TestDecodeBase64Icon(t *testing.T) {
	got, err := DecodeBase64Icon("data:image/png;base64,aGVsbG8=")
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), got)

	invalid := []string{
		"",
		"no-comma",
		"data:image/png;base64,",
		"data:image/png;base64,   ",
		"data:image/png;base64,!!!invalid!!!",
	}
	for _, tc := range invalid {
		_, err := DecodeBase64Icon(tc)
		require.Error(t, err, "expected decode error for: %q", tc)
	}
}
