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
	require.Equal(t, "http://example.com:80/api/%20test?keep=1#frag",
		AddURLDefaultPort("http://example.com/api/%20test?keep=1#frag"))
	require.Equal(t, "https://example.com:443/%20test?keep=1",
		AddURLDefaultPort("https://example.com/%20test?keep=1"))
	require.Equal(t, "http://127.0.0.1:8080/api/%20test?keep=1",
		AddURLDefaultPort("http://127.0.0.1:8080/api/%20test?keep=1"))

	require.Equal(t, "http://example.com/api/%20test?keep=1#frag",
		RemoveURLDefaultPort("http://example.com:80/api/%20test?keep=1#frag"))
	require.Equal(t, "https://example.com/%20test?keep=1",
		RemoveURLDefaultPort("https://example.com:443/%20test?keep=1"))
	require.Equal(t, "http://127.0.0.1:8080/api/%20test?keep=1",
		RemoveURLDefaultPort("http://127.0.0.1:8080/api/%20test?keep=1"))
}
