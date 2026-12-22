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
