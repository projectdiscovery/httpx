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
