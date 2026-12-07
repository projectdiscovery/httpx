package customheader

import "testing"

func TestCustomHeadersHas(t *testing.T) {
	headers := CustomHeaders{
		"User-Agent: CustomBot/1.0",
		"  Referer : https://example.com",
		"Host-Override: other.example",
		"X-NoColon",
	}

	tests := []struct {
		query string
		want  bool
	}{
		{"User-Agent:", true},
		{"User-Agent", true},
		{"user-agent:", true},
		{"Referer:", true},
		{"Referer", true},
		{"Host:", false},
		{"Host", false},
		{"Host-Override", true},
		{"User-Agent-Extra", false},
		{"X-NoColon", true},
		{"", false},
		{":", false},
	}

	for _, tt := range tests {
		if got := headers.Has(tt.query); got != tt.want {
			t.Errorf("Has(%q) = %v, want %v", tt.query, got, tt.want)
		}
	}
}
