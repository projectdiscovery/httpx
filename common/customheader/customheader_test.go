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

func TestCustomHeadersSetRejectsControlCharacters(t *testing.T) {
	invalid := []struct {
		name  string
		value string
	}{
		{name: "crlf header injection", value: "X-Safe: ok\r\nUser-Agent: InjectedAgent/1.0"},
		{name: "bare lf", value: "X-Safe: ok\nX-Injected: 1"},
		{name: "bare cr", value: "X-Safe: ok\rX-Injected: 1"},
		{name: "nul byte", value: "X-Safe: ok\x00bad"},
		{name: "other control char", value: "X-Safe: ok\x07bell"},
		{name: "del char", value: "X-Safe: ok\x7fdel"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			var h CustomHeaders
			if err := h.Set(tc.value); err == nil {
				t.Errorf("Set(%q) = nil, want error", tc.value)
			}
			if len(h) != 0 {
				t.Errorf("Set(%q) modified slice: got %v", tc.value, h)
			}
		})
	}
}

func TestCustomHeadersSetAllowsValidHeaders(t *testing.T) {
	valid := []string{
		"User-Agent: httpx/1.0",
		"X-Tab: a\tb",
		"X-Empty:",
		"X-UTF8: テスト",
	}
	var h CustomHeaders
	for _, v := range valid {
		if err := h.Set(v); err != nil {
			t.Errorf("Set(%q) unexpected error: %v", v, err)
		}
	}
	if len(h) != len(valid) {
		t.Fatalf("len(h) = %d, want %d", len(h), len(valid))
	}
	if !h.Has("User-Agent") || !h.Has("X-Tab") {
		t.Errorf("expected valid headers to be found by Has()")
	}
}
