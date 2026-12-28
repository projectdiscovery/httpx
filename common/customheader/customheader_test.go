package customheader

import (
	"errors"
	"testing"
)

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

func TestCustomHeadersValidateRejectsControlCharacters(t *testing.T) {
	invalid := []struct {
		name  string
		value string
	}{
		{name: "crlf header injection", value: "X-Safe: ok\r\nUser-Agent: InjectedAgent/1.0"},
		{name: "bare lf", value: "X-Safe: ok\nX-Injected: 1"},
		{name: "bare cr", value: "X-Safe: ok\rX-Injected: 1"},
		{name: "nul byte", value: "X-Safe: ok\x00bad"},
		{name: "other control char", value: "X-Safe: ok\x07bell"},
		{name: "highest control char", value: "X-Safe: ok\x1fbad"},
		{name: "del char", value: "X-Safe: ok\x7fdel"},
		{name: "line break in the middle with trailing newline", value: "X-Safe: ok\nX-Injected: 1\n"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			h := CustomHeaders{"User-Agent: httpx/1.0", tc.value}
			if err := h.Validate(); !errors.Is(err, ErrInvalidHeader) {
				t.Errorf("Validate(%q) = %v, want ErrInvalidHeader", tc.value, err)
			}
		})
	}
}

func TestCustomHeadersValidateAllowsValidHeaders(t *testing.T) {
	valid := []string{
		"User-Agent: httpx/1.0",
		"X-Tab: a\tb",
		"X-Empty:",
		"X-UTF8: テスト",
		"X-Trailing-Newline: abc\n",
		"X-Trailing-CRLF: abc\r\n",
		"\t X-Leading-Space: abc",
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
	if err := h.Validate(); err != nil {
		t.Errorf("Validate() unexpected error: %v", err)
	}
	if !h.Has("User-Agent") || !h.Has("X-Tab") || !h.Has("X-Trailing-Newline") {
		t.Errorf("expected valid headers to be found by Has()")
	}
}
