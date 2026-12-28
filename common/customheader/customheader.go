package customheader

import (
	"errors"
	"strings"
)

// ErrInvalidHeader is returned when a custom header contains disallowed control characters.
var ErrInvalidHeader = errors.New("invalid header: contains disallowed control characters")

// CustomHeaders valid for all requests
type CustomHeaders []string

// String returns just a label
func (c *CustomHeaders) String() string {
	return "Custom Global Headers"
}

// Set validates and appends a new global header.
// Control characters (including CR, LF, NUL, and DEL; excluding HTAB) are rejected
// to prevent HTTP header injection and Has() bypasses.
func (c *CustomHeaders) Set(value string) error {
	if hasInvalidControlChar(value) {
		return ErrInvalidHeader
	}
	*c = append(*c, value)
	return nil
}

func hasInvalidControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return true
		}
	}
	return false
}

// Has checks if the list contains a header name
func (c *CustomHeaders) Has(header string) bool {
	target := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(header), ":"))
	if target == "" {
		return false
	}
	for _, customHeader := range *c {
		name, _, _ := strings.Cut(customHeader, ":")
		if strings.EqualFold(strings.TrimSpace(name), target) {
			return true
		}
	}

	return false
}
