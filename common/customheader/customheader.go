package customheader

import (
	"strings"
)

// CustomHeaders valid for all requests
type CustomHeaders []string

// String returns just a label
func (c *CustomHeaders) String() string {
	return "Custom Global Headers"
}

// Set a new global header
func (c *CustomHeaders) Set(value string) error {
	*c = append(*c, value)
	return nil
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
