package customheader

import (
	"fmt"
	"strings"
)

// CustomHeaders valid for all requests
type CustomHeaders []string

// String returns just a label
func (c *CustomHeaders) String() string {
	return "Custom Global Headers"
}

// Set a new global header. A value carrying a line break is refused: written
// out as it is, the text after the break is a header of its own, so a value
// from a config or a file could add a header the caller never asked for. The
// other control bytes are refused with it, and a tab is kept, as it is an
// ordinary character inside a header line.
func (c *CustomHeaders) Set(value string) error {
	if character, found := controlCharacter(value); found {
		return fmt.Errorf("invalid custom header: contains the control character %#02x", character)
	}
	*c = append(*c, value)
	return nil
}

// controlCharacter returns the first byte of value that cannot appear in a
// header line, and whether there is one.
func controlCharacter(value string) (byte, bool) {
	for i := 0; i < len(value); i++ {
		character := value[i]
		if character == '\t' {
			continue
		}
		if character < 0x20 || character == 0x7f {
			return character, true
		}
	}
	return 0, false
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
