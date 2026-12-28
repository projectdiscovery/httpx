package customlist

import (
	"errors"

	"github.com/projectdiscovery/httpx/common/fileutil"
)

const maxRecursion = 10

// ErrInvalidEntry is matched by errors.Is for the error Set returns when a
// value holds an entry that cannot apply.
var ErrInvalidEntry = errors.New("invalid allow/deny entry")

type invalidEntryError struct{ err error }

func (e *invalidEntryError) Error() string        { return e.err.Error() }
func (e *invalidEntryError) Unwrap() error        { return e.err }
func (e *invalidEntryError) Is(target error) bool { return target == ErrInvalidEntry }

// CustomList for fastdialer
type CustomList []string

// String returns just a label
func (c *CustomList) String() string {
	return "Custom Global List"
}

// Set parses a comma separated list of IPs and CIDRs, or a file holding one per
// line. An entry that is neither is an error: dropping it would leave the scan
// probing a host the user listed as allowed or denied.
func (c *CustomList) Set(value string) error {
	values, err := fileutil.LoadCidrsFromSliceOrFileWithMaxRecursion(value, ",", maxRecursion)
	if err != nil {
		return &invalidEntryError{err: err}
	}
	*c = append(*c, values...)
	return nil
}
