package customlist

import "github.com/projectdiscovery/httpx/common/fileutil"

const maxRecursion = 10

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
		return err
	}
	*c = append(*c, values...)
	return nil
}
