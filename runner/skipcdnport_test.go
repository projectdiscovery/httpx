package runner

import (
	"testing"

	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// A CDN ip on a standard port must be probed with -e cdn even when that port
// was given with -p; only non-standard ports are skipped.
func TestSkipCDNPort(t *testing.T) {
	hp, err := httpx.New(&httpx.DefaultOptions)
	require.NoError(t, err)

	r := &Runner{hp: hp}
	r.scanopts.ExcludeCDN = true
	r.options = &Options{CustomPorts: []string{"443"}}

	// 1.1.1.1 is a Cloudflare (CDN) address, checked offline
	require.False(t, r.skipCDNPort("one.one.one.one", "1.1.1.1", "443"), "cdn target on 443 must be probed even when -p 443 is given")
	require.False(t, r.skipCDNPort("one.one.one.one", "1.1.1.1", "80"), "cdn target on 80 must be probed")
	require.True(t, r.skipCDNPort("one.one.one.one", "1.1.1.1", "8443"), "cdn target on a non-standard port is skipped")
	require.False(t, r.skipCDNPort("example.com", "93.184.216.34", "8443"), "non-cdn target is never skipped")
}

// A target without a port is probed on 443 or 80, so -e cdn must not skip it.
func TestSkipKeepsCDNTargetWithoutPort(t *testing.T) {
	hp, err := httpx.New(&httpx.DefaultOptions)
	require.NoError(t, err)

	r := &Runner{hp: hp, options: &Options{}}
	r.scanopts.ExcludeCDN = true
	hp.NetworkPolicy, err = r.createNetworkpolicyInstance(r.options)
	require.NoError(t, err)

	// 1.1.1.1 is a Cloudflare (CDN) address, checked offline
	for target, wantSkip := range map[string]bool{
		"one.one.one.one":              false,
		"https://one.one.one.one/dns":  false,
		"http://one.one.one.one":       false,
		"https://one.one.one.one:443":  false,
		"https://one.one.one.one:8443": true,
	} {
		URL, err := r.parseURL(target)
		require.NoError(t, err)
		skipped, _ := r.skip(URL, httpx.Target{Host: target, CustomIP: "1.1.1.1"}, target)
		require.Equal(t, wantSkip, skipped, target)
	}
}

// A host with only AAAA records must still be checked against the CDN ranges.
func TestSkipCDNPortIPv6OnlyHost(t *testing.T) {
	ip := firstDNSIP(nil, []string{"2606:4700:4700::1111"})
	require.Equal(t, "2606:4700:4700::1111", ip)
	require.Equal(t, "1.1.1.1", firstDNSIP([]string{"1.1.1.1"}, []string{"2606:4700:4700::1111"}))

	hp, err := httpx.New(&httpx.DefaultOptions)
	require.NoError(t, err)
	r := &Runner{hp: hp}
	r.scanopts.ExcludeCDN = true
	r.options = &Options{}
	require.True(t, r.skipCDNPort("", ip, "8443"))
}
