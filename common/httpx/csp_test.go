package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestCSPGrabMetaPolicy(t *testing.T) {
	for _, httpEquiv := range []string{"Content-Security-Policy", "content-security-policy", "CONTENT-SECURITY-POLICY"} {
		t.Run(httpEquiv, func(t *testing.T) {
			response := &Response{Data: []byte(`<meta http-equiv="` + httpEquiv + `" content="default-src https://cdn.example.com; img-src *.images.example.org">`)}
			result := (&HTTPX{}).CSPGrab(response)
			require.NotNil(t, result)
			require.ElementsMatch(t, []string{"example.com", "example.org"}, result.Domains)
			require.ElementsMatch(t, []string{"cdn.example.com", "images.example.org"}, result.Fqdns)
		})
	}
}

func TestCSPGrabIgnoresUnrelatedMeta(t *testing.T) {
	for name, body := range map[string]string{
		"refresh":         `<meta http-equiv="refresh" content="0;url=https://refresh.example.com">`,
		"content type":    `<meta http-equiv="content-type" content="text/html; source=https://unrelated.example.com">`,
		"unknown pragma":  `<meta http-equiv="custom" content="https://unrelated.example.com">`,
		"missing pragma":  `<meta content="default-src https://unrelated.example.com">`,
		"missing content": `<meta http-equiv="Content-Security-Policy">`,
	} {
		t.Run(name, func(t *testing.T) {
			require.Nil(t, (&HTTPX{}).CSPGrab(&Response{Data: []byte(body)}))
		})
	}
}

func TestCSPGrabPolicyWhitespace(t *testing.T) {
	for name, separator := range map[string]string{"space": " ", "tab": "\t", "line feed": "\n", "carriage return": "\r", "form feed": "\f"} {
		t.Run(name, func(t *testing.T) {
			policy := "default-src" + separator + "https://cdn.example.com" + separator + "https://api.example.org"
			for source, response := range map[string]*Response{
				"header": {Headers: map[string][]string{"Content-Security-Policy": {policy}}},
				"meta":   {Data: []byte(`<meta http-equiv="Content-Security-Policy" content="` + policy + `">`)},
			} {
				t.Run(source, func(t *testing.T) {
					result := (&HTTPX{}).CSPGrab(response)
					require.NotNil(t, result)
					require.ElementsMatch(t, []string{"example.com", "example.org"}, result.Domains)
					require.ElementsMatch(t, []string{"cdn.example.com", "api.example.org"}, result.Fqdns)
				})
			}
		})
	}
}

func TestCSPGrabCombinesHeadersAndMeta(t *testing.T) {
	response := &Response{
		Headers: map[string][]string{
			"Content-Security-Policy":             {"default-src https://cdn.example.com:443/assets/", "connect-src https://api.example.com"},
			"Content-Security-Policy-Report-Only": {"img-src https://images.example.org"},
		},
		Data: []byte(`<meta http-equiv="Content-Security-Policy" content="script-src https://cdn.example.com"><meta http-equiv="refresh" content="0;url=https://unrelated.example.net">`),
	}
	result := (&HTTPX{}).CSPGrab(response)
	require.NotNil(t, result)
	require.ElementsMatch(t, []string{"example.com", "example.org"}, result.Domains)
	require.ElementsMatch(t, []string{"cdn.example.com", "api.example.com", "images.example.org"}, result.Fqdns)
}

func TestCSPGrabHeaderCaseInsensitive(t *testing.T) {
	for _, header := range []string{
		"content-security-policy",
		"CONTENT-SECURITY-POLICY",
		"content-security-policy-report-only",
		"X-Content-Security-Policy",
		"x-content-security-policy-report-only",
		"X-WebKit-CSP",
		"X-WebKit-CSP-Report-Only",
	} {
		t.Run(header, func(t *testing.T) {
			response := &Response{
				Headers: map[string][]string{
					header: {"default-src https://cdn.example.com; img-src *.images.example.org"},
				},
			}
			result := (&HTTPX{}).CSPGrab(response)
			require.NotNil(t, result)
			require.ElementsMatch(t, []string{"example.com", "example.org"}, result.Domains)
			require.ElementsMatch(t, []string{"cdn.example.com", "images.example.org"}, result.Fqdns)
		})
	}
}

func TestSanitizeURLMultiByteUTF8(t *testing.T) {
	got := sanitizeURL("https://example.com/café")
	require.Equal(t, "https://example.com/caf%C3%A9", got)
}

func TestCSPGrabWildcardPortAndPath(t *testing.T) {
	tests := []struct {
		name    string
		policy  string
		domains []string
		fqdns   []string
	}{
		{
			name:    "wildcard_path",
			policy:  "default-src https://cdn.example.com/assets/*",
			domains: []string{"example.com"},
			fqdns:   []string{"cdn.example.com"},
		},
		{
			name:    "wildcard_path_with_extension",
			policy:  "script-src https://api.example.com/v1/*.io",
			domains: []string{"example.com"},
			fqdns:   []string{"api.example.com"},
		},
		{
			name:    "wildcard_port",
			policy:  "connect-src https://cdn.example.com:*",
			domains: []string{"example.com"},
			fqdns:   []string{"cdn.example.com"},
		},
		{
			name:    "wildcard_subdomain_port_and_path",
			policy:  "img-src https://*.example.org:*/assets/*",
			domains: []string{"example.org"},
		},
		{
			name:    "wildcard_query",
			policy:  "connect-src https://sub.example.net?q=*",
			domains: []string{"example.net"},
			fqdns:   []string{"sub.example.net"},
		},
		{
			name:   "ip",
			policy: "connect-src 192.0.2.10",
			fqdns:  []string{"192.0.2.10"},
		},
		{
			name:    "ip_url_with_port_and_domain",
			policy:  "connect-src http://192.0.2.10:8080/api https://api.example.com",
			domains: []string{"example.com"},
			fqdns:   []string{"192.0.2.10", "api.example.com"},
		},
		{
			name:   "ipv6_url_with_port_and_path",
			policy: "connect-src https://[2001:db8::1]:8443/api",
			fqdns:  []string{"2001:db8::1"},
		},
		{
			name:   "ipv6_wildcard_port",
			policy: "connect-src https://[2001:db8::1]:*/api",
			fqdns:  []string{"2001:db8::1"},
		},
		{
			name:   "ipv6_bare_and_with_port",
			policy: "connect-src [2001:db8::2] [::1]:8080",
			fqdns:  []string{"2001:db8::2", "::1"},
		},
		{
			name:   "ipv6_ipv4_mapped",
			policy: "connect-src http://[::ffff:192.0.2.10]:8080/api",
			fqdns:  []string{"::ffff:192.0.2.10"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			response := &Response{
				Headers: map[string][]string{
					"Content-Security-Policy": {tc.policy},
				},
			}
			result := (&HTTPX{}).CSPGrab(response)
			require.NotNil(t, result)
			require.ElementsMatch(t, tc.domains, result.Domains)
			if len(tc.fqdns) == 0 {
				require.Empty(t, result.Fqdns)
			} else {
				require.ElementsMatch(t, tc.fqdns, result.Fqdns)
			}
		})
	}
}

func TestCSPGrabIPv6LocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "connect-src https://[2001:db8::1]:8443/api https://api.example.com")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	options := DefaultOptions
	options.CdnCheck = "false"
	options.ExtractCSP = true
	options.Timeout = 2 * time.Second
	options.RetryMax = 0

	ht, err := New(&options)
	require.NoError(t, err)
	t.Cleanup(ht.Dialer.Close)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	resp, err := ht.Do(req, UnsafeOptions{})
	require.NoError(t, err)
	require.NotNil(t, resp.CSPData)
	require.ElementsMatch(t, []string{"example.com"}, resp.CSPData.Domains)
	require.ElementsMatch(t, []string{"2001:db8::1", "api.example.com"}, resp.CSPData.Fqdns)
}

func TestCSPGrabIgnoresInvalidBracketedHost(t *testing.T) {
	response := &Response{
		Headers: map[string][]string{
			"Content-Security-Policy": {"connect-src https://[example.com] [not-an-ip]"},
		},
	}
	require.Nil(t, (&HTTPX{}).CSPGrab(response))
}
