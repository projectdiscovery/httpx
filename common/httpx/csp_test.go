package httpx

import (
	"testing"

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
		"x-content-security-policy-report-only",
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
