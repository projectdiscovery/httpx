package runner

import (
	"net"
	"strconv"
	"strings"

	"github.com/projectdiscovery/httpx/common/authprovider"
	"github.com/projectdiscovery/httpx/common/httpx"
	sliceutil "github.com/projectdiscovery/utils/slice"
	urlutil "github.com/projectdiscovery/utils/url"
)

var commonHttpPorts = []string{
	"80",
	"8080",
}

// determineMostLikelySchemeOrder for the input
func determineMostLikelySchemeOrder(input string) string {
	if _, port, err := net.SplitHostPort(input); err == nil {
		// if input has port that is commonly used for HTTP, return http then https
		if sliceutil.Contains(commonHttpPorts, port) {
			return httpx.HTTP
		}

		// As of 10/2025 shodan shows that ports > 1024 are more likely to expose HTTP
		// hence we test first http then https on higher ports
		// if input has port > 1024, return http then https
		if port, err := strconv.Atoi(port); err == nil && port > 1024 {
			return httpx.HTTP
		}
	}

	return httpx.HTTPS
}

func isCredentialHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "x-api-key", "api-key":
		return true
	default:
		return false
	}
}

func hasRequestCredentials(hp *httpx.HTTPX, authProvider authprovider.AuthProvider, rawURL *urlutil.URL) bool {
	if rawURL != nil && rawURL.User != nil {
		return true
	}
	if hp != nil {
		for k := range hp.CustomHeaders {
			name := k
			if before, _, ok := strings.Cut(k, ":"); ok {
				name = before
			}
			if isCredentialHeader(name) {
				return true
			}
		}
	}
	if authProvider != nil && rawURL != nil {
		probeURL := rawURL.Clone()
		if probeURL.Scheme == "" {
			probeURL.Scheme = httpx.HTTPS
		}
		if len(authProvider.LookupURLX(probeURL)) > 0 {
			return true
		}
	}
	return false
}

func (r *Runner) shouldPreferHTTPSForCredentials(hp *httpx.HTTPX, host string) bool {
	if _, port, err := net.SplitHostPort(host); err == nil && port == "80" {
		return false
	}
	parsedURL, err := r.parseURL(host)
	if err != nil {
		parsedURL = nil
	}
	return hasRequestCredentials(hp, r.authProvider, parsedURL)
}
