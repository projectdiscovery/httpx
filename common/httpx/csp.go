package httpx

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	mapsutil "github.com/projectdiscovery/utils/maps"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/weppos/publicsuffix-go/publicsuffix"
)

// CSPHeaders is an incomplete list of most common CSP headers
var CSPHeaders = []string{
	"Content-Security-Policy",               // standard
	"Content-Security-Policy-Report-Only",   // standard
	"X-Content-Security-Policy",             // non - standard
	"X-Content-Security-Policy-Report-Only", // non - standard
	"X-Webkit-Csp",                          // non - standard
	"X-Webkit-Csp-Report-Only",              // non - standard
}

// CSPData contains the Content-Security-Policy domain list
type CSPData struct {
	Fqdns   []string `json:"fqdn,omitempty"`
	Domains []string `json:"domains,omitempty"`
}

// CSPGrab fills the CSPData
func (h *HTTPX) CSPGrab(r *Response) *CSPData {
	domains := make(map[string]struct{})
	fqdns := make(map[string]struct{})
	// extract from headers (case-insensitive to handle non-canonical header maps)
	for headerName, cspValues := range r.Headers {
		if isCSPHeader(headerName) {
			for _, cspValue := range cspValues {
				parsePotentialDomains(fqdns, domains, cspValue)
			}
		}
	}

	// extract from body
	if len(r.Data) > 0 {
		doc, err := goquery.NewDocumentFromReader(bytes.NewReader(r.Data))
		if err == nil {
			doc.Find("meta").Each(func(i int, s *goquery.Selection) {
				if httpEquiv, ok := s.Attr("http-equiv"); ok && isCSPHeader(httpEquiv) {
					if content, ok := s.Attr("content"); ok {
						parsePotentialDomains(fqdns, domains, content)
					}
				}
			})
		}
	}

	if len(domains) > 0 || len(fqdns) > 0 {
		return &CSPData{Domains: mapsutil.GetKeys(domains), Fqdns: mapsutil.GetKeys(fqdns)}
	}
	return nil
}

// isCSPHeader reports whether name is one of CSPHeaders, ignoring case like
// http-equiv does. Other http-equiv values, such as refresh, are not a CSP.
func isCSPHeader(name string) bool {
	name = strings.TrimSpace(name)
	for _, cspHeader := range CSPHeaders {
		if strings.EqualFold(name, cspHeader) {
			return true
		}
	}
	return false
}

func parsePotentialDomains(fqdns, domains map[string]struct{}, data string) {
	// rule is like aa bb domain1 domain2 domain3
	tokens := strings.FieldsFunc(data, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', '\f', ';', ',':
			return true
		}
		return false
	})
	// we extracts only potential domains
	for _, t := range tokens {
		if isPotentialDomain(t) {
			host := extractDomain(t)
			// an ip has no registrable domain, its last two octets are not one
			if net.ParseIP(host) != nil {
				fqdns[host] = struct{}{}
				continue
			}
			if dn, err := publicsuffix.Parse(host); err == nil {
				domains[dn.SLD+"."+dn.TLD] = struct{}{}
				if dn.TRD != "" {
					fqdns[dn.String()] = struct{}{}
				}
			}
		}
	}
}

func isPotentialDomain(s string) bool {
	return strings.Contains(s, ".") || strings.HasPrefix(s, "http") || strings.Contains(s, "[")
}

func extractDomain(str string) string {
	str = removeWildcards(str)
	u := str
	if !strings.Contains(str, "://") {
		u = "https://" + str
	}
	u = sanitizeURL(u)
	parsedURL, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return parsedURL.Hostname()
}

func removeWildcards(domain string) string {
	if stringsutil.HasPrefixAny(domain, "'", "\"") {
		domain = domain[1:]
	}
	if stringsutil.HasSuffixAny(domain, "'", "\"") {
		domain = domain[:len(domain)-1]
	}
	if _, rest, ok := strings.Cut(domain, "://"); ok {
		domain = rest
	}
	if idx := strings.IndexAny(domain, "/?#"); idx >= 0 {
		domain = domain[:idx]
	}
	if _, hostport, ok := strings.Cut(domain, "@"); ok {
		domain = hostport
	}
	if strings.HasPrefix(domain, "[") {
		if end := strings.Index(domain, "]"); end >= 0 {
			if inner := domain[1:end]; net.ParseIP(inner) != nil {
				return "[" + inner + "]"
			}
		}
		return ""
	}
	if host, _, ok := strings.Cut(domain, ":"); ok {
		domain = host
	}
	parts := []string{}
	for _, part := range strings.Split(domain, ".") {
		if !strings.Contains(part, "*") {
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, ".")
}

var urlInvalidCharRegex = regexp.MustCompile(`[^\w-./:~\[\]]`)

func sanitizeURL(u string) string {
	// Replace invalid characters with percent-encoded equivalents
	return urlInvalidCharRegex.ReplaceAllStringFunc(u, func(match string) string {
		var b strings.Builder
		for i := 0; i < len(match); i++ {
			fmt.Fprintf(&b, "%%%02X", match[i])
		}
		return b.String()
	})
}
