package httpx

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/httpx/common/authprovider"
	"github.com/projectdiscovery/networkpolicy"
)

// DefaultMaxResponseBodySize is the default maximum response body size that httpx
// reads into memory for processing (and, via the runner, the default cap for
// responses stored to disk with -sr). It is intentionally bounded: the body is
// held in memory and the footprint scales with the number of concurrent threads,
// so a very large cap can lead to excessive memory usage / OOM on large
// responses. Normal web pages are far smaller than this; use -rstr / -rsts to
// read or store larger responses when needed.
//
// NOTE: this is a var initializer (not an init() function) on purpose. init()
// functions run after all package-level variable initializers, so computing the
// value in init() left DefaultOptions (which references it below) observing a
// zero value during package initialization.
var DefaultMaxResponseBodySize = func() int64 {
	maxResponseBodySize, _ := humanize.ParseBytes("50mb")
	return int64(maxResponseBodySize)
}()

// Options contains configuration options for the client
type Options struct {
	RandomAgent      bool
	AutoReferer      bool
	DefaultUserAgent string
	Proxy            string
	// Deprecated: use Proxy
	HTTPProxy string
	// Deprecated: use Proxy
	SocksProxy  string
	Threads     int
	CdnCheck    string
	ExcludeCdn  bool
	ExtractFqdn bool
	// ExtractCSP extracts the domains of the Content-Security-Policy
	ExtractCSP bool
	// Timeout is the maximum time to wait for the request
	Timeout time.Duration
	// RedirectHeadroom is the longest a single rate-limit slot can take to be
	// granted, so a redirect that has to wait for one is not charged to the
	// request's own timeout. The runner sets it from its limiter; zero means the
	// scan has no limiter to wait for.
	RedirectHeadroom time.Duration
	// ClientTimeout is the total deadline once a redirect is followed, including
	// the queueing of every redirect hop. Zero means Timeout. A request that does
	// not redirect keeps Timeout.
	ClientTimeout time.Duration
	// RetryMax is the maximum number of retries
	RetryMax      int
	CustomHeaders map[string][]string
	// VHostSimilarityRatio 1 - 100
	VHostSimilarityRatio int
	FollowRedirects      bool
	FollowHostRedirects  bool
	RespectHSTS          bool
	MaxRedirects         int
	Unsafe               bool
	TLSGrab              bool
	ZTLS                 bool
	// VHOSTs options
	VHostIgnoreStatusCode     bool
	VHostIgnoreContentLength  bool
	VHostIgnoreNumberOfWords  bool
	VHostIgnoreNumberOfLines  bool
	VHostStripHTML            bool
	MaxResponseBodySizeToSave int64
	MaxResponseBodySizeToRead int64
	UnsafeURI                 string
	Resolvers                 []string
	customCookies             []*http.Cookie
	SniName                   string
	TlsImpersonate            string
	NetworkPolicy             *networkpolicy.NetworkPolicy
	CDNCheckClient            *cdncheck.Client
	Protocol                  Proto
	Trace                     bool
	AuthProvider              authprovider.AuthProvider
	// OnRedirect is called before each followed redirect is sent, so a caller
	// that limits its request rate can count the hop as the request it is. It
	// gets the redirect request's context, and returning an error stops the
	// redirect.
	OnRedirect func(ctx context.Context) error
	// ClientCertificates are presented to hosts that ask for a client certificate (mTLS).
	ClientCertificates []tls.Certificate
}

// DefaultOptions contains the default options
var DefaultOptions = Options{
	RandomAgent:               true,
	Threads:                   25,
	Timeout:                   30 * time.Second,
	RetryMax:                  5,
	MaxRedirects:              10,
	Unsafe:                    false,
	CdnCheck:                  "true",
	ExcludeCdn:                false,
	MaxResponseBodySizeToRead: DefaultMaxResponseBodySize,
	// VHOSTs options
	VHostIgnoreStatusCode:    false,
	VHostIgnoreContentLength: true,
	VHostIgnoreNumberOfWords: false,
	VHostIgnoreNumberOfLines: false,
	VHostStripHTML:           false,
	VHostSimilarityRatio:     85,
	DefaultUserAgent:         "httpx - Open-source project (github.com/projectdiscovery/httpx)",
}

func (options *Options) parseCustomCookies() {
	// parse and fill the custom field across all case-variant Cookie headers,
	// including the raw "Cookie: ..." keys unsafe mode uses for -H lines
	var rawCookies []string
	for k, values := range options.CustomHeaders {
		name, rest, hasColon := strings.Cut(k, ":")
		if !strings.EqualFold(strings.TrimSpace(name), "cookie") {
			continue
		}
		if hasColon {
			if rest = strings.TrimSpace(rest); rest != "" {
				rawCookies = append(rawCookies, rest)
			}
		}
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				rawCookies = append(rawCookies, value)
			}
		}
	}
	if len(rawCookies) == 0 {
		options.customCookies = nil
		return
	}
	req := http.Request{Header: http.Header{"Cookie": rawCookies}}
	options.customCookies = req.Cookies()
}

func (options *Options) hasCustomCookies() bool {
	return len(options.customCookies) > 0
}
