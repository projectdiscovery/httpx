package httpx

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx/common/httputilz"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/rawhttp"
	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/useragent"
	"github.com/projectdiscovery/utils/generic"
	pdhttputil "github.com/projectdiscovery/utils/http"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	ztls "github.com/zmap/zcrypto/tls"
)

// maxSavedRedirectBody bounds the body retained from a followed redirect
// response. The body is only reported when the next hop fails, so a large
// configured read limit must not make every in-flight hop hold that much.
const maxSavedRedirectBody = 32 * 1024

// HTTPX represent an instance of the library client
type HTTPX struct {
	client           *retryablehttp.Client
	client2          *http.Client
	Filters          []Filter
	Options          *Options
	htmlPolicy       *bluemonday.Policy
	CustomHeaders    map[string][]string
	cdn              *cdncheck.Client
	Dialer           *fastdialer.Dialer
	NetworkPolicy    *networkpolicy.NetworkPolicy
	unsafeDialerOnce sync.Once
	unsafeDialer     *fastdialer.Dialer
	// unsafeRetryDialer drops ALPN to retry a client-certificate handshake
	// that the server rejected with no_application_protocol.
	unsafeRetryDialerOnce sync.Once
	unsafeRetryDialer     *fastdialer.Dialer

	// ztlsProxyDialers caches dialers that reach targets through a proxy,
	// used by ZTLSGrab and unsafe requests so they follow the request's proxy.
	// unsafeProxyClients keeps one rawhttp client per proxy URL so pooled
	// connections are never shared with direct requests or another proxy.
	ztlsProxyMu        sync.Mutex
	ztlsProxyDialers   map[string]*fastdialer.Dialer
	unsafeProxyClients map[string]*rawhttp.Client
}

// New httpx instance
func New(options *Options) (*HTTPX, error) {
	httpx := &HTTPX{}
	if options.NetworkPolicy != nil {
		httpx.NetworkPolicy = options.NetworkPolicy
	}
	dialer, err := fastdialer.NewDialer(newFastdialerOptions(options))
	if err != nil {
		return nil, fmt.Errorf("could not create resolver cache: %s", err)
	}
	httpx.Dialer = dialer

	httpx.Options = options

	httpx.Options.parseCustomCookies()

	// The client deadline is the request timeout plus whatever queueing a
	// followed redirect can see; the plain timeout stays what the pipeline probe
	// and the unsafe client use. A zero timeout means no timeout, so it stays
	// zero even when redirect headroom is configured.
	clientTimeout := httpx.Options.Timeout
	// ClientTimeout is the request timeout plus redirect headroom, so a value at
	// or below the plain timeout adds nothing and would shorten every request
	// that never redirects.
	if clientTimeout > 0 && httpx.Options.ClientTimeout > clientTimeout {
		clientTimeout = httpx.Options.ClientTimeout
	}
	usesDeadline := httpx.Options.Timeout > 0 && clientTimeout > httpx.Options.Timeout

	var retryablehttpOptions = retryablehttp.DefaultOptionsSpraying
	retryablehttpOptions.Timeout = clientTimeout
	retryablehttpOptions.RetryMax = httpx.Options.RetryMax
	retryablehttpOptions.Trace = options.Trace
	// net/http parses a redirect Location header before calling CheckRedirect
	// and returns nil on a parse error, dropping the redirecting response.
	// Observe responses so that one can be reported instead of lost.
	retryablehttpOptions.WrapTransport = func(transport http.RoundTripper) http.RoundTripper {
		return &redirectResponseTransport{
			transport:   transport,
			onMalformed: httpx.keepUnparseableRedirectResponse,
		}
	}
	handleHSTS := func(req *http.Request) {
		if req.Response.Header.Get("Strict-Transport-Security") == "" {
			return
		}

		req.URL.Scheme = "https"
	}
	extendRedirectDeadline := func(req *http.Request) {
		if deadline, ok := requestDeadlineFrom(req.Context()); ok {
			deadline.extend(options.ClientTimeout)
		}
	}
	recordRedirectError := func(req *http.Request, err error) {
		if last, ok := req.Context().Value(lastRedirectKey{}).(*lastRedirect); ok {
			last.err = err
		}
	}

	applyAuthForRedirect := func(redirectedRequest *http.Request, previousRequests []*http.Request, apply bool) {
		// -secret-file headers are applied for each redirect host according to their own domain rules
		if httpx.Options.AuthProvider == nil {
			return
		}
		newStrategies := httpx.Options.AuthProvider.LookupURL(redirectedRequest.URL)

		// Clean up credentials copied by net/http from prior requests that do not match the destination
		for _, prevReq := range previousRequests {
			prevStrategies := httpx.Options.AuthProvider.LookupURL(prevReq.URL)
			for _, strategy := range prevStrategies {
				strategy.Remove(redirectedRequest)
			}
		}

		// A hop that leaves TLS carries none of them: the bytes would travel in
		// clear, and a credential the destination is entitled to is still a
		// credential.
		if !apply {
			return
		}

		// Apply only strategies that match the destination
		for _, strategy := range newStrategies {
			strategy.Apply(redirectedRequest)
		}
	}

	var redirectFunc = func(_ *http.Request, _ []*http.Request) error {
		// Tell the http client to not follow redirect
		return http.ErrUseLastResponse
	}

	if httpx.Options.FollowRedirects {
		// Follow redirects up to a maximum number
		redirectFunc = func(redirectedRequest *http.Request, previousRequests []*http.Request) error {
			if len(previousRequests) > options.MaxRedirects {
				// https://github.com/golang/go/issues/10069
				return http.ErrUseLastResponse
			}

			var initialHost, newHost string
			if len(previousRequests) > 0 {
				initialHost = previousRequests[0].URL.Hostname()
				if initialHost == "" {
					initialHost = previousRequests[0].Host
				}
			}
			newHost = redirectedRequest.URL.Hostname()
			if newHost == "" {
				newHost = redirectedRequest.Host
			}

			// HSTS runs first: a Location that comes back as https is not a
			// downgrade, and the credentials that were safe to send stay.
			if options.RespectHSTS {
				handleHSTS(redirectedRequest)
			}

			// Custom cookies are kept only for the same host (or its subdomains)
			sameScope := isSameHostOrSubdomain(newHost, initialHost)
			// A hop from https to plain http keeps the host and loses the
			// protection, so it is a trust boundary of its own: every credential
			// the request carries would travel in clear after it.
			downgrade := requestsLeftTLS(redirectedRequest.URL, previousRequests)
			if !sameScope {
				redirectedRequest.Header.Del("Cookie")
			}
			if downgrade {
				// A hop that still carries a body would replay it in clear: net/http
				// keeps the method and the body across a 307 or a 308, so the redirect
				// is refused rather than sent.
				if hasRequestBody(redirectedRequest) {
					return http.ErrUseLastResponse
				}
				httpx.stripCredentialsForDowngrade(redirectedRequest)
				// A Location can carry credentials as userinfo, and net/http turns
				// them into an Authorization header of its own before the transport
				// runs, so stripping the header alone would not stop them.
				if redirectedRequest.URL != nil {
					redirectedRequest.URL.User = nil
				}
			}

			applyAuthForRedirect(redirectedRequest, previousRequests, !downgrade)

			// After the secret cleanup, which removes cookies by name, so a -H
			// cookie that shares a name with a removed secret cookie comes back
			if sameScope && !downgrade {
				httpx.setCustomCookies(redirectedRequest)
			}

			extendRedirectDeadline(redirectedRequest)
			// Drain the response that redirected us before waiting for a slot, so
			// a long rate-limit wait does not hold its body, and take the slot as
			// late as possible, immediately before the redirect is sent.
			httpx.keepRedirectResponse(redirectedRequest)
			// A probe path keeps no redirect response, and the client drains a
			// redirect body only after this hook returns: drain here so a slow
			// body cannot hold the send once the slot has been taken.
			httpx.drainRedirectResponse(redirectedRequest)
			// A redirect that is about to be sent is a request like any other.
			if options.OnRedirect != nil {
				if err := options.OnRedirect(redirectedRequest.Context()); err != nil {
					recordRedirectError(redirectedRequest, err)
					return err
				}
			}

			return nil
		}
	}

	if httpx.Options.FollowHostRedirects {
		// Only follow redirects on the same host up to a maximum number
		redirectFunc = func(redirectedRequest *http.Request, previousRequests []*http.Request) error {
			// Check if we get a redirect to a different host
			var newHost = redirectedRequest.URL.Hostname()
			var oldHost = previousRequests[0].URL.Hostname()
			if oldHost == "" {
				oldHost = previousRequests[0].URL.Host
			}
			if !strings.EqualFold(newHost, oldHost) {
				// Tell the http client to not follow redirect
				return http.ErrUseLastResponse
			}
			if len(previousRequests) > options.MaxRedirects {
				// https://github.com/golang/go/issues/10069
				return http.ErrUseLastResponse
			}

			// HSTS runs first: a Location that comes back as https is not a
			// downgrade.
			if options.RespectHSTS {
				handleHSTS(redirectedRequest)
			}

			// A hop from https to plain http keeps the host and loses the
			// protection, so no credential follows it.
			downgrade := requestsLeftTLS(redirectedRequest.URL, previousRequests)
			if downgrade {
				// A hop that still carries a body would replay it in clear: net/http
				// keeps the method and the body across a 307 or a 308, so the redirect
				// is refused rather than sent.
				if hasRequestBody(redirectedRequest) {
					return http.ErrUseLastResponse
				}
				httpx.stripCredentialsForDowngrade(redirectedRequest)
				// A Location can carry credentials as userinfo, and net/http turns
				// them into an Authorization header of its own before the transport
				// runs, so stripping the header alone would not stop them.
				if redirectedRequest.URL != nil {
					redirectedRequest.URL.User = nil
				}
			}

			applyAuthForRedirect(redirectedRequest, previousRequests, !downgrade)

			// After the secret cleanup, which removes cookies by name, so a -H
			// cookie that shares a name with a removed secret cookie comes back
			if !downgrade {
				httpx.setCustomCookies(redirectedRequest)
			}

			extendRedirectDeadline(redirectedRequest)
			// Drain the response that redirected us before waiting for a slot, so
			// a long rate-limit wait does not hold its body, and take the slot as
			// late as possible, immediately before the redirect is sent.
			httpx.keepRedirectResponse(redirectedRequest)
			// A probe path keeps no redirect response, and the client drains a
			// redirect body only after this hook returns: drain here so a slow
			// body cannot hold the send once the slot has been taken.
			httpx.drainRedirectResponse(redirectedRequest)
			// A redirect that is about to be sent is a request like any other.
			if options.OnRedirect != nil {
				if err := options.OnRedirect(redirectedRequest.Context()); err != nil {
					recordRedirectError(redirectedRequest, err)
					return err
				}
			}

			return nil
		}
	}
	httpx.Options.Protocol = Proto(strings.ToLower(string(httpx.Options.Protocol)))
	if httpx.Options.Protocol == HTTP3 {
		gologger.Warning().Msg("HTTP/3 is experimental and currently falls back to default TLS negotiation")
	}
	transport := &http.Transport{
		DialContext:         recordDialedIP(httpx.Dialer.Dial),
		MaxIdleConnsPerHost: -1,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},
		DisableKeepAlives: true,
	}
	transport.TLSClientConfig.Certificates = options.ClientCertificates
	// Clone before protocol-specific ALPN is applied. Impersonation keeps the
	// previous base config; utls does not take NextProtos from it.
	impersonateTLS := transport.TLSClientConfig.Clone()
	transport.DialTLSContext = recordDialedIP(httpx.buildTLSDialer(options, impersonateTLS))

	switch httpx.Options.Protocol {
	case HTTP11:
		var p http.Protocols
		p.SetHTTP1(true)
		p.SetHTTP2(false)
		transport.Protocols = &p
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	case HTTP2:
		var p http.Protocols
		p.SetHTTP2(true)
		transport.Protocols = &p
		transport.TLSClientConfig.NextProtos = []string{"h2"}
	}

	if httpx.Options.SniName != "" {
		transport.TLSClientConfig.ServerName = httpx.Options.SniName
	}

	if httpx.Options.HTTPProxy != "" {
		httpx.Options.Proxy = httpx.Options.HTTPProxy
	} else if httpx.Options.SocksProxy != "" {
		httpx.Options.Proxy = httpx.Options.SocksProxy
	}

	if httpx.Options.Proxy != "" {
		proxyURL, parseErr := url.Parse(httpx.Options.Proxy)
		if parseErr != nil {
			return nil, parseErr
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	} else {
		transport.Proxy = http.ProxyFromEnvironment
	}
	transport.Proxy = refusePinned(transport.Proxy)

	httpx.client = retryablehttp.NewWithHTTPClient(&http.Client{
		Transport:     transport,
		Timeout:       clientTimeout,
		CheckRedirect: redirectFunc,
	}, retryablehttpOptions)

	if httpx.Options.Protocol == HTTP11 {
		httpx.client.HTTPClient2 = httpx.client.HTTPClient
	}
	if usesDeadline {
		// The request context carries the deadline so a redirect can extend it
		// only after one is actually followed.
		httpx.client.HTTPClient.Timeout = 0
		if httpx.client.HTTPClient2 != nil {
			httpx.client.HTTPClient2.Timeout = 0
		}
	}
	httpx.client.RequestLogHook = func(req *http.Request, _ int) {
		if deadline, ok := requestDeadlineFrom(req.Context()); ok {
			deadline.reset()
		}
		if last, ok := req.Context().Value(lastRedirectKey{}).(*lastRedirect); ok {
			last.err = nil
			last.resp = nil
			last.body = nil
			last.bodyErr = nil
			last.declaredContentLength = 0
		}
	}

	var protocols http.Protocols
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)
	client2Opts := *options
	client2Opts.Protocol = HTTP2
	transport2 := &http.Transport{
		DialContext: httpx.Dialer.Dial,
		// The client only probes a target once, an idle connection kept open
		// for it would hold a file descriptor for the rest of the scan.
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},
		Protocols: &protocols,
	}
	transport2.TLSClientConfig.Certificates = options.ClientCertificates
	transport2.Proxy = transport.Proxy
	transport2.DialTLSContext = httpx.buildTLSDialer(&client2Opts, transport2.TLSClientConfig.Clone())
	transport2.TLSClientConfig.NextProtos = []string{"h2"}
	if httpx.Options.SniName != "" {
		transport2.TLSClientConfig.ServerName = httpx.Options.SniName
	}
	client2Timeout := httpx.Options.Timeout
	if httpx.Options.Timeout > 0 {
		// SupportHTTP2 carries its own deadline on the request context, with one
		// rate-limit slot per hop, and that budget does not depend on the main
		// client's headroom. The client's fixed timeout would cap the chain at
		// Options.Timeout again, so it is off whenever the probe has a deadline.
		client2Timeout = 0
	}
	httpx.client2 = &http.Client{
		Transport: transport2,
		Timeout:   client2Timeout,
		CheckRedirect: func(redirectedRequest *http.Request, previousRequests []*http.Request) error {
			if len(previousRequests) >= http2RedirectHops {
				return errors.New("stopped after 10 redirects")
			}
			if deadline, ok := requestDeadlineFrom(redirectedRequest.Context()); ok {
				deadline.extend(httpx.http2RedirectBudget())
			}
			// The probe keeps no redirect response, and the client drains a
			// redirect body only after this hook returns: drain here so a slow
			// body cannot hold the send once the slot has been taken.
			httpx.drainRedirectResponse(redirectedRequest)
			if options.OnRedirect != nil {
				return options.OnRedirect(redirectedRequest.Context())
			}
			return nil
		},
	}

	httpx.htmlPolicy = bluemonday.NewPolicy()
	httpx.CustomHeaders = httpx.Options.CustomHeaders

	if options.CDNCheckClient != nil {
		httpx.cdn = options.CDNCheckClient
	} else {
		if options.CdnCheck != "false" || options.ExcludeCdn {
			httpx.cdn = cdncheck.New()
		}
	}

	return httpx, nil
}

// explicitALPN is set only for -pr http11 and -pr http2. The default dial
// leaves NextProtos empty so existing HTTP/1.1 negotiation stays unchanged.
func explicitALPN(proto Proto) []string {
	switch proto {
	case HTTP11:
		return []string{"http/1.1"}
	case HTTP2:
		return []string{"h2"}
	default:
		return nil
	}
}

func (h *HTTPX) buildTLSDialer(options *Options, impersonateTLS *tls.Config) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if options.TlsImpersonate != "" {
		strategy, identity := resolveImpersonateStrategy(options.TlsImpersonate)
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return h.Dialer.DialTLSWithConfigImpersonate(ctx, network, addr, impersonateTLS, strategy, identity)
		}
	}

	nextProtos := explicitALPN(options.Protocol)
	if nextProtos == nil {
		if len(options.ClientCertificates) == 0 || options.ZTLS {
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				return h.Dialer.DialTLS(ctx, network, addr)
			}
		}
		return func(ctx context.Context, network, addr string) (net.Conn, error) {
			return h.dialClientCertTLS(ctx, network, addr, options.ClientCertificates)
		}
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if options.ZTLS {
			ztlsCfg := clientCertZTLSConfig(options.ClientCertificates)
			ztlsCfg.NextProtos = nextProtos
			return h.Dialer.DialZTLSWithConfig(ctx, network, addr, ztlsCfg)
		}
		tlsCfg := clientCertTLSConfig(options.ClientCertificates)
		tlsCfg.NextProtos = nextProtos
		return h.Dialer.DialTLSWithConfig(ctx, network, addr, tlsCfg)
	}
}

func resolveImpersonateStrategy(value string) (impersonate.Strategy, *impersonate.Identity) {
	switch strings.ToLower(value) {
	case "", "chrome":
		return impersonate.Chrome, nil
	case "random":
		// random JA3 mode was removed due to unsupported curve picks; keep chrome for compatibility.
		return impersonate.Chrome, nil
	default:
		spec, err := ja3.ParseWithJa3(value)
		if err != nil {
			gologger.Warning().Msgf("invalid tls-impersonate value %q: %v; falling back to chrome", value, err)
			return impersonate.Chrome, nil
		}
		identity := impersonate.Identity(*spec)
		return impersonate.Custom, &identity
	}
}

// dialClientCertTLS dials with a client certificate and keeps fastdialer's
// retry without ALPN when the server rejects the default http/1.1 protocol.
// fastdialer only retries while the config is its DefaultTLSConfig pointer,
// which a client certificate clone no longer is.
func (h *HTTPX) dialClientCertTLS(ctx context.Context, network, addr string, certs []tls.Certificate) (net.Conn, error) {
	cfg := clientCertTLSConfig(certs)
	conn, err := h.Dialer.DialTLSWithConfig(ctx, network, addr, cfg)
	if err == nil || !rejectedALPN(err) {
		return conn, err
	}
	cfg.NextProtos = nil
	return h.Dialer.DialTLSWithConfig(ctx, network, addr, cfg)
}

func rejectedALPN(err error) bool {
	// fastdialer wraps handshake errors, so the alert is matched by its text.
	return strings.Contains(err.Error(), "tls: no application protocol")
}

// clientCertTLSConfig returns a copy of fastdialer's default TLS config that
// presents certs.
func clientCertTLSConfig(certs []tls.Certificate) *tls.Config {
	cfg := fastdialer.DefaultTLSConfig.Clone()
	cfg.Certificates = certs
	return cfg
}

// clientCertZTLSConfig is clientCertTLSConfig for -ztls.
func clientCertZTLSConfig(certs []tls.Certificate) *ztls.Config {
	cfg := fastdialer.DefaultZTLSConfig.Clone()
	if converted, err := fastdialer.AsZTLSConfig(&tls.Config{Certificates: certs}); err == nil {
		cfg.Certificates = converted.Certificates
	}
	return cfg
}

// newFastdialerOptions returns the fastdialer options for the given httpx options
func newFastdialerOptions(options *Options) fastdialer.Options {
	fastdialerOpts := fastdialer.DefaultOptions
	if len(options.ClientCertificates) > 0 {
		fastdialerOpts.TLSConfig = clientCertTLSConfig(options.ClientCertificates)
		fastdialerOpts.ZTLSConfig = clientCertZTLSConfig(options.ClientCertificates)
	}
	// fall back to the system resolver when the built-in ones fail (e.g. a VPN only allowing DNS to its own nameserver)
	fastdialerOpts.EnableFallback = true

	// if the user specified any custom resolver disables system resolvers and syscall lookup fallback
	if len(options.Resolvers) > 0 {
		fastdialerOpts.ResolversFile = false
		fastdialerOpts.EnableFallback = false
		fastdialerOpts.BaseResolvers = options.Resolvers
	}

	if options.NetworkPolicy != nil {
		fastdialerOpts.NetworkPolicy = options.NetworkPolicy
	}
	fastdialerOpts.WithDialerHistory = true
	fastdialerOpts.WithZTLS = options.ZTLS
	fastdialerOpts.SNIName = options.SniName
	return fastdialerOpts
}

// Do http request
func (h *HTTPX) Do(req *retryablehttp.Request, unsafeOptions UnsafeOptions) (*Response, error) {
	timeStart := time.Now()
	// Every send replaces the request's context with an internal deadline, and a
	// deadline that has been stopped reports no error. Keep the context this call
	// was given: the gzip retry starts from it, and it is the one that says
	// whether the caller gave up.
	callerCtx := req.Context()
	defer func() {
		if deadline, ok := requestDeadlineFrom(req.Context()); ok {
			deadline.stop()
		}
		req.WithContext(callerCtx)
	}()

	var gzipRetry bool
get_response:
	httpresp, requestURLs, err := h.getResponseWithURLs(req, unsafeOptions, callerCtx)
	if httpresp == nil && err != nil {
		return nil, err
	}

	var shouldIgnoreErrors, shouldIgnoreBodyErrors bool
	if h.Options.Unsafe && req.Method == http.MethodHead && err != nil &&
		!stringsutil.ContainsAny(err.Error(), "i/o timeout") {
		shouldIgnoreErrors = true
		shouldIgnoreBodyErrors = true
	}

	var resp Response
	resp.Input = req.Host

	resp.Headers = httpresp.Header.Clone()
	// body shouldn't be read with the following status codes
	// 101 - Switching Protocols => websockets don't have a readable body
	// 304 - Not Modified => no body the response terminates with latest header newline
	shouldSkipBodyRead := generic.EqualsAny(httpresp.StatusCode, http.StatusSwitchingProtocols, http.StatusNotModified)

	// the body is capped before reading it to avoid loading unbounded bodies
	// (or infinite streams) in memory
	if h.Options.MaxResponseBodySizeToRead > 0 {
		origBody := httpresp.Body
		httpresp.Body = &readCloser{
			Reader: io.LimitReader(origBody, h.Options.MaxResponseBodySizeToRead),
			Closer: origBody,
		}
		if !shouldSkipBodyRead {
			defer func() {
				_, _ = io.Copy(io.Discard, httpresp.Body)
				_ = httpresp.Body.Close()
			}()
		} else {
			defer func() {
				_ = httpresp.Body.Close()
			}()
		}
	} else {
		defer func() {
			_ = httpresp.Body.Close()
		}()
	}

	// The headers are dumped on their own and the raw response is assembled
	// from them and the body read below: that is the form the full-response
	// dump produced anyway, as it wrote the headers and then the body. Reading
	// the body once instead of once per dump keeps a response to a single copy
	// of it, where the full dump made two more.
	// A saved redirect response used as fallback has its ContentLength capped
	// to the saved body for the length check below, while the dumped headers
	// and the chain keep what the server declared.
	declaredContentLength := httpresp.ContentLength
	if httpresp.Request != nil {
		if last, ok := httpresp.Request.Context().Value(lastRedirectKey{}).(*lastRedirect); ok && last.resp == httpresp {
			declaredContentLength = last.declaredContentLength
		}
	}
	headers, err := dumpResponseHeadersWithContentLength(httpresp, declaredContentLength)
	if err != nil {
		if stringsutil.ContainsAny(err.Error(), "tls: user canceled") {
			shouldIgnoreErrors = true
			shouldIgnoreBodyErrors = true
		}
		// dumpResponseHeaders dumps the header section alone, so it never reads
		// the body and cannot see a gzip error: the retry for one lives below,
		// after the body is read.
		if !shouldIgnoreErrors {
			return nil, err
		}
	}
	var respbody []byte
	if !shouldSkipBodyRead {
		respbody, err = readResponseBody(httpresp.Body, bodySizeHint(req.Method, httpresp.ContentLength), h.Options.MaxResponseBodySizeToRead)
		// A body short of an advertised Content-Length is not a response: the
		// dump failed it with "ContentLength=x with Body length y" and the
		// response was not reported. A body the configured cap cut is the one
		// exception, and a HEAD response announces the length of a body it never
		// sends. The check runs on a clean read too, because rawhttp reads through
		// a LimitReader, so a body that ends early there reads as EOF rather than
		// as the error the standard library reports.
		bodyCapped := h.Options.MaxResponseBodySizeToRead > 0 &&
			(int64(len(respbody)) >= h.Options.MaxResponseBodySizeToRead ||
				httpresp.ContentLength > h.Options.MaxResponseBodySizeToRead)
		shortOfAdvertisedLength := httpresp.ContentLength > 0 &&
			int64(len(respbody)) < httpresp.ContentLength && !bodyCapped &&
			req.Method != http.MethodHead
		if err != nil {
			if stringsutil.ContainsAny(err.Error(), "tls: user canceled") {
				shouldIgnoreErrors = true
				shouldIgnoreBodyErrors = true
			}

			// Edge case - some servers respond with gzip encoding header but uncompressed body, in this case the standard library configures the reader as gzip, triggering an error when read.
			// The bytes slice is not accessible because of abstraction, therefore we need to perform the request again tampering the Accept-Encoding header
			if !gzipRetry && strings.Contains(err.Error(), "gzip: invalid header") {
				gzipRetry = true
				req.Header.Set("Accept-Encoding", "identity")
				_ = httpresp.Body.Close()
				goto get_response
			}
			// A body that ends before its framing does, such as a chunked one
			// closed before the last chunk or one cut by the client timeout,
			// still carries everything the server sent. The full dump kept those
			// bytes and the response with them, and a body read that stops at
			// -timeout is what an SSE stream or a slow download looks like.
			if len(respbody) > 0 && !shortOfAdvertisedLength {
				gologger.Debug().Msgf("Read %d bytes of a response that ended early: %s\n", len(respbody), err)
				err = nil
			}
			if err != nil && !shouldIgnoreBodyErrors {
				return nil, err
			}
		}
		if err == nil && shortOfAdvertisedLength {
			return nil, fmt.Errorf("ContentLength=%d with Body length %d", httpresp.ContentLength, len(respbody))
		}
	}
	httpresp.ContentLength = declaredContentLength
	resp.RawHeaders = string(headers)
	// a response that carries no body section, a HEAD one above all, is its
	// headers alone: the dump wrote no framing for it, and chunk framing added
	// to it would be bytes the server never sent
	noBodySection := shouldSkipBodyRead || req.Method == http.MethodHead
	chunked := isChunked(httpresp) && !noBodySection
	rawHeaders := headers
	if chunked {
		// reading the body adds the trailers it did not declare, and the dump
		// named all of them in the header section it wrote after the read
		rawHeaders = withTrailerDeclaration(headers, httpresp.Trailer)
	}
	resp.Raw = buildRawResponse(rawHeaders, respbody, chunked, httpresp.Trailer)

	closeErr := httpresp.Body.Close()
	if closeErr != nil && !shouldIgnoreBodyErrors {
		return nil, closeErr
	}

	// Keep a reference to the undecoded body. DecodeData returns the same slice
	// when no transcoding is needed (the common case), so RawData and Data end up
	// sharing the same backing array and we avoid an extra full-body copy. When
	// DecodeData transcodes it returns a fresh slice, so RawData still holds the
	// original undecoded bytes. Both fields are read-only afterwards, so sharing
	// the backing array is safe.
	rawbody := respbody

	respbody, err = DecodeData(respbody, httpresp.Header)
	if err != nil && !shouldIgnoreBodyErrors {
		return nil, err
	}
	resp.RawData = rawbody

	// if content length is not defined
	if resp.ContentLength <= 0 {
		// check if it's in the header and convert to int
		if contentLength, ok := resp.Headers["Content-Length"]; ok && len(contentLength) > 0 {
			if contentLengthInt, err := strconv.Atoi(contentLength[0]); err == nil {
				resp.ContentLength = contentLengthInt
			}
		}

		// if we have a body, then use the number of bytes in the body if the length is still zero;
		// the undecoded one, as converting the charset to UTF-8 changes the size
		if resp.ContentLength <= 0 && len(rawbody) > 0 {
			resp.ContentLength = len(rawbody)
		}
	}

	resp.Data = respbody

	// fill metrics
	resp.StatusCode = httpresp.StatusCode

	// Word/line counts are computed directly over the body bytes to avoid
	// materializing an extra full-body string copy (and the slice produced by
	// strings.Split) on the hot path. When HTML stripping is enabled the
	// sanitized string is required, so counts are derived from it to preserve the
	// previous behavior.
	if h.Options.VHostStripHTML {
		respbodystr := h.htmlPolicy.Sanitize(string(respbody))
		if respbodystr != "" {
			resp.Words = len(strings.Split(respbodystr, " "))
			resp.Lines = len(strings.Split(strings.TrimSpace(respbodystr), "\n"))
		}
	} else if len(respbody) > 0 {
		// equivalent to len(strings.Split(string(respbody), " ")) and
		// len(strings.Split(strings.TrimSpace(string(respbody)), "\n"))
		resp.Words = bytes.Count(respbody, []byte{' '}) + 1
		resp.Lines = bytes.Count(bytes.TrimSpace(respbody), []byte{'\n'}) + 1
	}

	if !h.Options.Unsafe && h.Options.TLSGrab {
		if h.Options.ZTLS {
			// ZTLSGrab opens its own TLS connection, so only run it when the
			// response came over HTTPS. Responses received through the ztls
			// dialer have no resp.TLS, so check the scheme of the request.
			if httpresp.Request != nil && httpresp.Request.URL != nil && httpresp.Request.URL.Scheme == "https" {
				resp.TLSData = h.ZTLSGrab(httpresp)
			}
		} else {
			// extracts TLS data if any
			resp.TLSData = h.TLSGrab(httpresp)
		}
	}

	if h.Options.ExtractFqdn || h.Options.ExtractCSP {
		resp.CSPData = h.CSPGrab(&resp)
	}
	if h.Options.ExtractFqdn {
		resp.BodyDomains = h.BodyDomainGrab(&resp)
	}

	// build the redirect flow by reverse cycling the response<-request chain
	if !h.Options.Unsafe {
		chain, err := getChain(httpresp)
		if err != nil {
			return nil, err
		}
		resp.Chain = chain
	} else {
		resp.requestURLs = requestURLs
	}

	resp.Duration = time.Since(timeStart)

	return &resp, nil
}

// getChain builds the redirect chain from r without mutating any *http.Request
// that net/http's transport write loop may still be reading. httputil.DumpRequest
// temporarily clears and restores req.Body in place even when body is false, so
// we dump a shallow copy with Body cleared instead.
func getChain(r *http.Response) ([]pdhttputil.ChainItem, error) {
	var chain []pdhttputil.ChainItem
	for lastresp := r; lastresp != nil; {
		lastreq := lastresp.Request
		clone := *lastreq
		clone.Body = nil
		if clone.ProtoMajor == 0 && clone.ProtoMinor == 0 && lastresp.ProtoMajor != 0 {
			clone.Proto, clone.ProtoMajor, clone.ProtoMinor = lastresp.Proto, lastresp.ProtoMajor, lastresp.ProtoMinor
		}
		lastreqDump, err := httputil.DumpRequest(&clone, false)
		if err != nil {
			return nil, err
		}
		lastrespDump, err := httputil.DumpResponse(lastresp, false)
		if err != nil {
			return nil, err
		}
		var location string
		if l, err := lastresp.Location(); err == nil {
			location = l.String()
		}
		chain = append(chain, pdhttputil.ChainItem{
			Request:    lastreqDump,
			Response:   lastrespDump,
			StatusCode: lastresp.StatusCode,
			Location:   location,
			RequestURL: lastreq.URL.String(),
		})
		lastresp = lastreq.Response
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain, nil
}

// maxPreallocSize bounds the buffer a response body reserves up front from the
// length the server advertised: a server that advertises a huge body can still
// make the client reserve this much before it sends a byte, so it is kept to a
// size that covers typical pages. A larger body grows the buffer as it arrives.
const maxPreallocSize = 1 << 20

// dumpResponseHeadersWithContentLength dumps resp headers with contentLength
// as the Content-Length line, which differs from resp.ContentLength on the
// capped body-length check of a saved redirect.
func dumpResponseHeadersWithContentLength(resp *http.Response, contentLength int64) ([]byte, error) {
	if resp.ContentLength == contentLength {
		return dumpResponseHeaders(resp)
	}
	clone := *resp
	clone.ContentLength = contentLength
	return dumpResponseHeaders(&clone)
}

// dumpResponseHeaders returns the status line and headers of resp, in the form
// a raw response dump starts with.
func dumpResponseHeaders(resp *http.Response) ([]byte, error) {
	// httputil.DumpResponse does not handle websockets and informational
	// responses, which keep the plain form the full-response dump gave them.
	if resp.StatusCode >= http.StatusContinue && resp.StatusCode <= http.StatusEarlyHints {
		var raw strings.Builder
		raw.WriteString(resp.Status + "\n")
		for h, v := range resp.Header {
			fmt.Fprintf(&raw, "%s: %s\n", h, v)
		}
		return []byte(raw.String()), nil
	}
	return httputil.DumpResponse(resp, false)
}

// bodySizeHint returns the length to reserve for the body of a response, which
// is the advertised one except for a HEAD response: it carries no body, so
// reserving the announced length would hold it for nothing.
func bodySizeHint(method string, contentLength int64) int64 {
	if method == http.MethodHead {
		return 0
	}
	return contentLength
}

// readResponseBody reads body into a buffer reserved from the advertised length
// when there is one: bytes.Buffer.ReadFrom doubles the buffer as it grows, so a
// body of a known length costs up to twice its size without it. maxSize is the
// cap the caller applies to the reader, and only limits what is reserved here.
func readResponseBody(body io.Reader, size, maxSize int64) ([]byte, error) {
	if maxSize > 0 && size > maxSize {
		size = maxSize
	}
	if size > maxPreallocSize {
		size = maxPreallocSize
	}
	var buf bytes.Buffer
	if size > 0 {
		// the extra MinRead keeps ReadFrom from growing the buffer again for
		// the first read it does
		buf.Grow(int(size) + bytes.MinRead)
	}
	_, err := buf.ReadFrom(body)
	return buf.Bytes(), err
}

// isChunked reports whether resp announced chunked framing, which its raw dump
// has to keep: the headers say chunked, so the body that follows is framed that
// way rather than appended as plain bytes.
func isChunked(resp *http.Response) bool {
	return slices.Contains(resp.TransferEncoding, "chunked")
}

// buildRawResponse assembles the response as it was received: the dumped headers
// followed by the body, the bytes the full-response dump wrote, the trailer
// values after the last chunk of a chunked one.
func buildRawResponse(headers, body []byte, chunked bool, trailer http.Header) string {
	var raw strings.Builder
	raw.Grow(len(headers) + len(body) + chunkOverhead(len(body)))
	raw.Write(headers)
	if !chunked {
		raw.Write(body)
		return raw.String()
	}
	// the dump rewound the body into a bytes.Reader, which writes itself to the
	// chunked writer in one call: the body is a single payload chunk, so a match
	// that spans a chunk boundary still sees it whole
	if len(body) > 0 {
		raw.WriteString(strconv.FormatInt(int64(len(body)), 16))
		raw.WriteString("\r\n")
		raw.Write(body)
		raw.WriteString("\r\n")
	}
	raw.WriteString("0\r\n")
	// the trailer values follow the last chunk, where the dump wrote them
	keys := slices.Sorted(maps.Keys(trailer))
	for _, key := range keys {
		for _, value := range trailer[key] {
			raw.WriteString(key)
			raw.WriteString(": ")
			raw.WriteString(value)
			raw.WriteString("\r\n")
		}
	}
	raw.WriteString("\r\n")
	return raw.String()
}

// chunkOverhead is an upper bound on the framing chunked adds to a body of size
// bytes: its size line, the terminator around it and the last chunk.
func chunkOverhead(size int) int {
	return len(strconv.FormatInt(int64(size), 16)) + 2 + 2 + 5
}

// withTrailerDeclaration returns the dumped headers with the Trailer header
// naming every trailer the response sent. Reading the body adds the trailers it
// did not declare, and the dump wrote the header section after the read, so it
// named them all, sorted and comma-joined without a space.
func withTrailerDeclaration(headers []byte, trailer http.Header) []byte {
	if len(trailer) == 0 {
		return headers
	}
	keys := slices.Sorted(maps.Keys(trailer))
	line := "Trailer: " + strings.Join(keys, ",") + "\r\n"

	text := string(headers)
	if idx := strings.Index(text, "\r\nTrailer: "); idx >= 0 {
		rest := text[idx+len("\r\n"):]
		if end := strings.Index(rest, "\r\n"); end >= 0 {
			return []byte(text[:idx+len("\r\n")] + line + rest[end+len("\r\n"):])
		}
	}
	// nothing declared: the dump wrote the line right after Transfer-Encoding,
	// before the headers the server sent
	if idx := strings.Index(text, "\r\nTransfer-Encoding: "); idx >= 0 {
		rest := text[idx+len("\r\n"):]
		if end := strings.Index(rest, "\r\n"); end >= 0 {
			return []byte(text[:idx+len("\r\n")] + rest[:end+len("\r\n")] + line + rest[end+len("\r\n"):])
		}
	}
	return headers
}

// RequestOverride contains the URI path to override the request
type UnsafeOptions struct {
	URIPath string
}

// getResponseWithURLs returns the response and the request URLs of unsafe
// redirect hops, which do not keep a net/http request chain.
func (h *HTTPX) getResponseWithURLs(req *retryablehttp.Request, unsafeOptions UnsafeOptions, caller context.Context) (*http.Response, []string, error) {
	if h.Options.Unsafe {
		return h.doUnsafeWithOptions(req, unsafeOptions)
	}
	resp, err := h.getResponse(req, unsafeOptions, caller)
	return resp, nil, err
}

// getResponse returns response from safe / unsafe request
func (h *HTTPX) getResponse(req *retryablehttp.Request, unsafeOptions UnsafeOptions, caller context.Context) (resp *http.Response, err error) {
	if h.Options.Unsafe {
		resp, _, err = h.doUnsafeWithOptions(req, unsafeOptions)
		return resp, err
	}
	if caller == nil {
		caller = req.Context()
	}
	last := &lastRedirect{}
	ctx := req.Context()
	// A request can be sent more than once. The caller may have wrapped the
	// context it left behind, and cancelled that wrapper, so its cancellation has
	// to be honoured before the internal deadline below replaces the context with
	// the parent it was built on.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A send after the gzip retry starts from a request context a previous send
	// already replaced with a deadline, and a stopped deadline reports no error:
	// the caller's own context is the one that says whether it gave up.
	if err := caller.Err(); err != nil {
		return nil, err
	}
	// The caller's own layers sit above the deadline this request carries from an
	// earlier send, and dropping the deadline drops them with it. Keep watching
	// the context the caller handed over so a cancellation during this send still
	// stops it.
	callerCtx := ctx
	if old, ok := requestDeadlineFrom(ctx); ok {
		old.stop()
		ctx = old.parent
	}
	var stopBridge func() bool
	if h.hasRedirectDeadline() {
		deadline := newRequestDeadline(ctx, h.Options.Timeout, h.Options.ClientTimeout)
		stopBridge = context.AfterFunc(callerCtx, func() { deadline.cancel(callerCtx.Err()) })
		ctx = deadline
	}
	// The bridge has to outlive the headers: the caller reads the body after
	// this returns, and a cancellation during that read still has to stop it.
	release := func() {
		if stopBridge != nil {
			stopBridge()
			stopBridge = nil
		}
	}
	req.WithContext(context.WithValue(ctx, lastRedirectKey{}, last))
	resp, err = h.client.Do(req)
	if last.err != nil {
		release()
		return nil, last.err
	}
	// A redirect target that failed still leaves the redirecting response to
	// report, unless the caller itself gave up: the internal deadline expiring is
	// a timeout to fall back from, a cancelled caller is not.
	if err != nil && last.resp != nil && caller.Err() == nil {
		gologger.Debug().Msgf("Could not follow redirect from %s: %s\n", last.resp.Request.URL, err)
		body := io.Reader(bytes.NewReader(last.body))
		if last.bodyErr != nil && strings.Contains(last.bodyErr.Error(), "gzip: invalid header") {
			body = io.MultiReader(body, redirectBodyError{err: last.bodyErr})
		}
		last.resp.Body = io.NopCloser(body)
		release()
		return last.resp, nil
	}
	if resp != nil && resp.Body != nil {
		resp.Body = &bridgedBody{ReadCloser: resp.Body, release: release}
	} else {
		release()
	}
	return resp, err
}

// bridgedBody keeps the caller's cancellation bridge alive for as long as the
// response body is being read, and drops it when the body is done.
type bridgedBody struct {
	io.ReadCloser
	release func()
}

func (b *bridgedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.release()
	}
	return n, err
}

func (b *bridgedBody) Close() error {
	b.release()
	return b.ReadCloser.Close()
}

type lastRedirectKey struct{}

// lastRedirect is the last response of a redirect chain followed for a request
type lastRedirect struct {
	resp *http.Response
	body []byte
	err  error
	// bodyErr is the error that ended the read of the saved body, so a gzip
	// header error can replay through Do's identity-encoding retry.
	bodyErr error
	// declaredContentLength is the ContentLength resp advertised before it
	// was capped to the saved body for the body-length check.
	declaredContentLength int64
}

// redirectBodyError reports a saved body's read error after the bytes read.
type redirectBodyError struct{ err error }

func (e redirectBodyError) Read([]byte) (int, error) { return 0, e.err }

func (h *HTTPX) hasRedirectDeadline() bool {
	return h.Options != nil && h.Options.Timeout > 0 && h.Options.ClientTimeout > h.Options.Timeout
}

// http2RedirectHops is the number of redirects client2 follows, the same limit
// its CheckRedirect enforces.
const http2RedirectHops = 10

// withHTTP2RequestDeadline wraps ctx with the deadline the HTTP/2 probe's own
// redirects need. client2 follows its own chain and every hop waits for a
// rate-limit slot through OnRedirect, so it needs a bound whether or not the
// main client has headroom configured: the budget is the client timeout when one
// is set and the plain timeout otherwise, so a hop that waits for a slot is
// bounded rather than waiting with no deadline at all.
func (h *HTTPX) withHTTP2RequestDeadline(ctx context.Context) (context.Context, func()) {
	if h.Options == nil || h.Options.Timeout <= 0 {
		return ctx, func() {}
	}
	deadline := newRequestDeadline(ctx, h.Options.Timeout, h.http2RedirectBudget())
	return deadline, deadline.stop
}

// http2RedirectBudget is how long the HTTP/2 probe may take once it follows a
// redirect. client2 follows up to http2RedirectHops hops of its own and each hop
// waits for a rate-limit slot through OnRedirect, so the budget carries one slot
// per hop even when -fr is off and ClientTimeout carries no headroom at all.
func (h *HTTPX) http2RedirectBudget() time.Duration {
	extended := h.Options.Timeout
	if h.Options.ClientTimeout > extended {
		extended = h.Options.ClientTimeout
	}
	if headroom := time.Duration(http2RedirectHops) * h.Options.RedirectHeadroom; headroom > 0 {
		if extended < h.Options.Timeout+headroom {
			extended = h.Options.Timeout + headroom
		}
	}
	return extended
}

// withRequestDeadline wraps ctx with a deadline only when redirect headroom is
// configured, so a request without a redirect keeps Options.Timeout.
func (h *HTTPX) withRequestDeadline(ctx context.Context) (context.Context, func()) {
	if !h.hasRedirectDeadline() {
		return ctx, func() {}
	}
	deadline := newRequestDeadline(ctx, h.Options.Timeout, h.Options.ClientTimeout)
	return deadline, deadline.stop
}

// maxRedirectDrain is how much of a redirecting response is read when nothing
// keeps it, the same 2KB the client slurps for a body of unknown length.
const maxRedirectDrain = 2 << 10

// drainRedirectResponse reads and closes the response that redirected req when
// nothing keeps it, so a slow body cannot hold the send after the slot is taken.
// A response kept by keepRedirectResponse has already been read and closed.
func (h *HTTPX) drainRedirectResponse(req *http.Request) {
	if req == nil || req.Response == nil || req.Response.Body == nil || req.Response.Body == http.NoBody {
		return
	}
	resp := req.Response
	// The client closes a body it knows to be large instead of reading it, and a
	// stalled one would otherwise hold the send until the probe deadline.
	if resp.ContentLength > maxRedirectDrain {
		_ = resp.Body.Close()
		resp.Body = http.NoBody
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRedirectDrain))
	_ = resp.Body.Close()
	resp.Body = http.NoBody
}

// keepRedirectResponse keeps the response that redirected to req, so it can be
// reported if the redirect target cannot be reached. The client closes its
// body before following, so the body is read first.
func (h *HTTPX) keepRedirectResponse(req *http.Request) {
	last, ok := req.Context().Value(lastRedirectKey{}).(*lastRedirect)
	if !ok || req.Response == nil {
		return
	}
	h.saveRedirectResponse(last, req.Response)
}

// keepUnparseableRedirectResponse keeps a redirecting response whose Location
// header net/http cannot parse. The client parses that header before calling
// CheckRedirect and returns nil with the parse error, so keepRedirectResponse
// never sees the response.
func (h *HTTPX) keepUnparseableRedirectResponse(req *http.Request, resp *http.Response) {
	last, ok := req.Context().Value(lastRedirectKey{}).(*lastRedirect)
	if !ok {
		return
	}
	h.saveRedirectResponse(last, resp)
}

// saveRedirectResponse stores resp and its body in last. The body is read up
// to the saved limit and closed, because the client closes it on its own
// before following the redirect or returns the parse error without it.
func (h *HTTPX) saveRedirectResponse(last *lastRedirect, resp *http.Response) {
	keepLimit := int64(maxSavedRedirectBody)
	if h.Options.MaxResponseBodySizeToRead > 0 && h.Options.MaxResponseBodySizeToRead < keepLimit {
		keepLimit = h.Options.MaxResponseBodySizeToRead
	}
	declaredContentLength := resp.ContentLength
	body, bodyErr := io.ReadAll(io.LimitReader(resp.Body, keepLimit))
	_ = resp.Body.Close()
	resp.Body = http.NoBody
	// The body may be shorter than the advertised length after a read error or
	// the cap: match it on the copy used for the body-length check, while the
	// response kept in the redirect chain keeps its original length.
	saved := *resp
	if saved.ContentLength > int64(len(body)) {
		saved.ContentLength = int64(len(body))
	}
	last.resp, last.body = &saved, body
	last.bodyErr = bodyErr
	last.declaredContentLength = declaredContentLength
}

// redirectResponseTransport wraps the transport to keep redirecting responses
// whose Location header net/http fails to parse.
type redirectResponseTransport struct {
	transport   http.RoundTripper
	onMalformed func(req *http.Request, resp *http.Response)
}

func (t *redirectResponseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.transport.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	if t.onMalformed != nil && hasMalformedRedirectLocation(req, resp) {
		t.onMalformed(req, resp)
	}
	return resp, nil
}

func (t *redirectResponseTransport) CloseIdleConnections() {
	if closer, ok := t.transport.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// hasMalformedRedirectLocation reports whether net/http will drop resp
// because it cannot parse the Location header of a redirect it would follow.
// It mirrors redirect handling in net/http's Client.
func hasMalformedRedirectLocation(req *http.Request, resp *http.Response) bool {
	if !followsRedirectResponse(req, resp) {
		return false
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return false
	}
	_, err := req.URL.Parse(loc)
	return err != nil
}

func followsRedirectResponse(req *http.Request, resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther:
		return true
	case http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		// A 307 or 308 is only followed when the initial request body can be
		// replayed, or there is none.
		initial := req
		for initial.Response != nil && initial.Response.Request != nil {
			initial = initial.Response.Request
		}
		return initial.GetBody != nil || initial.Body == nil || initial.Body == http.NoBody
	default:
		return false
	}
}

// underlyingTransport returns the *http.Transport behind redirectResponseTransport.
func underlyingTransport(rt http.RoundTripper) (*http.Transport, bool) {
	for {
		switch t := rt.(type) {
		case *http.Transport:
			return t, true
		case *redirectResponseTransport:
			rt = t.transport
		default:
			return nil, false
		}
	}
}

// doUnsafe does an unsafe http request
func (h *HTTPX) doUnsafeWithOptions(req *retryablehttp.Request, unsafeOptions UnsafeOptions) (*http.Response, []string, error) {
	method := req.Method
	targetURL := req.String()
	headers, body, err := FrameUnsafeBody(req.Header, req.Body)
	if err != nil {
		return nil, nil, err
	}
	if headers != nil {
		headers = headers.Clone()
	}
	initialHost := ""
	if initialURL, parseErr := urlutil.ParseURL(targetURL, true); parseErr == nil {
		initialHost = initialURL.Hostname()
		if initialHost == "" {
			initialHost = initialURL.Host
		}
	}
	opts := *rawhttp.DefaultOptions
	if h.Options != nil {
		opts.Timeout = h.Options.Timeout
		if opts.SNI == "" {
			opts.SNI = h.Options.SniName
		}
	}
	callerFastDialer := opts.FastDialer
	follow := opts.FollowRedirects || opts.FollowHostRedirects
	hostOnly := opts.FollowHostRedirects
	maxRedirects := opts.MaxRedirects
	if h.Options != nil {
		follow = h.Options.FollowRedirects || h.Options.FollowHostRedirects
		hostOnly = h.Options.FollowHostRedirects
		maxRedirects = h.Options.MaxRedirects
	}
	// Drive redirects hop-by-hop so each redirect goes through OnRedirect
	// (e.g. rate limiting and context cancellation) instead of rawhttp
	// sending redirect hops internally outside the limiter.
	opts.FollowRedirects = false
	opts.FollowHostRedirects = false

	currentURL := targetURL
	hopHeaders := headers.Clone()
	if hopHeaders == nil {
		hopHeaders = http.Header{}
	}
	var previousURLs []*url.URL
	// lastResp is the redirect response of the previous hop, kept with its
	// body so it can be reported when the next hop cannot be followed, the
	// same way the default client reports it.
	var lastResp *http.Response
	var requestURLs []string
	for hops := 0; ; hops++ {
		// The dialer never sees the scheme, so the scheme lists of the policy
		// are checked here for every hop, including proxied hops.
		if !schemeAllowed(h.NetworkPolicy, currentURL) {
			if lastResp != nil {
				return lastResp, requestURLs, nil
			}
			return nil, requestURLs, fmt.Errorf("network policy denies the scheme of %s", currentURL)
		}
		var proxyURL *url.URL
		if callerFastDialer == nil {
			var hopParsed *url.URL
			if parsed, parseErr := urlutil.ParseURL(currentURL, true); parseErr == nil && parsed.URL != nil {
				hopParsed = parsed.URL
			} else if stdParsed, stdErr := url.Parse(currentURL); stdErr == nil {
				hopParsed = stdParsed
			}
			if hopParsed != nil {
				hopReq := (&http.Request{URL: hopParsed}).WithContext(req.Context())
				proxyURL, err = h.lookupProxyURL(hopReq)
				if err != nil {
					return nil, requestURLs, err
				}
				if proxyURL != nil && pinnedIP(hopReq) != "" {
					if lastResp != nil && req.Context().Err() == nil {
						gologger.Debug().Msgf("Could not follow redirect to %s: %s\n", currentURL, ErrPinnedThroughProxy)
						return lastResp, requestURLs, nil
					}
					return nil, requestURLs, ErrPinnedThroughProxy
				}
			}
		}
		var resp *http.Response
		if proxyURL != nil && callerFastDialer == nil {
			proxyDialer, dialErr := h.proxyDialerForURL(proxyURL)
			if dialErr != nil {
				if lastResp != nil && req.Context().Err() == nil {
					gologger.Debug().Msgf("Could not follow redirect to %s: %s\n", currentURL, dialErr)
					return lastResp, requestURLs, nil
				}
				return nil, requestURLs, dialErr
			}
			opts.FastDialer = proxyDialer
			resp, err = h.unsafeClientForProxy(proxyURL, proxyDialer, false).DoRawWithOptions(method, currentURL, unsafeOptions.URIPath, hopHeaders, body, &opts)
			if err != nil && h.Options != nil && len(h.Options.ClientCertificates) > 0 && rejectedALPN(err) {
				if retryDialer, retryErr := h.proxyDialerForURLWithoutALPN(proxyURL); retryErr == nil {
					opts.FastDialer = retryDialer
					resp, err = h.unsafeClientForProxy(proxyURL, retryDialer, true).DoRawWithOptions(method, currentURL, unsafeOptions.URIPath, hopHeaders, body, &opts)
				}
			}
		} else {
			// The unsafe dialer carries the network policy, so a hop to a denied
			// address fails instead of reaching it. Plain HTTP otherwise dials
			// with net.DialTimeout, which checks nothing, so it uses the same
			// dialer whenever the policy restricts anything. A caller that sets
			// rawhttp.DefaultOptions.FastDialer brings its own dialer, and the
			// host, address and port rules are then up to that dialer.
			usedInternalDialer := callerFastDialer == nil && (isHTTPSURL(currentURL) || NetworkPolicyHasFilters(h.NetworkPolicy))
			if usedInternalDialer {
				opts.FastDialer = h.getUnsafeDialer()
			} else {
				opts.FastDialer = callerFastDialer
			}
			resp, err = rawhttp.DoRawWithOptions(method, currentURL, unsafeOptions.URIPath, hopHeaders, body, &opts)
			if err != nil && usedInternalDialer && h.Options != nil && len(h.Options.ClientCertificates) > 0 && rejectedALPN(err) {
				opts.FastDialer = h.getUnsafeRetryDialer()
				resp, err = rawhttp.DoRawWithOptions(method, currentURL, unsafeOptions.URIPath, hopHeaders, body, &opts)
			}
		}
		if err != nil {
			if lastResp != nil && req.Context().Err() == nil {
				gologger.Debug().Msgf("Could not follow redirect to %s: %s\n", currentURL, err)
				return lastResp, requestURLs, nil
			}
			return nil, requestURLs, err
		}
		requestURLs = append(requestURLs, currentURL)
		if !follow || hops >= maxRedirects || !isUnsafeRedirect(resp.StatusCode) {
			return resp, requestURLs, nil
		}
		loc := unsafeHeaderValue(resp.Header, "Location")
		if loc == "" {
			return resp, requestURLs, nil
		}
		nextURL, err := resolveUnsafeRedirect(currentURL, loc)
		if err != nil {
			return resp, requestURLs, nil
		}
		if body != nil && unsafeDowngradedHop(currentURL, nextURL, previousURLs) {
			// The hop would replay the body in clear, so the redirect is refused
			// and the redirecting response is what gets reported.
			return resp, requestURLs, nil
		}
		if !isHTTPSchemeURL(nextURL) {
			return resp, requestURLs, nil
		}
		if hostOnly && !sameUnsafeHost(currentURL, nextURL) {
			return resp, requestURLs, nil
		}
		// Release the current hop's connection before waiting in OnRedirect,
		// keeping the body in case this response has to be reported.
		// A limit of zero or less means no limit, as in Do, but the saved
		// redirect body stays bounded so large 3xx bodies do not accumulate.
		keepLimit := int64(maxSavedRedirectBody)
		if h.Options.MaxResponseBodySizeToRead > 0 && h.Options.MaxResponseBodySizeToRead < keepLimit {
			keepLimit = h.Options.MaxResponseBodySizeToRead
		}
		redirectBody, readErr := io.ReadAll(io.LimitReader(resp.Body, keepLimit))
		if readErr == nil {
			_, readErr = io.Copy(io.Discard, resp.Body)
		}
		closeErr := resp.Body.Close()
		if readErr != nil {
			return nil, requestURLs, readErr
		}
		if closeErr != nil {
			return nil, requestURLs, closeErr
		}
		resp.Body = io.NopCloser(bytes.NewReader(redirectBody))
		// rawhttp reports the compressed length for a gzip body it decoded,
		// and the saved body may be truncated to keepLimit.
		resp.ContentLength = int64(len(redirectBody))
		lastResp = resp
		if h.Options.OnRedirect != nil {
			if err := h.Options.OnRedirect(req.Context()); err != nil {
				return nil, requestURLs, err
			}
		}
		if currentParsed, parseErr := urlutil.ParseURL(currentURL, true); parseErr == nil {
			previousURLs = append(previousURLs, currentParsed.URL)
		}
		hopHeaders, nextURL = h.unsafeRedirectHeaders(req.Context(), headers, initialHost, previousURLs, nextURL)
		currentURL = nextURL
	}
}

// unsafeRedirectHeaders builds the headers for the next redirect hop and
// returns the URL to request. Custom headers leave the initial host scope on a
// redirect to another host, and secret-file strategies follow the next URL.
func (h *HTTPX) unsafeRedirectHeaders(ctx context.Context, headers http.Header, initialHost string, previousURLs []*url.URL, nextURL string) (http.Header, string) {
	nextHeaders := headers.Clone()
	if nextHeaders == nil {
		nextHeaders = http.Header{}
	}
	parsed, err := urlutil.ParseURL(nextURL, true)
	if err != nil {
		return nextHeaders, nextURL
	}
	nextHost := parsed.Hostname()
	if nextHost == "" {
		nextHost = parsed.Host
	}
	sameScope := isSameHostOrSubdomain(nextHost, initialHost)
	// The host is the same on a downgrade, the connection is not protected any
	// more, so the hop carries no credential.
	downgrade := chainLeftTLS(parsed.URL, previousURLs)
	if !sameScope {
		deleteUnsafeHeader(nextHeaders, "Cookie")
		deleteUnsafeHeader(nextHeaders, "Authorization")
	}
	if downgrade {
		for key := range nextHeaders {
			name, _, _ := strings.Cut(key, ":")
			if isCredentialHeaderName(name) {
				delete(nextHeaders, key)
			}
		}
		// A Location can carry credentials as userinfo, and rawhttp writes the
		// userinfo of the URL it is given, so it is cleared with the headers. The
		// text is cut rather than re-serialized, so this does not decode the path
		// a second time on its way to rawhttp.
		parsed.User = nil
		nextURL = stripURLUserinfo(nextURL)
	}
	if h.Options.AuthProvider != nil {
		mergeUnsafeCookieHeaders(nextHeaders)
		// the hop carries the request's context, so a marker set for it, such as
		// WithoutCustomCookies, still applies
		redirectReq := (&http.Request{URL: parsed.URL, Header: nextHeaders}).WithContext(ctx)
		// The hop headers come from the original request, so only strategies
		// that matched the initial URL can have left values in them. Removing
		// later hops' strategies would delete custom headers they never set.
		if len(previousURLs) > 0 {
			for _, strategy := range h.Options.AuthProvider.LookupURL(previousURLs[0]) {
				strategy.Remove(redirectReq)
			}
		}
		for _, strategy := range h.Options.AuthProvider.LookupURL(parsed.URL) {
			strategy.Remove(redirectReq)
			// A hop that leaves TLS carries no credential, not even the
			// destination's own.
			if !downgrade {
				strategy.Apply(redirectReq)
			}
		}
		dropRawHeaderDuplicates(redirectReq.Header, "Authorization")
		dropRawHeaderDuplicates(redirectReq.Header, "Cookie")
		if sameScope && !downgrade {
			h.setCustomCookies(redirectReq)
		}
		nextURL = redirectReq.URL.String()
	}
	return nextHeaders, nextURL
}

// deleteUnsafeHeader removes name in any case, including the raw "Name: value"
// keys that unsafe mode keeps for -H lines.
func deleteUnsafeHeader(headers http.Header, name string) {
	for key := range headers {
		headerName, _, _ := strings.Cut(key, ":")
		if strings.EqualFold(strings.TrimSpace(headerName), name) {
			delete(headers, key)
		}
	}
}

// withoutCustomCookiesKey marks a request whose redirects must not have the -H
// cookies re-applied.
type withoutCustomCookiesKey struct{}

// WithoutCustomCookies marks req so the -H cookies are not re-applied to it or
// to a redirect it follows. A request that leaves the scope those cookies were
// set for uses it, since the redirect hook would otherwise restore them for a
// redirect that stays on the request's own host.
func WithoutCustomCookies(req *retryablehttp.Request) {
	if req == nil || req.Request == nil {
		return
	}
	httpReq := req.Request
	req.Request = httpReq.WithContext(context.WithValue(httpReq.Context(), withoutCustomCookiesKey{}, true))
}

func hasNoCustomCookies(req *http.Request) bool {
	if req == nil {
		return false
	}
	return req.Context().Value(withoutCustomCookiesKey{}) != nil
}

// DeleteUnsafeHeader removes a header in both the canonical key net/http uses
// and the raw "Name: value" key unsafe mode keeps for -H lines.
func DeleteUnsafeHeader(headers http.Header, name string) {
	deleteUnsafeHeader(headers, name)
}

// MergeUnsafeCookieHeaders moves the raw "Cookie: ..." keys that unsafe mode
// keeps for -H lines into the canonical Cookie header, so a cookie auth
// strategy applied afterwards adds to that one line instead of a second one.
func MergeUnsafeCookieHeaders(headers http.Header) {
	mergeUnsafeCookieHeaders(headers)
}

// mergeUnsafeCookieHeaders moves raw "Cookie: ..." keys into the canonical
// Cookie header so strategies can remove and replace cookies by name.
func mergeUnsafeCookieHeaders(headers http.Header) {
	var lines []string
	found := false
	for key, values := range headers {
		name, rest, hasColon := strings.Cut(key, ":")
		if !strings.EqualFold(strings.TrimSpace(name), "Cookie") {
			continue
		}
		found = true
		delete(headers, key)
		if hasColon {
			if rest = strings.TrimSpace(rest); rest != "" {
				lines = append(lines, rest)
			}
		}
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				lines = append(lines, value)
			}
		}
	}
	if !found {
		return
	}
	if len(lines) > 0 {
		headers.Set("Cookie", strings.Join(lines, "; "))
	}
}

// dropRawHeaderDuplicates removes raw "Name: value" keys when name is also
// present as a regular header entry.
func dropRawHeaderDuplicates(headers http.Header, name string) {
	hasRegular := false
	for key := range headers {
		if !strings.Contains(key, ":") && strings.EqualFold(key, name) {
			hasRegular = true
			break
		}
	}
	if !hasRegular {
		return
	}
	for key := range headers {
		headerName, _, hasColon := strings.Cut(key, ":")
		if hasColon && strings.EqualFold(strings.TrimSpace(headerName), name) {
			delete(headers, key)
		}
	}
}

func (h *HTTPX) getUnsafeDialer() *fastdialer.Dialer {
	h.unsafeDialerOnce.Do(func() {
		h.unsafeDialer = h.newUnsafeDialer(false)
	})
	return h.unsafeDialer
}

func (h *HTTPX) getUnsafeRetryDialer() *fastdialer.Dialer {
	h.unsafeRetryDialerOnce.Do(func() {
		h.unsafeRetryDialer = h.newUnsafeDialer(true)
	})
	return h.unsafeRetryDialer
}

func (h *HTTPX) newUnsafeDialer(withoutALPN bool) *fastdialer.Dialer {
	fdOpts := fastdialer.DefaultOptions
	if h.Options != nil && h.Options.Timeout > 0 {
		fdOpts.DialerTimeout = h.Options.Timeout
	}
	// Without policy rules, plain HTTP dials with net.DialTimeout, which
	// resolves through the system resolver, so keep that resolver as the
	// fallback when the built-in ones cannot answer.
	fdOpts.EnableFallback = true
	// Custom resolvers replace the built-in ones and turn off the system
	// fallback, the same rule newFastdialerOptions applies.
	if h.Options != nil && len(h.Options.Resolvers) > 0 {
		fdOpts.ResolversFile = false
		fdOpts.EnableFallback = false
		fdOpts.BaseResolvers = h.Options.Resolvers
	}
	// Without the policy, -unsafe requests and their redirects reach
	// addresses that -exclude, -allow and -deny rule out.
	if h.NetworkPolicy != nil {
		fdOpts.NetworkPolicy = h.NetworkPolicy
	}
	if h.Options != nil {
		// rawhttp hands HTTPS dials to this dialer, so the custom SNI
		// has to be set here, as the regular client's dialer does.
		fdOpts.SNIName = h.Options.SniName
		if len(h.Options.ClientCertificates) > 0 {
			tlsCfg := clientCertTLSConfig(h.Options.ClientCertificates)
			if withoutALPN {
				tlsCfg.NextProtos = nil
			}
			fdOpts.TLSConfig = tlsCfg
			fdOpts.ZTLSConfig = clientCertZTLSConfig(h.Options.ClientCertificates)
		}
	}
	dialer, err := fastdialer.NewDialer(fdOpts)
	if err != nil {
		return nil
	}
	return dialer
}

// NetworkPolicyHasFilters reports whether np restricts any host, address,
// port or scheme.
func NetworkPolicyHasFilters(np *networkpolicy.NetworkPolicy) bool {
	if np == nil || np.Options == nil {
		return false
	}
	o := np.Options
	return len(o.DenyList)+len(o.AllowList)+len(o.AllowSchemeList)+len(o.DenySchemeList)+len(o.AllowPortList)+len(o.DenyPortList) > 0
}

// schemeAllowed reports whether the scheme lists of np allow the scheme of
// rawURL. Only the scheme is checked: host, address and port rules are left
// to the dialer, which applies them to the resolved address.
func schemeAllowed(np *networkpolicy.NetworkPolicy, rawURL string) bool {
	if np == nil || (len(np.DenySchemeList) == 0 && len(np.AllowSchemeList) == 0) {
		return true
	}
	scheme := "http"
	if idx := strings.Index(rawURL, "://"); idx > 0 && !strings.ContainsAny(rawURL[:idx], "/?#") {
		// rawhttp sends a reference without a scheme, such as
		// localhost:8080/path?u=http://example.com, over plain HTTP.
		scheme = strings.ToLower(rawURL[:idx])
	}
	if scheme != "http" && scheme != "https" {
		// rawhttp sends any URL without an https:// prefix as plain HTTP,
		// so a scheme such as ftp:// would reach the target over a
		// transport the scheme lists never saw. Reject it.
		return false
	}
	if _, denied := np.DenySchemeList[scheme]; denied {
		return false
	}
	if len(np.AllowSchemeList) > 0 {
		_, allowed := np.AllowSchemeList[scheme]
		return allowed
	}
	return true
}

func isHTTPSURL(rawURL string) bool {
	return len(rawURL) >= len("https://") && asciiEqualFold(rawURL[:len("https://")], "https://")
}

func isUnsafeRedirect(statusCode int) bool {
	return statusCode >= http.StatusMultipleChoices && statusCode < http.StatusBadRequest && statusCode != http.StatusNotModified
}

func unsafeHeaderValue(headers http.Header, name string) string {
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func resolveUnsafeRedirect(currentURL, loc string) (string, error) {
	u, err := parseUnsafeURL(currentURL)
	if err != nil {
		return "", err
	}
	protocol, port := "http", ":80"
	if strings.HasPrefix(strings.ToLower(currentURL), "https://") {
		protocol, port = "https", ":443"
	}
	host := u.Host
	if !unsafeHostHasPort(host) {
		host += port
	}
	u.Host = host
	switch {
	case strings.HasPrefix(loc, "//"):
		if ref, parseErr := url.Parse(loc); parseErr == nil && ref.Host != "" {
			if !unsafeHostHasPort(ref.Host) {
				ref.Host += port
			}
			return protocol + ":" + ref.String(), nil
		}
		return protocol + ":" + loc, nil
	case strings.HasPrefix(loc, "/"):
		return fmt.Sprintf("%s://%s%s", protocol, host, loc), nil
	default:
		if ref, err := url.Parse(loc); err == nil {
			if ref.IsAbs() {
				normalizeUnsafeHostPort(ref)
				return ref.String(), nil
			}
			return u.ResolveReference(ref).String(), nil
		}
		return loc, nil
	}
}

// unsafeHostHasPort reports whether host carries an explicit port. A bare
// bracketed IPv6 literal such as "[::1]" contains ":" but has no port.
func unsafeHostHasPort(host string) bool {
	if strings.HasPrefix(host, "[") {
		return strings.Contains(host, "]:")
	}
	return strings.Contains(host, ":")
}

func normalizeUnsafeHostPort(u *url.URL) {
	if u.Host == "" || unsafeHostHasPort(u.Host) {
		return
	}
	switch {
	case asciiEqualFold(u.Scheme, "http"):
		u.Host += ":80"
	case asciiEqualFold(u.Scheme, "https"):
		u.Host += ":443"
	}
}

func sameUnsafeHost(currentURL, nextURL string) bool {
	cur, err := parseUnsafeURL(currentURL)
	if err != nil {
		return false
	}
	next, err := parseUnsafeURL(nextURL)
	if err != nil {
		return false
	}
	curHost := cur.Hostname()
	if curHost == "" {
		curHost = cur.Host
	}
	nextHost := next.Hostname()
	if nextHost == "" {
		nextHost = next.Host
	}
	if !isHTTPScheme(cur.Scheme) || !isHTTPScheme(next.Scheme) {
		return false
	}
	return curHost != "" && asciiEqualFold(curHost, nextHost)
}

func isHTTPScheme(scheme string) bool {
	return asciiEqualFold(scheme, "http") || asciiEqualFold(scheme, "https")
}

func isHTTPSchemeURL(rawURL string) bool {
	scheme, _, ok := strings.Cut(rawURL, ":")
	return ok && isHTTPScheme(scheme)
}

func parseUnsafeURL(rawURL string) (*urlutil.URL, error) {
	u, err := urlutil.ParseURL(rawURL, true)
	if err == nil && u.Host == "" {
		if abs, absErr := urlutil.ParseAbsoluteURL(rawURL, true); absErr == nil {
			u = abs
		}
	}
	return u, err
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// FrameUnsafeBody returns a copy of headers with the body's Content-Length and a
// body that replays itself, because rawhttp sizes only *bytes.Buffer and
// *strings.Reader bodies and re-sends the same reader on redirects. A caller that
// frames the body itself keeps headers and body as they are.
func FrameUnsafeBody(headers http.Header, body io.Reader) (http.Header, io.Reader, error) {
	if body == nil || HasHeader(headers, "Content-Length") || HasHeader(headers, "Transfer-Encoding") {
		return headers, body, nil
	}
	replay, size, err := replayableBody(body)
	if err != nil {
		return nil, nil, err
	}
	if size == 0 {
		return headers, nil, nil
	}
	framed := headers.Clone()
	if framed == nil {
		framed = http.Header{}
	}
	framed.Set("Content-Length", strconv.FormatInt(size, 10))
	return framed, replay, nil
}

// inMemoryBody is a body whose Len is the exact number of unread bytes, such as
// strings.Reader and bytes.Reader.
type inMemoryBody interface {
	io.ReadSeeker
	Len() int
}

// replayableBody replays an inMemoryBody in place; any other reader has to be
// buffered, since only reading it gives its length: seek offsets and Size can
// disagree with the bytes read (pipes, procfs, a section past its source's end).
func replayableBody(body io.Reader) (*replayReader, int64, error) {
	mem, ok := body.(inMemoryBody)
	if !ok {
		data, err := io.ReadAll(body)
		if err != nil {
			return nil, 0, err
		}
		return &replayReader{ReadSeeker: bytes.NewReader(data)}, int64(len(data)), nil
	}
	start, err := mem.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, 0, err
	}
	return &replayReader{ReadSeeker: mem, start: start}, int64(mem.Len()), nil
}

type replayReader struct {
	io.ReadSeeker
	start int64
}

func (r *replayReader) Read(p []byte) (int, error) {
	n, err := r.ReadSeeker.Read(p)
	if err != io.EOF {
		return n, err
	}
	if _, seekErr := r.Seek(r.start, io.SeekStart); seekErr != nil {
		return n, seekErr
	}
	return n, err
}

type stringBody struct {
	*strings.Reader
}

func (stringBody) Close() error { return nil }

// SetRequestBody sets s as the request body in the form a retry and a 307/308
// redirect can send again. A body set without GetBody is read once: a retry
// sends no body against the same Content-Length and the request fails with
// "ContentLength=n with Body length 0", and net/http refuses to follow a
// 307/308 whose body it cannot rewind, so the redirect is never made. An empty
// body clears the length and both readers, so a request that has no body never
// announces one.
func SetRequestBody(req *retryablehttp.Request, s string) error {
	if s == "" {
		req.ContentLength = 0
		req.Body = nil
		req.GetBody = nil
		return nil
	}
	return req.SetBodyString(s)
}

// StringBody returns s as a request body that FrameUnsafeBody sizes and replays
// without copying it.
func StringBody(s string) io.ReadCloser {
	return stringBody{strings.NewReader(s)}
}

// HasHeader reports whether headers set name. In -unsafe mode a -H line is kept
// whole as the key ("Name: value"), so only the part before the colon is compared.
func HasHeader(headers map[string][]string, name string) bool {
	for key := range headers {
		key, _, _ = strings.Cut(key, ":")
		if strings.EqualFold(strings.TrimSpace(key), name) {
			return true
		}
	}
	return false
}

// Verify the http calls and apply-cascade all the filters, as soon as one matches it returns true
func (h *HTTPX) Verify(req *retryablehttp.Request, unsafeOptions UnsafeOptions) (bool, error) {
	resp, err := h.Do(req, unsafeOptions)
	if err != nil {
		return false, err
	}

	// apply all filters
	for _, f := range h.Filters {
		ok, err := f.Filter(resp)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}

	return false, nil
}

// AddFilter cascade
func (h *HTTPX) AddFilter(f Filter) {
	h.Filters = append(h.Filters, f)
}

// NewRequest from url
func (h *HTTPX) NewRequest(method, targetURL string) (req *retryablehttp.Request, err error) {
	return h.NewRequestWithContext(context.Background(), method, targetURL)
}

// NewRequest from url
func (h *HTTPX) NewRequestWithContext(ctx context.Context, method, targetURL string) (req *retryablehttp.Request, err error) {
	urlx, err := urlutil.ParseURL(targetURL, h.Options.Unsafe)
	if err != nil {
		return nil, err
	}

	req, err = retryablehttp.NewRequestFromURLWithContext(ctx, method, urlx, nil)
	if err != nil {
		return nil, err
	}
	// Skip if unsafe is used
	if !h.Options.Unsafe {
		req.Header.Set("User-Agent", h.Options.DefaultUserAgent)
	}
	return
}

// SetCustomHeaders on the provided request
// stripCredentialsForDowngrade removes every credential a hop that leaves TLS
// must not carry: an authorization header, a cookie, a secret-file value, and
// any header whose name says it carries a credential. A header that carries
// none stays, and so does a Host line, which names the target rather than
// authenticating to it.
func (h *HTTPX) stripCredentialsForDowngrade(req *http.Request) {
	for key := range req.Header {
		// a -H line given in unsafe mode keeps its value in the key
		name, _, _ := strings.Cut(key, ":")
		if !isCredentialHeaderName(name) {
			continue
		}
		delete(req.Header, key)
	}
}

// stripURLUserinfo removes the user:password@ part of a URL's authority and
// leaves the rest of the text as it was, so an escaped path stays escaped.
func stripURLUserinfo(rawURL string) string {
	schemeEnd := strings.Index(rawURL, "://")
	if schemeEnd < 0 {
		return rawURL
	}
	rest := rawURL[schemeEnd+3:]
	authorityEnd := strings.IndexAny(rest, "/?#")
	authority := rest
	tail := ""
	if authorityEnd >= 0 {
		authority, tail = rest[:authorityEnd], rest[authorityEnd:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return rawURL
	}
	return rawURL[:schemeEnd+3] + authority[at+1:] + tail
}

// hasRequestBody reports whether a hop still carries a request body. net/http
// keeps the method and the body across a 307 or a 308, so such a hop would
// replay the body in clear.
func hasRequestBody(req *http.Request) bool {
	if req == nil {
		return false
	}
	// A nil ContentLength on a non-nil body means unknown, not empty, and
	// net/http replays such a body across a 307 or a 308 when it has a GetBody.
	if req.Body != nil && req.Body != http.NoBody {
		return true
	}
	return req.ContentLength > 0
}

// unsafeDowngradedHop reports whether a raw hop leaves TLS after a chain that
// was on https. currentURL is the hop the redirect came from, which the chain
// the caller holds does not include yet.
func unsafeDowngradedHop(currentURL, nextURL string, previous []*url.URL) bool {
	next, err := urlutil.ParseURL(nextURL, true)
	if err != nil {
		return false
	}
	chain := previous
	if current, err := urlutil.ParseURL(currentURL, true); err == nil {
		chain = append(append([]*url.URL{}, previous...), current.URL)
	}
	return chainLeftTLS(next.URL, chain)
}

// chainLeftTLS reports whether a raw chain has been through a plaintext hop
// after an https one, counting the hop being prepared.
func chainLeftTLS(next *url.URL, previous []*url.URL) bool {
	sawTLS := false
	for _, hop := range previous {
		if hop == nil {
			continue
		}
		if strings.EqualFold(hop.Scheme, "https") {
			sawTLS = true
			continue
		}
		if sawTLS && strings.EqualFold(hop.Scheme, "http") {
			return true
		}
	}
	return sawTLS && next != nil && strings.EqualFold(next.Scheme, "http")
}

// requestsLeftTLS reports whether a chain has been through a plaintext hop after
// an https one, counting the hop being prepared.
func requestsLeftTLS(next *url.URL, previous []*http.Request) bool {
	sawTLS := false
	for _, hop := range previous {
		if hop == nil || hop.URL == nil {
			continue
		}
		if strings.EqualFold(hop.URL.Scheme, "https") {
			sawTLS = true
			continue
		}
		if sawTLS && strings.EqualFold(hop.URL.Scheme, "http") {
			return true
		}
	}
	return sawTLS && next != nil && strings.EqualFold(next.Scheme, "http")
}

// credentialHeaderNames are the header names that carry a credential whatever
// the target is.
var credentialHeaderNames = map[string]struct{}{
	"authorization":        {},
	"proxy-authorization":  {},
	"cookie":               {},
	"cookie2":              {},
	"x-api-key":            {},
	"api-key":              {},
	"apikey":               {},
	"x-auth-token":         {},
	"x-access-token":       {},
	"private-token":        {},
	"x-gitlab-token":       {},
	"x-amz-security-token": {},
	"x-goog-api-key":       {},
	"x-session-token":      {},
	"x-csrf-token":         {},
	"x-xsrf-token":         {},
}

// credentialHeaderNameMarkers are the parts of a header name that make it a
// credential even when the exact name is not listed above. A header wrongly
// dropped from a hop in clear costs a request; a credential wrongly sent costs
// the credential.
var credentialHeaderNameMarkers = []string{
	"token", "secret", "password", "passwd", "credential", "session",
	"api-key", "apikey", "auth", "cookie",
}

// isCredentialHeaderName reports whether a header name carries a credential.
func isCredentialHeaderName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	if _, ok := credentialHeaderNames[name]; ok {
		return true
	}
	for _, marker := range credentialHeaderNameMarkers {
		if strings.Contains(name, marker) {
			return true
		}
	}
	// X-Api-Key, X-Client-Key and the like.
	return strings.HasSuffix(name, "key")
}

func (h *HTTPX) SetCustomHeaders(r *retryablehttp.Request, headers map[string][]string) {
	// Coalesce values by canonical header key first. net/http canonicalizes keys
	// on Del/Add, so case-variant duplicates (e.g. "X-Test" and "x-test") would
	// otherwise have the second key's Del wipe the values added for the first.
	normalized := make(map[string][]string, len(headers))
	for name, values := range headers {
		canonical := textproto.CanonicalMIMEHeaderKey(name)
		normalized[canonical] = append(normalized[canonical], values...)
	}

	for name, values := range normalized {
		r.Header.Del(name)
		for _, value := range values {
			switch strings.ToLower(name) {
			case "host":
				r.Host = value
				if h.Options.Unsafe {
					r.Header.Add("Host", value)
				}
			case "cookie":
				// cookies are set in the default branch, and reset during the follow redirect flow
				fallthrough
			default:
				r.Header.Add(name, value)
			}
		}
	}
	if h.Options.RandomAgent {
		userAgent := useragent.PickRandom()
		r.Header.Set("User-Agent", userAgent.Raw) //nolint
	}
	if h.Options.AutoReferer && r.Header.Get("Referer") == "" {
		r.Header.Set("Referer", r.String())
	}
}

// setCustomCookies adds the -H cookies to a redirect hop. On a same-host hop
// net/http has already copied them, so cookies the request has are skipped.
func (httpx *HTTPX) setCustomCookies(req *http.Request) {
	if !httpx.Options.hasCustomCookies() || hasNoCustomCookies(req) {
		return
	}
	present := make(map[string]struct{})
	for _, cookie := range req.Cookies() {
		present[cookie.Name] = struct{}{}
	}
	for _, cookie := range httpx.Options.customCookies {
		if _, ok := present[cookie.Name]; ok {
			continue
		}
		req.AddCookie(cookie)
	}
}

func isSameHostOrSubdomain(child, parent string) bool {
	child = strings.ToLower(strings.TrimSpace(child))
	parent = strings.ToLower(strings.TrimSpace(parent))
	if child == "" || parent == "" {
		return false
	}
	if child == parent {
		return true
	}
	return strings.HasSuffix(child, "."+parent)
}

func (httpx *HTTPX) Sanitize(respStr string, trimLine, normalizeSpaces bool) string {
	respStr = httpx.htmlPolicy.Sanitize(respStr)
	if trimLine {
		respStr = strings.ReplaceAll(respStr, "\n", " ")
	}
	if normalizeSpaces {
		respStr = httputilz.NormalizeSpaces(respStr)
	}
	return respStr
}

type readCloser struct {
	io.Reader
	io.Closer
}

func (r *readCloser) Close() error {
	if r.Closer == nil {
		return nil
	}
	err := r.Closer.Close()
	r.Closer = nil
	return err
}
