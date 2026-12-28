package runner

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/launcher/flags"
	"github.com/projectdiscovery/rod/lib/proto"
	rodutils "github.com/projectdiscovery/rod/lib/utils"
	"github.com/projectdiscovery/utils/chromeshell"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	osutils "github.com/projectdiscovery/utils/os"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

type NetworkRequest struct {
	RequestID  string
	URL        string
	Method     string
	StatusCode int
	ErrorType  string
}

// MustDisableSandbox determines if the current os and user needs sandbox mode disabled
func MustDisableSandbox() bool {
	// linux with root user needs "--no-sandbox" option
	// https://github.com/chromium/chromium/blob/c4d3c31083a2e1481253ff2d24298a1dfe19c754/chrome/test/chromedriver/client/chromedriver.py#L209
	return osutils.IsLinux() && os.Geteuid() == 0
}

// maxHeadlessNetworkRequests bounds the requests a page can make the scanner
// keep. A page decides how many requests it sends, so the list has to be capped;
// the number it made is still reported, so the cap is visible.
// It is a variable so a test can lower it instead of making a page send a
// thousand requests.
var maxHeadlessNetworkRequests = 1000

// pageRequests collects the requests of one page up to a limit. Every request is
// counted, and only the first limit of them are kept, so neither the in-flight
// map nor the returned list can be grown without bound by the page.
type pageRequests struct {
	mu       sync.Mutex
	limit    int
	total    int
	dropped  int
	pending  map[proto.NetworkRequestID]*NetworkRequest
	finished []NetworkRequest
}

func newPageRequests(limit int) *pageRequests {
	return &pageRequests{
		limit:   limit,
		pending: make(map[proto.NetworkRequestID]*NetworkRequest),
	}
}

// start records an outbound request. Past the limit the request is counted and
// dropped, so a page cannot grow the map it is tracked in.
func (p *pageRequests) start(id proto.NetworkRequestID, req NetworkRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total++
	// A redirect reuses the request ID of the request it follows, so an update
	// for an ID already tracked has to go through even at the limit: the entry
	// is replaced, not added.
	if p.limit > 0 && len(p.pending) >= p.limit {
		if _, tracked := p.pending[id]; !tracked {
			// Counted as dropped, not as kept: the warning in the runner is
			// about what the cap took away, not about the page's traffic.
			p.dropped++
			return
		}
	}
	p.pending[id] = &req
}

// respond records the status of a response for a request that is tracked.
func (p *pageRequests) respond(id proto.NetworkRequestID, status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if req, ok := p.pending[id]; ok {
		req.StatusCode = status
	}
}

// finish moves a finished request to the kept list.
func (p *pageRequests) finish(id proto.NetworkRequestID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.pending[id]
	if !ok {
		return
	}
	delete(p.pending, id)
	if req.StatusCode > 0 {
		req.ErrorType = ""
	}
	p.keep(*req)
}

// fail moves a failed request to the kept list with the reason it failed.
func (p *pageRequests) fail(id proto.NetworkRequestID, errorType string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.pending[id]
	if !ok {
		return
	}
	delete(p.pending, id)
	req.StatusCode = 0
	req.ErrorType = errorType
	p.keep(*req)
}

func (p *pageRequests) keep(req NetworkRequest) {
	if p.limit > 0 && len(p.finished) >= p.limit {
		p.dropped++
		return
	}
	p.finished = append(p.finished, req)
}

// snapshot returns the kept requests, how many the page made in total, and how
// many the cap dropped.
func (p *pageRequests) snapshot() ([]NetworkRequest, int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]NetworkRequest, len(p.finished))
	copy(out, p.finished)
	return out, p.total, p.dropped
}

// bodyLimited returns the serialized document cut at limit bytes. The cut
// happens in the page, so a document larger than the limit never crosses the
// CDP boundary: the scanner only ever holds what it asked for. A limit of zero
// or less reads the whole document, as before.
func bodyLimited(page *rod.Page, limit int) (string, error) {
	if limit <= 0 {
		return page.HTML()
	}
	// The cut runs in an isolated world, so the scripts of the page cannot
	// replace the built-ins it uses: a page that overrides String.prototype.slice
	// would otherwise hand back the whole document.
	expression := `(() => {
		const root = document.documentElement;
		if (!root) { return ""; }
		const html = root.outerHTML || "";
		return html.length > ` + strconv.Itoa(limit) + ` ? html.slice(0, ` + strconv.Itoa(limit) + `) : html;
	})()`
	// A document that is replaced between creating the world and evaluating in
	// it invalidates the context. The world is recreated until the page's context
	// ends, and the cut never falls back to the page's own realm, where it can be
	// undone.
	var res *proto.RuntimeEvaluateResult
	backoff := 5 * time.Millisecond
	for {
		world, err := proto.PageCreateIsolatedWorld{
			FrameID:   page.FrameID,
			WorldName: "httpx-body",
		}.Call(page)
		if err != nil {
			return "", err
		}
		res, err = proto.RuntimeEvaluate{
			Expression:    expression,
			ContextID:     world.ExecutionContextID,
			ReturnByValue: true,
		}.Call(page)
		if err == nil {
			break
		}
		// A document that replaced the world, or a navigation that destroyed it
		// while the evaluation was in flight, is worth another try for as long as
		// the page is alive; any other failure is reported as it came.
		if !errors.Is(err, cdp.ErrCtxNotFound) && !errors.Is(err, cdp.ErrCtxDestroyed) {
			return "", err
		}
		select {
		case <-page.GetContext().Done():
			return "", err
		case <-time.After(backoff):
		}
		if backoff < 200*time.Millisecond {
			backoff *= 2
		}
	}
	if res.ExceptionDetails != nil {
		return "", fmt.Errorf("reading the document: %s", res.ExceptionDetails.Text)
	}
	// the page cut counts UTF-16 units, so a document of multibyte runes can
	// still come back above the byte limit
	return limitBytes(res.Result.Value.Str(), limit), nil
}

// limitBytes cuts s to at most limit bytes without splitting a rune.
func limitBytes(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

type Browser struct {
	tempDir string
	engine  *rod.Browser
	proxy   string
	// policy and dialer restrict every request the browser makes
	policy *networkpolicy.NetworkPolicy
	dialer *fastdialer.Dialer
}

// preferSystemBrowser reports whether screenshots must launch an installed
// browser instead of the Chromium build go-rod downloads.
func preferSystemBrowser(useLocal bool) bool {
	return useLocal || hostUsesMusl()
}

// hostUsesMusl reports whether this machine's own libc is musl.
// Release binaries are built with CGO_ENABLED=0, so the executable has no
// libc to inspect. /bin/sh does: Alpine's shell is musl, and Debian's shell
// stays glibc even when the musl package has installed an ld-musl loader.
// A static shell falls back to the loaders, and a glibc loader wins so that
// side-installed musl does not hide go-rod's browser.
func hostUsesMusl() bool {
	return muslHost("/")
}

func muslHost(root string) bool {
	if musl, err := fileutil.UseMusl(filepath.Join(root, "bin/sh")); err == nil && musl {
		return true
	}
	if pathGlobExists(root, glibcLoaderPatterns) {
		return false
	}
	return pathGlobExists(root, muslLoaderPatterns)
}

var glibcLoaderPatterns = []string{
	"lib/ld-linux*.so*",
	"lib64/ld-linux*.so*",
	"usr/lib/ld-linux*.so*",
	"usr/lib64/ld-linux*.so*",
}

var muslLoaderPatterns = []string{
	"lib/ld-musl-*.so*",
	"lib/libc.musl-*.so*",
	"lib64/ld-musl-*.so*",
	"usr/lib/ld-musl-*.so*",
}

func pathGlobExists(root string, patterns []string) bool {
	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(root, pattern))
		if err == nil && len(matches) > 0 {
			return true
		}
	}
	return false
}

func NewBrowser(proxy string, useLocal bool, optionalArgs map[string]string) (*Browser, error) {
	return newBrowser(proxy, proxy, useLocal, optionalArgs)
}

// newBrowser is NewBrowser with a separate proxy for the chrome-headless-shell
// download. An empty downloadProxy uses the environment proxy.
func newBrowser(proxy, downloadProxy string, useLocal bool, optionalArgs map[string]string) (*Browser, error) {
	dataStore, err := os.MkdirTemp("", "nuclei-*")
	if err != nil {
		return nil, errors.Wrap(err, "could not create temporary directory")
	}

	chromeLauncher := launcher.New().
		Leakless(true).
		Set("disable-gpu", "true").
		Set("ignore-certificate-errors", "true").
		Set("ignore-certificate-errors", "1").
		Set("disable-crash-reporter", "true").
		Set("disable-notifications", "true").
		Set("hide-scrollbars", "true").
		Set("window-size", fmt.Sprintf("%d,%d", 1080, 1920)).
		Set("mute-audio", "true").
		Set("incognito", "true").
		// Performance: keep background/occluded tabs running at full speed so
		// many concurrent screenshot pages don't get render-throttled.
		Set("disable-background-timer-throttling", "true").
		Set("disable-backgrounding-occluded-windows", "true").
		Set("disable-renderer-backgrounding", "true").
		Set("disable-hang-monitor", "true").
		// Performance: strip background chrome services we never use.
		Set("disable-background-networking", "true").
		Set("disable-client-side-phishing-detection", "true").
		Set("disable-component-update", "true").
		Set("disable-default-apps", "true").
		Set("disable-domain-reliability", "true").
		Set("disable-extensions", "true").
		Set("disable-sync", "true").
		Set("no-first-run", "true").
		Set("no-default-browser-check", "true").
		Set("metrics-recording-only", "true").
		Set("safebrowsing-disable-auto-update", "true").
		// site-per-process stays enabled: screenshots render untrusted pages, so
		// Chromium's cross-origin renderer isolation is worth the extra processes.
		Set("disable-features", "Translate,BackForwardCache,AcceptCHFrame,MediaRouter,OptimizationHints").
		Delete("use-mock-keychain").
		// rod disables IPC flooding protection by default; keep it on because
		// untrusted pages share one browser process and must not starve each other.
		Delete("disable-ipc-flooding-protection").
		Headless(true).
		UserDataDir(dataStore)

	if MustDisableSandbox() {
		chromeLauncher = chromeLauncher.NoSandbox(true)
	}

	// go-rod downloads a glibc Chromium, which cannot run on a musl host.
	usingChromeShell := false
	if preferSystemBrowser(useLocal) {
		if chromePath, hasChrome := launcher.LookPath(); hasChrome {
			chromeLauncher.Bin(chromePath)
		} else {
			return nil, errors.New("the chrome browser is not installed")
		}
	} else if chromeshell.Supported() {
		// Prefer chrome-headless-shell on linux/amd64: smaller download and
		// faster headless screenshots than full Chromium snapshots.
		if shellPath, err := ensureChromeShell(downloadProxy); err == nil {
			chromeLauncher.Bin(shellPath)
			usingChromeShell = true
		} else {
			gologger.Warning().Msgf("Could not prepare chrome-headless-shell, using the default browser: %s\n", err)
		}
	}

	if proxy == "" {
		for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
			if v := os.Getenv(k); v != "" {
				proxy = v
				break
			}
		}
	}
	if proxy != "" {
		chromeLauncher = chromeLauncher.Proxy(proxy)
	}

	for k, v := range optionalArgs {
		chromeLauncher.Set(flags.Flag(k), v)
	}

	launcherURL, err := chromeLauncher.Launch()
	if err != nil && usingChromeShell {
		// A damaged cached shell must not disable screenshots: retry once with
		// the rod default browser and the same flags.
		gologger.Warning().Msgf("Could not launch chrome-headless-shell, using the default browser: %s\n", err)
		chromeLauncher = defaultBrowserLauncher(chromeLauncher)
		launcherURL, err = chromeLauncher.Launch()
	}
	if err != nil {
		return nil, err
	}

	browser := rod.New().ControlURL(launcherURL)
	if browserErr := browser.Connect(); browserErr != nil {
		return nil, browserErr
	}

	engine := &Browser{
		tempDir: dataStore,
		engine:  browser,
		proxy:   proxy,
	}
	return engine, nil
}

// SetNetworkPolicy makes the browser check every request, redirects and
// sub-resources included, against np. Host names are resolved with dialer.
func (b *Browser) SetNetworkPolicy(np *networkpolicy.NetworkPolicy, dialer *fastdialer.Dialer) {
	b.policy = np
	b.dialer = dialer
}

func (b *Browser) ScreenshotWithBody(url string, timeout time.Duration, idle time.Duration, headers []string, fullPage bool, jsCodes []string, bodyLimit int) ([]byte, string, []NetworkRequest, int, int, error) {
	page, router, requests, err := b.setupPageAndNavigate(url, timeout, idle, headers, jsCodes)
	if router != nil {
		defer func() { _ = router.Stop() }()
	}
	if page != nil {
		defer b.closePage(page)
	}
	// The total is read after the capture, so a request the page starts while
	// the screenshot or the body is taken is counted too.
	snapshot := func() ([]NetworkRequest, int, int) {
		if requests == nil {
			return nil, 0, 0
		}
		return requests.snapshot()
	}
	if err != nil {
		collected, total, dropped := snapshot()
		return nil, "", collected, total, dropped, err
	}

	screenshot, body, err := b.takeScreenshotAndGetBody(page, fullPage, bodyLimit)
	collected, total, dropped := snapshot()
	if err != nil {
		// The screenshot is taken before the body is read, so it is kept even
		// when reading the body failed.
		return screenshot, "", collected, total, dropped, err
	}

	return screenshot, body, collected, total, dropped, nil
}

// NavigateForRuntime loads url the same way a screenshot does, so the network
// policy and header routing apply, and returns the live page. Request routing
// stays active while the returned cleanup closes the page, then cleanup stops
// the router. The cleanup is never nil and is safe to call on every path,
// including after an error, where it does nothing.
func (b *Browser) NavigateForRuntime(url string, timeout, idle time.Duration, headers []string) (*rod.Page, func(), error) {
	page, router, _, err := b.setupPageAndNavigate(url, timeout, idle, headers, nil)
	cleanup := func() {
		if page != nil {
			b.closePage(page)
		}
		if router != nil {
			_ = router.Stop()
		}
	}
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return page, cleanup, nil
}

// setupPageAndNavigate opens a page, performs all adaptive actions including JS injection
func (b *Browser) setupPageAndNavigate(url string, timeout time.Duration, idle time.Duration, headers []string, jsCodes []string) (*rod.Page, *rod.HijackRouter, *pageRequests, error) {
	page, err := b.engine.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, nil, nil, err
	}

	// Enable network
	page.EnableDomain(proto.NetworkEnable{})

	requests := newPageRequests(maxHeadlessNetworkRequests)

	// Track requests from outbound to finished or failed.
	go page.EachEvent(
		// Intercept outbound requests
		func(e *proto.NetworkRequestWillBeSent) {
			if !stringsutil.HasPrefixAnyI(e.Request.URL, "http://", "https://") {
				return
			}
			requests.start(e.RequestID, NetworkRequest{
				RequestID:  string(e.RequestID),
				URL:        e.Request.URL,
				Method:     e.Request.Method,
				StatusCode: -1,
				ErrorType:  "QUIT_BEFORE_RESOURCE_LOADING_END",
			})
		},
		// Intercept inbound responses
		func(e *proto.NetworkResponseReceived) {
			requests.respond(e.RequestID, e.Response.Status)
		},
		// Intercept network end requests
		func(e *proto.NetworkLoadingFinished) {
			requests.finish(e.RequestID)
		},
		// Intercept failed request
		func(e *proto.NetworkLoadingFailed) {
			requests.fail(e.RequestID, getSimpleErrorType(e.ErrorText, string(e.Type), string(e.BlockedReason)))
		},
	)()

	// Handle any popup dialogs
	go page.EachEvent(func(e *proto.PageJavascriptDialogOpening) {
		_ = proto.PageHandleJavaScriptDialog{
			Accept:     true,
			PromptText: "",
		}.Call(page)
	})()

	// Every request goes through the hijack router: it applies the network
	// policy and adds the custom headers only to the probed origin.
	// Page-wide SetExtraHeaders would send them to every origin.
	router, err := b.hijackRequests(page, url, parseHeaders(headers))
	if err != nil {
		return page, nil, requests, err
	}

	page = page.Timeout(timeout)
	// The readiness waits stop early enough to leave time for the capture,
	// so a request that never ends delays the screenshot but does not fail it.
	readyCtx, cancelReady := context.WithTimeout(page.GetContext(), timeout-timeout/4)
	defer cancelReady()
	var waitReqIdle func(context.Context)
	if idle > 0 {
		// Register before Navigate so the first SPA XHRs are tracked by the
		// request-idle waiter. Zero/negative idle skips this (the idle waiter
		// and WaitDOMStable reject non-positive durations).
		waitReqIdle = waitRequestIdle(page, idle)
	}

	if err := page.Navigate(url); err != nil {
		return page, router, requests, err
	}

	if len(jsCodes) > 0 {
		_, err := b.ExecuteJavascriptCodesWithPage(page, jsCodes)
		if err != nil {
			return page, router, requests, err
		}
	}

	b.waitPageReady(page.Context(readyCtx), idle, waitReqIdle)

	return page, router, requests, nil
}

// hijackRequests intercepts the page requests. WebSocket connections are not
// visible to the Fetch domain, so they are blocked when a policy is set.
func (b *Browser) hijackRequests(page *rod.Page, targetURL string, headers map[string]string) (*rod.HijackRouter, error) {
	if b.policy == nil && len(headers) == 0 {
		return nil, nil
	}
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	if b.policy != nil {
		if err := (proto.NetworkSetBlockedURLs{Urls: []string{"ws://*", "wss://*"}}).Call(page); err != nil {
			return nil, err
		}
	}
	router := page.HijackRequests()
	if err := router.Add("*", "", func(h *rod.Hijack) {
		reqURL := h.Request.URL()
		if !b.allowRequest(reqURL) {
			h.Response.Fail(proto.NetworkErrorReasonBlockedByClient)
			return
		}
		continueRequest := &proto.FetchContinueRequest{}
		if len(headers) > 0 && sameOrigin(target, reqURL) {
			continueRequest.Headers = mergeRequestHeaders(h.Request.Headers(), headers)
		}
		h.ContinueRequest(continueRequest)
	}); err != nil {
		return nil, err
	}
	go router.Run()
	return router, nil
}

// allowRequest reports whether the browser may send a request to u. Only
// http and https are allowed. With a network policy, the host, the port and
// every resolved address must pass it, as for the http client.
func (b *Browser) allowRequest(u *url.URL) bool {
	if u == nil || !stringsutil.EqualFoldAny(u.Scheme, "http", "https") {
		return false
	}
	if b.policy == nil {
		return true
	}
	hostname := u.Hostname()
	port, err := strconv.Atoi(effectivePort(u))
	if err != nil || !b.policy.Validate(hostname) || !b.policy.ValidatePort(port) {
		return false
	}
	if iputil.IsIP(hostname) {
		return true
	}
	// Chrome maps localhost names to loopback itself and connects to them
	// directly, also with a proxy, so check the loopback addresses.
	if isLocalhostName(hostname) {
		return b.policy.ValidateAddress("127.0.0.1") && b.policy.ValidateAddress("::1")
	}
	// with a proxy, the proxy resolves the name and the http client does
	// not check the target address either. Chrome on Windows sends
	// "loopback" directly, so that name is still resolved here.
	if b.proxy != "" && !isLoopbackBypassName(hostname) {
		return true
	}
	if b.dialer == nil {
		return false
	}
	dnsData, err := b.dialer.GetDNSData(hostname)
	if err != nil || dnsData == nil || len(dnsData.A)+len(dnsData.AAAA) == 0 {
		return false
	}
	for _, ip := range append(append([]string{}, dnsData.A...), dnsData.AAAA...) {
		if !b.policy.ValidateAddress(ip) {
			return false
		}
	}
	return true
}

// parseHeaders turns "Name: value" items into a map.
func parseHeaders(headers []string) map[string]string {
	parsed := make(map[string]string, len(headers))
	for _, header := range headers {
		headerParts := strings.SplitN(header, ":", 2)
		if len(headerParts) != 2 {
			continue
		}
		parsed[strings.TrimSpace(headerParts[0])] = strings.TrimSpace(headerParts[1])
	}
	return parsed
}

// sameOrigin compares scheme, hostname and effective port.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

// isLocalhostName reports names that Chrome maps to loopback itself and
// connects to directly, without DNS and without the proxy.
func isLocalhostName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// isLoopbackBypassName reports "loopback", a name that Chrome on Windows
// resolves normally but connects to without the proxy.
func isLoopbackBypassName(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), "loopback")
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// mergeRequestHeaders overlays extra on the request headers. Continuing a
// Fetch request with Headers replaces the whole set.
func mergeRequestHeaders(existing proto.NetworkHeaders, extra map[string]string) []*proto.FetchHeaderEntry {
	out := make([]*proto.FetchHeaderEntry, 0, len(existing)+len(extra))
	seen := make(map[string]struct{}, len(extra))
	for name, value := range extra {
		out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value})
		seen[strings.ToLower(name)] = struct{}{}
	}
	for name, value := range existing {
		if _, ok := seen[strings.ToLower(name)]; ok {
			continue
		}
		out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value.Str()})
	}
	return out
}

// waitPageReady blocks until the page is visually settled so we don't capture a
// half-rendered SPA. It gates on three independent signals, each bounded by the
// page timeout:
//   - window.onload
//   - network request-idle (a quiet network window)
//   - DOM stability (the rendered tree stops mutating)
//
// SPAs paint late: the network can briefly go quiet before hydration starts, so
// request-idle alone can fire on the boot screen. Requiring DOM stability on top
// closes that gap. DOM stability is re-checked after the network settles so the
// first snapshot is taken post-hydration rather than on the boot screen.
func (b *Browser) waitPageReady(page *rod.Page, idle time.Duration, waitReqIdle func(context.Context)) {
	_ = page.WaitLoad()
	if idle <= 0 || waitReqIdle == nil {
		return
	}
	waitReqIdle(page.GetContext())
	_ = page.WaitDOMStable(idle, 0)
}

// idleIgnoredTypes are the request types that do not delay the screenshot,
// the same as the defaults of rod's WaitRequestIdle.
var idleIgnoredTypes = []proto.NetworkResourceType{
	proto.NetworkResourceTypeWebSocket,
	proto.NetworkResourceTypeEventSource,
	proto.NetworkResourceTypeMedia,
	proto.NetworkResourceTypeImage,
	proto.NetworkResourceTypeFont,
}

// waitRequestIdle starts tracking the page requests and returns a function
// that blocks until no tracked request was pending for d, or until its
// context ends. It is rod's WaitRequestIdle without the requests that have
// no loader: Chrome reports the main script request of a dedicated worker
// on the page session with an empty loader id, but reports its end on the
// worker target, which is not attached. rod would wait for that request
// until the page timeout.
func waitRequestIdle(page *rod.Page, d time.Duration) func(context.Context) {
	page, cancel := page.WithCancel()
	pending := map[proto.NetworkRequestID]struct{}{}
	idle := rodutils.NewIdleCounter(d)
	done := func(id proto.NetworkRequestID) {
		if _, ok := pending[id]; ok {
			delete(pending, id)
			idle.Done()
		}
	}
	wait := page.EachEvent(func(e *proto.NetworkRequestWillBeSent) {
		if e.LoaderID == "" || slices.Contains(idleIgnoredTypes, e.Type) {
			return
		}
		// a redirect sends the same request id again
		if _, ok := pending[e.RequestID]; !ok {
			pending[e.RequestID] = struct{}{}
			idle.Add()
		}
	}, func(e *proto.NetworkLoadingFinished) {
		done(e.RequestID)
	}, func(e *proto.NetworkLoadingFailed) {
		done(e.RequestID)
	})
	return func(ctx context.Context) {
		go func() {
			idle.Wait(ctx)
			cancel()
		}()
		wait()
	}
}

// defaultBrowserLauncher returns a new launcher with the flags of configured,
// minus the browser binary, so rod launches its default browser. A launcher can
// only be launched once.
func defaultBrowserLauncher(configured *launcher.Launcher) *launcher.Launcher {
	fallback := launcher.New()
	fallback.Flags = maps.Clone(configured.Flags)
	fallback.Delete(flags.Bin)
	return fallback
}

// ensureChromeShell fetches the browser under a deadline. The context has to
// reach the download itself: racing a plain Ensure against a timer would only
// abandon the wait, leaving the transfer running and the shared download lock
// held, so the next caller would block behind it.
func ensureChromeShell(proxy string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), chromeshell.DefaultDownloadTimeout)
	defer cancel()
	return chromeshell.EnsureWithOptions(ctx, chromeshell.Options{Proxy: proxy})
}

// takeScreenshotAndGetBody performs the screenshot actions
func (b *Browser) takeScreenshotAndGetBody(page *rod.Page, fullPage bool, bodyLimit int) ([]byte, string, error) {
	_ = page.WaitRepaint()

	screenshot, err := page.Screenshot(fullPage, &proto.PageCaptureScreenshot{
		OptimizeForSpeed: true,
	})
	if err != nil {
		return nil, "", err
	}

	body, err := bodyLimited(page, bodyLimit)
	if err != nil {
		return screenshot, "", err
	}

	return screenshot, body, nil
}

// closePage closes the page and performs cleanup
func (b *Browser) closePage(page *rod.Page) {
	_ = page.Context(context.WithoutCancel(page.GetContext())).Close()
}

func (b *Browser) Close() {
	_ = b.engine.Close()
	_ = os.RemoveAll(b.tempDir)
}
func getSimpleErrorType(errorText, errorType, blockedReason string) string {
	switch blockedReason {
	case "csp":
		return "CSP_BLOCKED"
	case "mixed-content":
		return "MIXED_CONTENT"
	case "origin":
		return "CORS_BLOCKED"
	case "subresource-filter":
		return "AD_BLOCKED"
	}
	switch {
	case strings.Contains(errorText, "net::ERR_NAME_NOT_RESOLVED"):
		return "DNS_ERROR"
	case strings.Contains(errorText, "net::ERR_CONNECTION_REFUSED"):
		return "CONNECTION_REFUSED"
	case strings.Contains(errorText, "net::ERR_CONNECTION_TIMED_OUT"):
		return "TIMEOUT"
	case strings.Contains(errorText, "net::ERR_CERT_"):
		return "SSL_ERROR"
	case strings.Contains(errorText, "net::ERR_BLOCKED_BY_CLIENT"):
		return "CLIENT_BLOCKED"
	case strings.Contains(errorText, "net::ERR_EMPTY_RESPONSE"):
		return "EMPTY_RESPONSE"
	}
	switch errorType {
	case "Failed":
		return "NETWORK_FAILED"
	case "Aborted":
		return "ABORTED"
	case "TimedOut":
		return "TIMEOUT"
	case "AccessDenied":
		return "ACCESS_DENIED"
	case "ConnectionClosed":
		return "CONNECTION_CLOSED"
	case "ConnectionReset":
		return "CONNECTION_RESET"
	case "ConnectionRefused":
		return "CONNECTION_REFUSED"
	case "NameNotResolved":
		return "DNS_ERROR"
	case "BlockedByClient":
		return "CLIENT_BLOCKED"
	}
	// Fallback
	if errorText != "" {
		return "OTHER_ERROR"
	}
	return "UNKNOWN"
}

func (b *Browser) ExecuteJavascriptCodesWithPage(page *rod.Page, jsc []string) ([]*proto.RuntimeRemoteObject, error) {
	outputs := make([]*proto.RuntimeRemoteObject, 0, len(jsc))
	for _, js := range jsc {
		if js == "" {
			continue
		}
		output, err := page.Eval(js)
		if err != nil {
			return nil, err
		}
		outputs = append(outputs, output)
	}
	return outputs, nil
}
