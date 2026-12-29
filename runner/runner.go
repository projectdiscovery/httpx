package runner

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html/template"
	"image"
	"io"
	"iter"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/exp/maps"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"

	"github.com/PuerkitoBio/goquery"
	"github.com/corona10/goimagehash"
	"github.com/happyhackingspace/dit"
	"github.com/mfonda/simhash"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/httpx/common/authprovider"
	"github.com/projectdiscovery/httpx/common/authprovider/authx"
	"github.com/projectdiscovery/httpx/common/customextract"
	"github.com/projectdiscovery/httpx/common/hashes/jarm"
	"github.com/projectdiscovery/httpx/common/inputformats"
	"github.com/projectdiscovery/httpx/static"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/networkpolicy"
	osutil "github.com/projectdiscovery/utils/os"

	"github.com/logrusorgru/aurora"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gcache"

	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/goconfig"
	"github.com/projectdiscovery/httpx/common/hashes"
	"github.com/projectdiscovery/retryablehttp-go"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"

	"github.com/projectdiscovery/ratelimit"

	// automatic fd max increase if running as root
	_ "github.com/projectdiscovery/fdmax/autofdmax"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/hmap/store/hybrid"
	customport "github.com/projectdiscovery/httpx/common/customports"
	fileutilz "github.com/projectdiscovery/httpx/common/fileutil"
	"github.com/projectdiscovery/httpx/common/httputilz"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/httpx/common/stringz"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/rawhttp"
	converstionutil "github.com/projectdiscovery/utils/conversion"
	errkit "github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	pdhttputil "github.com/projectdiscovery/utils/http"
	iputil "github.com/projectdiscovery/utils/ip"
	syncutil "github.com/projectdiscovery/utils/sync"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

// Runner is a client for running the enumeration process.
type Runner struct {
	seenMux sync.Mutex
	// hostErrorsMux guards the read-modify-write of the counts of HostErrorsCache
	hostErrorsMux   sync.Mutex
	options         *Options
	hp              *httpx.HTTPX
	wappalyzer      *wappalyzer.Wappalyze
	cpeDetector     *CPEDetector
	wpDetector      *WordPressDetector
	scanopts        ScanOptions
	hm              *hybrid.HybridMap
	excludeCdn      bool
	stats           clistats.StatisticsClient
	ratelimiter     *ratelimit.Limiter
	HostErrorsCache gcache.Cache[string, int]
	browser         *Browser
	ditClassifier   *dit.Classifier
	pHashClusters   []pHashCluster
	simHashes       gcache.Cache[uint64, []string]
	httpApiEndpoint *Server
	authProvider    authprovider.AuthProvider
	// storeNamer remembers the next free suffix per stored response path, so a
	// repeated response for one URL does not reopen every name already taken.
	storeNamer         storedResponseNamer
	interruptCh        chan struct{}
	interruptOnce      sync.Once
	pinnedProxyWarning sync.Once
	outputErrMu        sync.Mutex
	outputErr          error
	inputErrMu         sync.Mutex
	inputErr           error
}

func (r *Runner) HTTPX() *httpx.HTTPX {
	return r.hp
}

// Interrupt signals the runner to stop dispatching new items.
func (r *Runner) Interrupt() {
	r.interruptOnce.Do(func() { close(r.interruptCh) })
}

// IsInterrupted returns true if the runner was interrupted.
func (r *Runner) IsInterrupted() bool {
	select {
	case <-r.interruptCh:
		return true
	default:
		return false
	}
}

// Err returns the first error that kept RunEnumeration from saving results.
func (r *Runner) Err() error {
	r.outputErrMu.Lock()
	defer r.outputErrMu.Unlock()
	return r.outputErr
}

func (r *Runner) setOutputError(err error) {
	gologger.Error().Msgf("%s", err)
	r.outputErrMu.Lock()
	if r.outputErr == nil {
		r.outputErr = err
	}
	r.outputErrMu.Unlock()
	r.Interrupt()
}

// InputErr returns the first error that ended the input before it was read to
// its end. Streamed input is read by a goroutine, so its failures cannot be
// returned by RunEnumeration: they are recorded here for the caller to report.
func (r *Runner) InputErr() error {
	r.inputErrMu.Lock()
	defer r.inputErrMu.Unlock()
	return r.inputErr
}

// setInputError records an error that ended the input early. The targets it
// left unread were never scanned, so the run must not end as a success: the
// error is kept for the caller rather than only logged, which -silent hides.
func (r *Runner) setInputError(err error) {
	gologger.Error().Msgf("%s", err)
	r.inputErrMu.Lock()
	if r.inputErr == nil {
		r.inputErr = err
	}
	r.inputErrMu.Unlock()
}

// picked based on try-fail but it seems to close to one it's used https://www.hackerfactor.com/blog/index.php?/archives/432-Looks-Like-It.html#c1992
const hammingDistanceThreshold = 22

// regex for stripping ANSI codes
var ansiRegex = regexp.MustCompile(`\x1b\[[0-9;]*m`)

type pHashCluster struct {
	BasePHash uint64     `json:"base_phash,omitempty" csv:"base_phash"`
	Hashes    []pHashUrl `json:"hashes,omitempty" csv:"hashes"`
}
type pHashUrl struct {
	PHash uint64 `json:"phash,omitempty" csv:"phash"`
	Url   string `json:"url,omitempty" csv:"url"`
}

// New creates a new client for running enumeration process.
func New(options *Options) (*Runner, error) {
	runner := &Runner{
		options:     options,
		interruptCh: make(chan struct{}),
	}
	var err error
	// Load explicit files before creating resources or clearing output indexes.
	if options.classificationEnabled() && options.PageTypeModel != "" {
		runner.ditClassifier, err = loadPageTypeModel(options.PageTypeModel)
		if err != nil {
			return nil, errors.Wrap(err, "could not initialize page classifier")
		}
	}
	var clientCertificates []tls.Certificate
	// Either path set means mTLS was asked for; library callers skip
	// ValidateOptions, so a lone path must fail here rather than be dropped.
	if options.ClientCertFile != "" || options.ClientKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(options.ClientCertFile, options.ClientKeyFile)
		if err != nil {
			return nil, errors.Wrap(err, "could not load client certificate")
		}
		clientCertificates = []tls.Certificate{cert}
	}
	if options.Wappalyzer != nil {
		runner.wappalyzer = options.Wappalyzer
	} else if techDetectRequired(options) {
		runner.wappalyzer, err = func() (*wappalyzer.Wappalyze, error) {
			if options.CustomFingerprintFile != "" {
				return wappalyzer.NewFromFile(options.CustomFingerprintFile, true, true)
			}
			return wappalyzer.New()
		}()
	}
	if err != nil {
		return nil, errors.Wrap(err, "could not create wappalyzer client")
	}

	if options.CPEDetect || options.JSONOutput || options.CSVOutput || options.MarkDownOutput {
		runner.cpeDetector, err = NewCPEDetector()
		if err != nil {
			gologger.Warning().Msgf("Could not create CPE detector: %s", err)
		}
	}

	if options.WordPress || options.JSONOutput || options.CSVOutput || options.MarkDownOutput {
		runner.wpDetector, err = NewWordPressDetector()
		if err != nil {
			gologger.Warning().Msgf("Could not create WordPress detector: %s", err)
		}
	}

	if options.StoreResponseDir != "" {
		// Don't remove index files if resuming or skip-dedupe is enabled (we want to append, not truncate)
		if !options.ShouldLoadResume() && !options.SkipDedupe {
			_ = os.RemoveAll(filepath.Join(options.StoreResponseDir, "response", "index.txt"))
			_ = os.RemoveAll(filepath.Join(options.StoreResponseDir, "screenshot", "index_screenshot.txt"))
		}
	}

	httpxOptions := httpx.DefaultOptions
	httpxOptions.Trace = options.Trace
	// A followed redirect is a request too, so it takes a rate-limit slot like
	// the probe that led to it. The limiter is built further down, so read it
	// when the redirect happens.
	httpxOptions.OnRedirect = func(ctx context.Context) error {
		if runner.ratelimiter == nil {
			return nil
		}
		return runner.ratelimiter.TakeContext(ctx)
	}

	var np *networkpolicy.NetworkPolicy
	if options.Networkpolicy != nil {
		np = options.Networkpolicy
	} else {
		np, err = runner.createNetworkpolicyInstance(options)
	}
	if err != nil {
		return nil, err
	}
	httpxOptions.NetworkPolicy = np
	// The HTTP/2 probe's client follows redirects of its own and waits for a
	// rate-limit slot on each, so it needs the same per-hop headroom the main
	// client gets from ClientTimeout.
	httpxOptions.RedirectHeadroom = rateLimitInterval(options)
	httpxOptions.CDNCheckClient = options.CDNCheckClient

	// Enables automatically tlsgrab if tlsprobe is requested
	httpxOptions.TLSGrab = options.TLSGrab || options.TLSProbe
	httpxOptions.Timeout = time.Duration(options.Timeout) * time.Second
	// A redirect takes its slot inside the request, and the client's total
	// timeout covers every hop of the chain, so it also has to cover the queueing
	// of all the hops the client may follow. Without the headroom a slow limiter
	// spends the destination's timeout on the wait. Only the client deadline
	// grows: the plain timeout is what the pipeline probe and the unsafe client
	// use, and neither follows redirects. A zero timeout means no timeout and
	// keeps no headroom.
	if httpxOptions.Timeout > 0 {
		if headroom := rateLimitRedirectHeadroom(options); headroom > 0 {
			httpxOptions.ClientTimeout = httpxOptions.Timeout + headroom
		}
	}
	httpxOptions.RetryMax = options.Retries
	httpxOptions.FollowRedirects = options.FollowRedirects
	httpxOptions.FollowHostRedirects = options.FollowHostRedirects
	httpxOptions.RespectHSTS = options.RespectHSTS
	// Options built in code leave this at 0; keep the client default then.
	if options.MaxRedirects > 0 {
		httpxOptions.MaxRedirects = options.MaxRedirects
	}
	if options.HTTPProxy != "" {
		options.Proxy = options.HTTPProxy
	} else if options.SocksProxy != "" {
		options.Proxy = options.SocksProxy
	}
	httpxOptions.Proxy = options.Proxy
	// a proxy resolves the host itself, so it cannot reach each ip of a host
	if options.ProbeAllIPS && options.Proxy != "" {
		return nil, errors.New("-pa/-probe-all-ips cannot be used with -proxy, which resolves the host itself")
	}
	httpxOptions.Unsafe = options.Unsafe
	httpxOptions.UnsafeURI = options.RequestURI
	httpxOptions.CdnCheck = options.OutputCDN
	httpxOptions.ExcludeCdn = runner.excludeCdn
	httpxOptions.ExtractFqdn = options.ExtractFqdn
	// -csp-probe probes the domains of the CSP, so it needs them extracted
	httpxOptions.ExtractCSP = options.CSPProbe
	httpxOptions.ZTLS = options.ZTLS
	httpxOptions.MaxResponseBodySizeToSave = int64(options.MaxResponseBodySizeToSave)
	httpxOptions.MaxResponseBodySizeToRead = int64(options.MaxResponseBodySizeToRead)
	// adjust response size saved according to the max one read by the server
	if httpxOptions.MaxResponseBodySizeToSave > httpxOptions.MaxResponseBodySizeToRead {
		httpxOptions.MaxResponseBodySizeToSave = httpxOptions.MaxResponseBodySizeToRead
	}
	httpxOptions.Resolvers = options.Resolvers
	httpxOptions.TlsImpersonate = options.TlsImpersonate
	httpxOptions.Protocol = httpx.Proto(strings.ToLower(options.Protocol))

	var key, value string
	httpxOptions.CustomHeaders = make(map[string][]string)
	for _, customHeader := range options.CustomHeaders {
		tokens := strings.SplitN(customHeader, ":", two)
		// rawhttp skips all checks
		if options.Unsafe {
			httpxOptions.CustomHeaders[customHeader] = []string{""}
			continue
		}

		// Continue normally
		if len(tokens) < two {
			continue
		}
		key = strings.TrimSpace(tokens[0])
		value = strings.TrimSpace(tokens[1])
		httpxOptions.CustomHeaders[key] = append(httpxOptions.CustomHeaders[key], value)
	}
	httpxOptions.SniName = options.SniName
	httpxOptions.ClientCertificates = clientCertificates

	var scanopts ScanOptions

	if options.InputRawRequest != "" {
		var rawRequest []byte
		rawRequest, err = os.ReadFile(options.InputRawRequest)
		if err != nil {
			gologger.Fatal().Msgf("Could not read raw request from path '%s': %s\n", options.InputRawRequest, err)
		}

		rrMethod, rrPath, rrHeaders, rrBody, errParse := httputilz.ParseRequest(string(rawRequest), options.Unsafe)
		if errParse != nil {
			gologger.Fatal().Msgf("Could not parse raw request: %s\n", errParse)
		}
		scanopts.Methods = append(scanopts.Methods, rrMethod)
		scanopts.RequestURI = rrPath
		for name, value := range rrHeaders {
			httpxOptions.CustomHeaders[name] = append(httpxOptions.CustomHeaders[name], value...)
		}
		scanopts.RequestBody = rrBody
		options.rawRequest = string(rawRequest)
		options.RequestBody = rrBody
	}

	if httpx.HasHeader(httpxOptions.CustomHeaders, "User-Agent") {
		httpxOptions.RandomAgent = false
	} else {
		httpxOptions.RandomAgent = options.RandomAgent
	}
	if httpx.HasHeader(httpxOptions.CustomHeaders, "Referer") {
		httpxOptions.AutoReferer = false
	} else {
		httpxOptions.AutoReferer = options.AutoReferer
	}

	if options.SecretFile != "" {
		authProviderOpts := &authprovider.AuthProviderOptions{
			SecretsFiles: []string{options.SecretFile},
		}
		runner.authProvider, err = authprovider.NewAuthProvider(authProviderOpts)
		if err != nil {
			return nil, errors.Wrap(err, "could not create auth provider")
		}
		httpxOptions.AuthProvider = runner.authProvider
	}

	runner.hp, err = httpx.New(&httpxOptions)
	if err != nil {
		gologger.Fatal().Msgf("Could not create httpx instance: %s\n", err)
	}

	// disable automatic host header for rawhttp if manually specified
	// as it can be malformed the best approach is to remove spaces and check for lowercase "host" word
	if options.Unsafe {
		for name := range runner.hp.CustomHeaders {
			nameLower := strings.TrimSpace(strings.ToLower(name))
			if strings.HasPrefix(nameLower, "host") {
				rawhttp.AutomaticHostHeader(false)
			}
		}
	}
	if strings.EqualFold(options.Methods, "all") {
		scanopts.Methods = pdhttputil.AllHTTPMethods()
	} else if options.Methods != "" {
		// if unsafe is specified then converts the methods to uppercase
		if !options.Unsafe {
			options.Methods = strings.ToUpper(options.Methods)
		}
		scanopts.Methods = append(scanopts.Methods, stringz.SplitByCharAndTrimSpace(options.Methods, ",")...)
	}
	if len(scanopts.Methods) == 0 {
		scanopts.Methods = append(scanopts.Methods, http.MethodGet)
	}
	runner.options.protocol = httpx.HTTPorHTTPS
	scanopts.VHost = options.VHost
	scanopts.OutputTitle = options.ExtractTitle
	scanopts.OutputStatusCode = options.StatusCode
	scanopts.OutputLocation = options.Location
	scanopts.OutputContentLength = options.ContentLength
	scanopts.StoreResponse = options.StoreResponse
	scanopts.OmitBody = options.OmitBody
	scanopts.StoreResponseDirectory = options.StoreResponseDir
	scanopts.OutputServerHeader = options.OutputServerHeader
	scanopts.ResponseHeadersInStdout = options.ResponseHeadersInStdout
	scanopts.OutputWithNoColor = options.NoColor
	scanopts.ResponseInStdout = options.ResponseInStdout
	scanopts.Base64ResponseInStdout = options.Base64ResponseInStdout
	scanopts.ChainInStdout = options.ChainInStdout
	scanopts.OutputWebSocket = options.OutputWebSocket
	scanopts.TLSProbe = options.TLSProbe
	scanopts.CSPProbe = options.CSPProbe
	if options.RequestURI != "" {
		scanopts.RequestURI = options.RequestURI
	}
	scanopts.VHostInput = options.VHostInput
	scanopts.OutputContentType = options.OutputContentType
	scanopts.RequestBody = options.RequestBody
	scanopts.Unsafe = options.Unsafe
	scanopts.Pipeline = options.Pipeline
	scanopts.HTTP2Probe = options.HTTP2Probe
	scanopts.OutputMethod = options.OutputMethod
	scanopts.OutputIP = options.OutputIP
	scanopts.OutputCName = options.OutputCName
	scanopts.OutputCDN = options.OutputCDN
	scanopts.OutputResponseTime = options.OutputResponseTime
	scanopts.NoFallback = options.NoFallback
	scanopts.NoFallbackScheme = options.NoFallbackScheme
	scanopts.TechDetect = techDetectRequired(options)
	scanopts.CPEDetect = options.CPEDetect || options.JSONOutput || options.CSVOutput || options.MarkDownOutput
	scanopts.WordPress = options.WordPress || options.JSONOutput || options.CSVOutput || options.MarkDownOutput
	scanopts.StoreChain = options.StoreChain
	scanopts.StoreVisionReconClusters = options.StoreVisionReconClusters
	scanopts.MaxResponseBodySizeToSave = options.MaxResponseBodySizeToSave
	scanopts.MaxResponseBodySizeToRead = options.MaxResponseBodySizeToRead
	scanopts.extractRegexps = make(map[string]*regexp.Regexp)
	if options.Screenshot || options.TechDetectRuntime {
		// The browser download goes through -proxy / -http-proxy too.
		browser, err := newBrowser(options.Proxy, options.Proxy, options.UseInstalledChrome, options.ParseHeadlessOptionalArguments())
		if err != nil {
			return nil, err
		}
		if httpx.NetworkPolicyHasFilters(np) {
			browser.SetNetworkPolicy(np, runner.hp.Dialer)
		}
		runner.browser = browser
	}
	scanopts.Screenshot = options.Screenshot
	scanopts.TechDetectRuntime = options.TechDetectRuntime
	scanopts.NoScreenshotBytes = options.NoScreenshotBytes
	scanopts.NoHeadlessBody = options.NoHeadlessBody
	scanopts.NoScreenshotFullPage = options.NoScreenshotFullPage
	scanopts.UseInstalledChrome = options.UseInstalledChrome
	scanopts.ScreenshotTimeout = options.ScreenshotTimeout
	scanopts.ScreenshotIdle = options.ScreenshotIdle

	if options.OutputExtractRegexs != nil {
		for _, regex := range options.OutputExtractRegexs {
			if compiledRegex, err := regexp.Compile(regex); err != nil {
				return nil, err
			} else {
				scanopts.extractRegexps[regex] = compiledRegex
			}
		}
	}

	if options.OutputExtractPresets != nil {
		for _, regexName := range options.OutputExtractPresets {
			if regex, ok := customextract.ExtractPresets[regexName]; ok {
				scanopts.extractRegexps[regexName] = regex
			} else {
				availablePresets := strings.Join(maps.Keys(customextract.ExtractPresets), ",")
				gologger.Warning().Msgf("Could not find preset: '%s'. Available presets are: %s\n", regexName, availablePresets)
			}
		}
	}

	// output verb if more than one is specified
	if len(scanopts.Methods) > 1 && !options.Silent {
		scanopts.OutputMethod = true
	}

	scanopts.ExcludeCDN = runner.excludeCdn
	scanopts.HostMaxErrors = options.HostMaxErrors
	scanopts.ProbeAllIPS = options.ProbeAllIPS
	// -ffc and -mfc compare against the favicon hash, so they need it computed
	// even when -favicon was not given: without it -mfc matched nothing and the
	// scan printed nothing, and -ffc filtered nothing.
	scanopts.Favicon = options.Favicon || len(options.OutputMatchFavicon) > 0 || len(options.OutputFilterFavicon) > 0
	scanopts.LeaveDefaultPorts = options.LeaveDefaultPorts
	scanopts.OutputLinesCount = options.OutputLinesCount
	scanopts.OutputWordsCount = options.OutputWordsCount
	scanopts.Hashes = options.Hashes
	runner.scanopts = scanopts

	if options.ShowStatistics {
		// a copy, as Start writes the port it falls back to into the options
		statsOptions := clistats.DefaultOptions
		statsOptions.ListenPort = options.metricsPort()
		runner.stats, err = clistats.NewWithOptions(context.Background(), &statsOptions)
		if err != nil {
			return nil, err
		}
		if options.StatsInterval == 0 {
			options.StatsInterval = 5
		}
	}

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, err
	}
	runner.hm = hm

	if options.RateLimitMinute > 0 {
		runner.ratelimiter = ratelimit.New(context.Background(), uint(options.RateLimitMinute), time.Minute)
	} else if options.RateLimit > 0 {
		runner.ratelimiter = ratelimit.New(context.Background(), uint(options.RateLimit), time.Second)
	} else {
		runner.ratelimiter = ratelimit.NewUnlimited(context.Background())
	}

	if options.HostMaxErrors >= 0 {
		gc := gcache.New[string, int](1000).
			ARC().
			Build()
		runner.HostErrorsCache = gc
	}

	runner.simHashes = gcache.New[uint64, []string](1000).ARC().Build()
	if options.classificationEnabled() && runner.ditClassifier == nil {
		ditClassifier, err := dit.New()
		if err != nil {
			return nil, errors.Wrap(err, "could not initialize page classifier")
		}
		runner.ditClassifier = ditClassifier
	}

	// authProvider already initialized above

	if options.HttpApiEndpoint != "" {
		apiServer := NewServer(options.HttpApiEndpoint, options)
		gologger.Info().Msgf("Listening api endpoint on: %s", options.HttpApiEndpoint)
		runner.httpApiEndpoint = apiServer
		go func() {
			if err := apiServer.Start(); err != nil {
				gologger.Error().Msgf("Failed to start API server: %s", err)
			}
		}()
	}

	return runner, nil
}

func (runner *Runner) createNetworkpolicyInstance(options *Options) (*networkpolicy.NetworkPolicy, error) {
	var npOptions networkpolicy.Options
	for _, exclude := range options.Exclude {
		switch {
		case exclude == "cdn":
			//implement cdn check in netoworkpolicy pkg??
			runner.excludeCdn = true
			continue
		case exclude == "private-ips":
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv4Denylist...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv4DenylistRanges...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv6Denylist...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv6DenylistRanges...)
		case iputil.IsCIDR(exclude):
			npOptions.DenyList = append(npOptions.DenyList, exclude)
		case asn.IsASN(exclude):
			// update this to use networkpolicy pkg once https://github.com/projectdiscovery/networkpolicy/pull/55 is merged
			ips := expandASNInputValue(exclude)
			npOptions.DenyList = append(npOptions.DenyList, ips...)
		case iputil.IsPort(exclude):
			port, _ := strconv.Atoi(exclude)
			npOptions.DenyPortList = append(npOptions.DenyPortList, port)
		default:
			npOptions.DenyList = append(npOptions.DenyList, exclude)
		}
	}

	npOptions.AllowList = appendToList(npOptions.AllowList, options.Allow...)
	npOptions.DenyList = appendToList(npOptions.DenyList, options.Deny...)

	np, err := networkpolicy.New(npOptions)
	return np, err
}

func appendToList(list []string, values ...string) []string {
	for _, value := range values {
		switch {
		case asn.IsASN(value):
			ips := expandASNInputValue(value)
			list = append(list, ips...)
		default:
			list = append(list, value)
		}
	}
	return list
}

func expandCIDRInputValue(value string) []string {
	var ips []string
	ipsCh, _ := mapcidr.IPAddressesAsStream(value)
	for ip := range ipsCh {
		ips = append(ips, ip)
	}
	return ips
}

func expandASNInputValue(value string) []string {
	var ips []string
	cidrs, _ := asn.GetCIDRsForASNNum(value)
	for _, cidr := range cidrs {
		ips = append(ips, expandCIDRInputValue(cidr.String())...)
	}
	return ips
}

func (r *Runner) prepareInputPaths() {
	// most likely, the user would provide the most simplified path to an existing file
	isAbsoluteOrRelativePath := filepath.Clean(r.options.RequestURIs) == r.options.RequestURIs
	// Check if the user requested multiple paths
	if isAbsoluteOrRelativePath && fileutil.FileExists(r.options.RequestURIs) {
		r.options.requestURIs = fileutilz.LoadFile(r.options.RequestURIs)
	} else if r.options.RequestURIs != "" {
		r.options.requestURIs = stringz.SplitByCharAndTrimSpace(r.options.RequestURIs, ",")
	}
}

var duplicateTargetErr = errors.New("duplicate target")

// readsStdin reports whether targets are read from stdin. It is skipped when
// -u or -l give the targets: a non-tty stdin that is never closed (ssh without
// a tty, an inherited subprocess pipe) would block before probing starts.
func (r *Runner) readsStdin() bool {
	return !r.options.DisableStdin &&
		len(r.options.InputTargetHost) == 0 &&
		r.options.InputFile == "" &&
		fileutil.HasStdin()
}

func (r *Runner) prepareInput() {
	var numHosts int
	// check if input target host(s) have been provided
	if len(r.options.InputTargetHost) > 0 {
		for _, target := range r.options.InputTargetHost {
			target, ok := r.readInputLine(target)
			if !ok {
				continue
			}
			expandedTarget, err := r.countTargetFromRawTarget(target)
			if err == nil && expandedTarget > 0 {
				numHosts += r.countProbeAllIPs(target, expandedTarget)
				r.hm.Set(target, []byte("1")) //nolint
			} else if r.options.SkipDedupe && errors.Is(err, duplicateTargetErr) {
				if v, ok := r.hm.Get(target); ok {
					cnt, _ := strconv.Atoi(string(v))
					_ = r.hm.Set(target, []byte(strconv.Itoa(cnt+1)))
					numHosts += r.countProbeAllIPs(target, 1)
				}
			}
		}
	}
	// check if file has been provided
	if fileutil.FileExists(r.options.InputFile) {
		// check if input mode is specified for special format handling
		if format := r.getInputFormat(); format != nil {
			numTargets, err := r.loadFromFormat(r.options.InputFile, format)
			if err != nil {
				gologger.Fatal().Msgf("Could not parse input file '%s': %s\n", r.options.InputFile, err)
			}
			numHosts = numTargets
		} else {
			finput, err := os.Open(r.options.InputFile)
			if err != nil {
				gologger.Fatal().Msgf("Could not read input file '%s': %s\n", r.options.InputFile, err)
			}
			numHosts, err = r.loadAndCloseFile(finput)
			if err != nil {
				gologger.Fatal().Msgf("Could not read input file '%s': %s\n", r.options.InputFile, err)
			}
		}
	} else if r.options.InputFile != "" {
		files, err := fileutilz.ListFilesWithPattern(r.options.InputFile)
		if err != nil {
			gologger.Fatal().Msgf("No input provided: %s", err)
		}
		format := r.getInputFormat()
		for _, file := range files {
			if format != nil {
				numTargetsFile, err := r.loadFromFormat(file, format)
				if err != nil {
					gologger.Fatal().Msgf("Could not parse input file '%s': %s\n", file, err)
				}
				numHosts += numTargetsFile
				continue
			}
			finput, err := os.Open(file)
			if err != nil {
				gologger.Fatal().Msgf("Could not read input file '%s': %s\n", r.options.InputFile, err)
			}
			numTargetsFile, err := r.loadAndCloseFile(finput)
			if err != nil {
				gologger.Fatal().Msgf("Could not read input file '%s': %s\n", r.options.InputFile, err)
			}
			numHosts += numTargetsFile
		}
	}
	if r.readsStdin() {
		numTargetsStdin, err := r.loadAndCloseFile(os.Stdin)
		if err != nil {
			gologger.Fatal().Msgf("Could not read input from stdin: %s\n", err)
		}
		numHosts += numTargetsStdin
	}

	// Adjust total hosts based on the number of paths
	if len(r.options.requestURIs) > 0 {
		numHosts *= len(r.options.requestURIs)
	}

	if r.options.ShowStatistics {
		r.startStats(numHosts)
	}
}

// startStats starts the -stats progress line and metrics server. totalHosts
// is 0 when it is not known up front, as with -stream.
func (r *Runner) startStats(totalHosts int) {
	r.stats.AddStatic("totalHosts", totalHosts)
	r.stats.AddCounter("hosts", 0)
	r.stats.AddStatic("startedAt", time.Now())
	r.stats.AddCounter("requests", 0)
	r.stats.AddDynamic("summary", makePrintCallback())
	err := r.stats.Start()
	if err != nil {
		gologger.Warning().Msgf("Could not create statistics: %s\n", err)
	} else if stats, ok := r.stats.(*clistats.Statistics); ok {
		if requested := r.options.metricsPort(); stats.Options.ListenPort != requested {
			gologger.Info().Msgf("Metrics port %d is not available, using %d\n", requested, stats.Options.ListenPort)
		}
		gologger.Verbose().Msgf("Started metrics server at %s\n", net.JoinHostPort(stats.Options.ListenHost, strconv.Itoa(stats.Options.ListenPort)))
	}

	r.stats.GetStatResponse(time.Duration(r.options.StatsInterval)*time.Second, func(s string, err error) error {
		if err != nil && r.options.Verbose {
			gologger.Error().Msgf("Could not read statistics: %s\n", err)
		}
		return nil
	})
}

func (r *Runner) setSeen(k string) {
	_ = r.hm.Set(k, nil)
}

func (r *Runner) seen(k string) bool {
	_, ok := r.hm.Get(k)
	return ok
}

func (r *Runner) duplicate(result *Result) bool {
	respSimHash := simhash.Simhash(simhash.NewWordFeatureSet(converstionutil.Bytes(result.Raw)))
	ip := result.HostIP

	for storedHash, storedIPs := range r.simHashes.GetALL(false) {
		if simhash.Compare(storedHash, respSimHash) > 3 {
			continue
		}
		if ip == "" || sliceutil.Contains(storedIPs, ip) {
			gologger.Debug().Msgf("Skipping duplicate response (simhash %d, ip %s) for URL %s\n", respSimHash, ip, result.URL)
			return true
		}
		_ = r.simHashes.Set(storedHash, append(storedIPs, ip))
		return false
	}

	_ = r.simHashes.Set(respSimHash, []string{ip})
	return false
}

// responseBodyString returns the body of resp as a string, undecoded when the
// caller asked for the raw bytes. It copies the body, so it is called only
// where a string is read.
func responseBodyString(resp *httpx.Response, noDecode bool) string {
	if noDecode {
		return string(resp.RawData)
	}
	return string(resp.Data)
}

func (r *Runner) classifyPage(headlessBody, body string, pHash uint64) map[string]any {
	kb := map[string]any{"pHash": pHash}
	if r.ditClassifier == nil {
		return kb
	}
	html := body
	if headlessBody != "" {
		html = headlessBody
	}
	result, err := extractPageType(r.ditClassifier, html)
	if err != nil {
		gologger.Debug().Msgf("Could not classify page: %s", err)
		return kb
	}
	kb["PageType"] = fmt.Sprint(result.Type)
	if len(result.Forms) > 0 {
		kb["Forms"] = result.Forms
	}
	return kb
}

// fingerprintTechnologiesWithRuntime renders the probe URL in the headless browser and runs
// wappalyzer's runtime fingerprinting against it, combining the passive header/body
// evidence with JavaScript/DOM/script evidence collected from the rendered page.
func (r *Runner) fingerprintTechnologiesWithRuntime(navigationURL string, navHeaders []string, headers map[string][]string, body []byte, timeout, idle time.Duration) (map[string]struct{}, error) {
	page, cleanup, err := r.browser.NavigateForRuntime(navigationURL, timeout, idle, navHeaders)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	return r.wappalyzer.FingerprintWithRuntime(page.GetContext(), headers, body, wappalyzer.RuntimeOptions{
		Collector: newRuntimeCollector(page),
		Timeout:   timeout,
	})
}

// technologyInfo resolves wappalyzer metadata for a detected technology, which may
// carry a ":version" suffix, mirroring wappalyzer's FingerprintWithInfo lookup.
func (r *Runner) technologyInfo(match string) (wappalyzer.AppInfo, bool) {
	apps := r.wappalyzer.GetCompiledFingerprints().Apps
	if fingerprint, ok := apps[match]; ok {
		return wappalyzer.AppInfoFromFingerprint(fingerprint), true
	}
	if name, _, found := strings.Cut(match, ":"); found {
		if fingerprint, ok := apps[name]; ok {
			return wappalyzer.AppInfoFromFingerprint(fingerprint), true
		}
	}
	return wappalyzer.AppInfo{}, false
}

// recordHostError counts one more failure of hostPort for -maxhr. Threads
// report failures of a host concurrently, so the read and the write of the
// count are one step: apart, two failures read the same count and one is lost,
// and a host stays under the limit that it passed.
func (r *Runner) recordHostError(hostPort string) {
	r.hostErrorsMux.Lock()
	defer r.hostErrorsMux.Unlock()

	count, err := r.HostErrorsCache.GetIFPresent(hostPort)
	if err != nil || count < 0 {
		count = 0
	}
	_ = r.HostErrorsCache.Set(hostPort, count+1)
}

func (r *Runner) testAndSet(k string) bool {
	r.seenMux.Lock()
	defer r.seenMux.Unlock()

	// skip empty lines
	k = strings.TrimSpace(k)
	if k == "" {
		return false
	}

	if r.seen(k) {
		return false
	}

	r.setSeen(k)
	return true
}

// getInputFormat returns the format for the configured input mode.
// Returns nil if no input mode is configured, or logs fatal if the format is invalid.
func (r *Runner) getInputFormat() inputformats.Format {
	if r.options.InputMode == "" {
		return nil
	}
	format := inputformats.GetFormat(r.options.InputMode)
	if format == nil {
		gologger.Fatal().Msgf("Invalid input mode '%s'. Supported: %s\n", r.options.InputMode, inputformats.SupportedFormats())
	}
	return format
}

func (r *Runner) streamInput() (chan string, error) {
	out := make(chan string)
	go func() {
		defer close(out)

		// trySend sends item to out, returning false if interrupted
		trySend := func(item string) bool {
			select {
			case <-r.interruptCh:
				return false
			case out <- item:
				return true
			}
		}
		// sendLine normalizes, deduplicates and sends an input line, returning
		// false if interrupted.
		sendLine := func(item string) bool {
			item, ok := r.readInputLine(item)
			if !ok {
				return true
			}
			if r.options.SkipDedupe || r.testAndSet(item) {
				return trySend(item)
			}
			return true
		}

		for _, item := range r.options.InputTargetHost {
			if !sendLine(item) {
				return
			}
		}

		streamFormatFile := func(file string, format inputformats.Format) bool {
			finput, err := os.Open(file)
			if err != nil {
				r.setInputError(fmt.Errorf("could not open input file '%s': %w", file, err))
				return false
			}
			defer finput.Close() //nolint:errcheck
			if err := format.Parse(finput, func(item string) bool {
				item = strings.TrimSpace(item)
				if r.options.SkipDedupe || r.testAndSet(item) {
					return trySend(item)
				}
				return !r.IsInterrupted()
			}); err != nil {
				r.setInputError(fmt.Errorf("could not parse input file '%s': %w", file, err))
				return false
			}
			return !r.IsInterrupted()
		}

		if fileutil.FileExists(r.options.InputFile) {
			// check if input mode is specified for special format handling
			if format := r.getInputFormat(); format != nil {
				if !streamFormatFile(r.options.InputFile, format) {
					return
				}
			} else {
				for item, err := range inputFileLines(r.options.InputFile) {
					if err != nil {
						r.setInputError(fmt.Errorf("could not read input file '%s': %w", r.options.InputFile, err))
						return
					}
					if !sendLine(item) {
						return
					}
				}
			}
		} else if r.options.InputFile != "" {
			files, err := fileutilz.ListFilesWithPattern(r.options.InputFile)
			if err != nil {
				gologger.Fatal().Msgf("No input provided: %s", err)
			}
			format := r.getInputFormat()
			for _, file := range files {
				if format != nil {
					if !streamFormatFile(file, format) {
						return
					}
					continue
				}
				for item, err := range inputFileLines(file) {
					if err != nil {
						r.setInputError(fmt.Errorf("could not read input file '%s': %w", file, err))
						return
					}
					if !sendLine(item) {
						return
					}
				}
			}
		}
		if r.readsStdin() {
			for item, err := range fileutil.LinesReader(decodeInput(os.Stdin), fileutil.WithBufferSize(inputScanBufferSize)) {
				if err != nil {
					r.setInputError(fmt.Errorf("could not read input from stdin: %w", err))
					return
				}
				if !sendLine(item) {
					return
				}
			}
		}
	}()
	return out, nil
}

func (r *Runner) loadAndCloseFile(finput *os.File) (numTargets int, err error) {
	scanner := bufio.NewScanner(decodeInput(finput))
	scanner.Buffer(make([]byte, 64*1024), inputScanBufferSize)
	for scanner.Scan() {
		target, ok := r.readInputLine(scanner.Text())
		if !ok {
			continue
		}
		// Used just to get the exact number of targets
		expandedTarget, err := r.countTargetFromRawTarget(target)
		if err == nil && expandedTarget > 0 {
			numTargets += r.countProbeAllIPs(target, expandedTarget)
			r.hm.Set(target, []byte("1")) //nolint
		} else if r.options.SkipDedupe && errors.Is(err, duplicateTargetErr) {
			if v, ok := r.hm.Get(target); ok {
				cnt, _ := strconv.Atoi(string(v))
				_ = r.hm.Set(target, []byte(strconv.Itoa(cnt+1)))
				numTargets += r.countProbeAllIPs(target, 1)
			}
		}
	}
	// a line longer than the buffer ends the scan: returning it keeps the rest
	// of the input from being dropped without a word
	if scanErr := scanner.Err(); scanErr != nil {
		_ = finput.Close()
		return numTargets, scanErr
	}
	err = finput.Close()
	return numTargets, err
}

// decodeInput converts input starting with a UTF-16 byte order mark to UTF-8
// (Windows PowerShell writes UTF-16) and strips a UTF-8 one. Input without a
// byte order mark is passed through.
func decodeInput(r io.Reader) io.Reader {
	return transform.NewReader(r, unicode.BOMOverride(transform.Nop))
}

// inputFileLines streams the lines of an input file, decoded as decodeInput does.
func inputFileLines(name string) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		f, err := os.Open(name)
		if err != nil {
			yield("", err)
			return
		}
		defer f.Close() //nolint:errcheck
		for line, err := range fileutil.LinesReader(decodeInput(f), fileutil.WithBufferSize(inputScanBufferSize)) {
			if !yield(line, err) {
				return
			}
		}
	}
}

func (r *Runner) loadFromFormat(filePath string, format inputformats.Format) (numTargets int, err error) {
	finput, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	defer finput.Close() //nolint:errcheck

	err = format.Parse(finput, func(target string) bool {
		target = strings.TrimSpace(target)
		expandedTarget, countErr := r.countTargetFromRawTarget(target)
		if countErr == nil && expandedTarget > 0 {
			numTargets += r.countProbeAllIPs(target, expandedTarget)
			r.hm.Set(target, []byte("1")) //nolint
		} else if r.options.SkipDedupe && errors.Is(countErr, duplicateTargetErr) {
			if v, ok := r.hm.Get(target); ok {
				cnt, _ := strconv.Atoi(string(v))
				_ = r.hm.Set(target, []byte(strconv.Itoa(cnt+1)))
				numTargets += r.countProbeAllIPs(target, 1)
			}
		}
		return true
	})
	return numTargets, err
}

func (r *Runner) countTargetFromRawTarget(rawTarget string) (numTargets int, err error) {
	if rawTarget == "" {
		return 0, nil
	}

	if _, ok := r.hm.Get(rawTarget); ok {
		return 0, duplicateTargetErr
	}

	expandedTarget := 0
	switch {
	case iputil.IsCIDR(rawTarget):
		if ipsCount, err := mapcidr.AddressCount(rawTarget); err == nil && ipsCount > 0 {
			expandedTarget = int(ipsCount)
		}
	case asn.IsASN(rawTarget):
		cidrs, err := asn.GetCIDRsForASNNum(rawTarget)
		if err != nil {
			return 0, err
		}
		for _, cidr := range cidrs {
			expandedTarget += int(mapcidr.AddressCountIpnet(cidr))
		}
	default:
		expandedTarget = 1
	}
	return expandedTarget, nil
}

// countProbeAllIPs raises count to the number of addresses target resolves to
// when -pa probes each of them as a host of its own.
func (r *Runner) countProbeAllIPs(target string, count int) int {
	if !r.options.ProbeAllIPS || count != 1 || stringsutil.HasPrefixAny(target, "*", ".") || asn.IsASN(target) || iputil.IsCIDR(target) {
		return count
	}
	// The count only feeds the statistics, so an interrupted run does not wait
	// out a resolver for inputs it will never send, and a run without -stats
	// does not look any of them up. Returning the count as it came in keeps the
	// input bookkeeping below untouched either way.
	if r.IsInterrupted() || !r.options.ShowStatistics {
		return count
	}
	if line, ok := r.inputOf(target); ok && line.IP != "" {
		return count
	}
	URL, err := r.parseURL(target)
	if err != nil {
		return count
	}
	ips, _, _, err := getDNSData(r.hp, URL.Hostname())
	if err != nil || len(ips) == 0 {
		return count
	}
	return len(ips)
}

func makePrintCallback() func(stats clistats.StatisticsClient) interface{} {
	var (
		mu                sync.Mutex
		lastRequestsCount float64
		lastUpdatedAt     time.Time
	)
	return func(stats clistats.StatisticsClient) interface{} {
		mu.Lock()
		// take the sample time under mu so concurrent callers (the ticker and
		// /metrics) never move lastUpdatedAt backward
		now := time.Now()
		startedAt, _ := stats.GetStatic("startedAt")
		duration := now.Sub(startedAt.(time.Time))

		var currentRequests float64
		if reqs, _ := stats.GetCounter("requests"); reqs > 0 {
			currentRequests = float64(reqs)
		}
		incrementRequests := currentRequests - lastRequestsCount
		if incrementRequests < 0 {
			incrementRequests = 0
		}
		lastRequestsCount = currentRequests

		var interval time.Duration
		if lastUpdatedAt.IsZero() {
			interval = duration
		} else {
			interval = now.Sub(lastUpdatedAt)
		}
		lastUpdatedAt = now
		mu.Unlock()

		var rps uint64
		if secs := interval.Seconds(); secs > 0 {
			rps = uint64(incrementRequests / secs)
		}

		var builder strings.Builder
		builder.WriteRune('[')
		builder.WriteString(clistats.FmtDuration(duration))
		builder.WriteRune(']')

		builder.WriteString(" | RPS: ")
		builder.WriteString(clistats.String(rps))

		builder.WriteString(" | Requests: ")
		_, _ = fmt.Fprintf(&builder, "%.0f", currentRequests)

		hosts, _ := stats.GetCounter("hosts")
		totalHosts, _ := stats.GetStatic("totalHosts")

		builder.WriteString(" | Hosts: ")
		builder.WriteString(clistats.String(hosts))
		if total, _ := totalHosts.(int); total > 0 {
			builder.WriteRune('/')
			builder.WriteString(clistats.String(total))
			builder.WriteRune(' ')
			builder.WriteRune('(')
			builder.WriteString(clistats.String(uint64(float64(hosts) / float64(total) * 100.0)))
			builder.WriteRune('%')
			builder.WriteRune(')')
		}

		builder.WriteRune('\n')
		statString := builder.String()
		fmt.Fprintf(os.Stderr, "%s", statString)
		return statString
	}
}

// Close closes the httpx scan instance
func (r *Runner) Close() {
	// nolint:errcheck // ignore
	r.hm.Close()
	r.hp.Close()
	if r.ratelimiter != nil {
		r.ratelimiter.Stop()
	}

	if r.options.HostMaxErrors >= 0 {
		r.HostErrorsCache.Purge()
	}
	if r.browser != nil {
		r.browser.Close()
	}
	if r.options.ShowStatistics {
		_ = r.stats.Stop()
	}
	if r.options.HttpApiEndpoint != "" {
		_ = r.httpApiEndpoint.Stop()
	}
	if r.options.OnClose != nil {
		r.options.OnClose()
	}
}

// RunEnumeration on targets for httpx client
func (r *Runner) RunEnumeration() {
	// Try to create output folders if it doesn't exist
	if r.options.StoreResponse && !fileutil.FolderExists(r.options.StoreResponseDir) {
		// main folder
		if err := os.MkdirAll(r.options.StoreResponseDir, os.ModePerm); err != nil {
			gologger.Fatal().Msgf("Could not create output directory '%s': %s\n", r.options.StoreResponseDir, err)
		}
		// response folder
		responseFolder := filepath.Join(r.options.StoreResponseDir, "response")
		if err := os.MkdirAll(responseFolder, os.ModePerm); err != nil {
			gologger.Fatal().Msgf("Could not create output response directory '%s': %s\n", r.options.StoreResponseDir, err)
		}
	}

	// screenshot folder
	if r.options.Screenshot {
		screenshotFolder := filepath.Join(r.options.StoreResponseDir, "screenshot")
		if err := os.MkdirAll(screenshotFolder, os.ModePerm); err != nil {
			gologger.Fatal().Msgf("Could not create output screenshot directory '%s': %s\n", r.options.StoreResponseDir, err)
		}
	}

	r.prepareInputPaths()

	var streamChan chan string
	if r.options.Stream {
		var err error
		streamChan, err = r.streamInput()
		if err != nil {
			gologger.Fatal().Msgf("Could not stream input: %s\n", err)
		}
		if r.options.ShowStatistics {
			r.startStats(0)
		}
	} else {
		r.prepareInput()

		// if resume is enabled inform the user
		if r.options.ShouldLoadResume() && r.options.resumeCfg.Index > 0 {
			gologger.Debug().Msgf("Resuming at position %d: %s\n", r.options.resumeCfg.Index, r.options.resumeCfg.ResumeFrom)
		}
	}

	// output routine
	var wgoutput sync.WaitGroup

	output := make(chan Result)
	nextStep := make(chan Result)

	wgoutput.Add(1)
	go func(output chan Result, nextSteps ...chan Result) {
		defer wgoutput.Done()

		defer func() {
			for _, nextStep := range nextSteps {
				close(nextStep)
			}
		}()

		var plainFile, jsonFile, csvFile, mdFile, indexFile, indexScreenshotFile *os.File
		markdownHeaderWritten := false // guard to prevent writing the header multiple times
		exclusions := newFieldExclusions(r.options.ExcludeOutputFields)
		var droppedCSVColumns []int
		// A resumed scan appends to the files of the earlier run, so a header
		// written unconditionally lands in the middle of them as data.
		var csvFileHasContent, mdFileHasContent bool

		if r.options.Output != "" && r.options.OutputAll {
			plainFile = openOrCreateFile(r.options.Resume, r.options.Output)
			defer r.closeOutput(plainFile)
			jsonFile = openOrCreateFile(r.options.Resume, r.options.Output+".json")
			defer r.closeOutput(jsonFile)
			csvFile = openOrCreateFile(r.options.Resume, r.options.Output+".csv")
			defer r.closeOutput(csvFile)
			csvFileHasContent = r.options.Resume && hasContent(r.options.Output+".csv")
			mdFile = openOrCreateFile(r.options.Resume, r.options.Output+".md")
			defer r.closeOutput(mdFile)
			mdFileHasContent = r.options.Resume && hasContent(r.options.Output+".md")
		}

		jsonOrCsvOrMD := (r.options.JSONOutput || r.options.CSVOutput || r.options.MarkDownOutput)
		// One structured format keeps the exact -o path. When several write,
		// each gets its own extension, because two writers on one path
		// truncate and interleave each other's lines.
		structuredFormats := 0
		for _, enabled := range []bool{r.options.JSONOutput, r.options.CSVOutput, r.options.MarkDownOutput} {
			if enabled {
				structuredFormats++
			}
		}
		multipleStructuredFormats := structuredFormats > 1
		formatExt := func(ext string) string {
			if multipleStructuredFormats {
				return ext
			}
			return ""
		}
		if r.options.Output != "" && plainFile == nil && !jsonOrCsvOrMD {
			plainFile = openOrCreateFile(r.options.Resume, r.options.Output)
			defer r.closeOutput(plainFile)
		}

		if r.options.Output != "" && r.options.JSONOutput && jsonFile == nil {
			jsonFile = openOrCreateFile(r.options.Resume, r.options.Output+formatExt(".json"))
			defer r.closeOutput(jsonFile)
		}

		if r.options.Output != "" && r.options.CSVOutput && csvFile == nil {
			path := r.options.Output + formatExt(".csv")
			csvFile = openOrCreateFile(r.options.Resume, path)
			defer r.closeOutput(csvFile)
			csvFileHasContent = r.options.Resume && hasContent(path)
		}

		if r.options.Output != "" && r.options.MarkDownOutput && mdFile == nil {
			path := r.options.Output + formatExt(".md")
			mdFile = openOrCreateFile(r.options.Resume, path)
			defer r.closeOutput(mdFile)
			mdFileHasContent = r.options.Resume && hasContent(path)
		}

		if r.options.CSVOutput {
			outEncoding := strings.ToLower(r.options.CSVOutputEncoding)
			switch outEncoding {
			case "": // no encoding do nothing
			case "utf-8", "utf8":
				if !csvFileHasContent {
					r.writeOutput(&csvFile, "\xEF\xBB\xBF")
				}
			default: // unknown encoding
				gologger.Fatal().Msgf("unknown csv output encoding: %s\n", r.options.CSVOutputEncoding)
			}
			headers := Result{}.CSVHeader()
			if exclusions != nil {
				headers, droppedCSVColumns = exclusions.dropCSVHeader(headers)
			}
			if !r.options.OutputAll && !multipleStructuredFormats {
				gologger.Silent().Msgf("%s\n", headers)
			}

			if !csvFileHasContent {
				r.writeOutput(&csvFile, headers+"\n")
			}
		}
		if r.options.StoreResponseDir != "" {
			var err error
			responseDirPath := filepath.Join(r.options.StoreResponseDir, "response")
			if err := os.MkdirAll(responseDirPath, 0755); err != nil {
				gologger.Fatal().Msgf("Could not create response directory '%s': %s\n", responseDirPath, err)
			}
			indexPath := filepath.Join(responseDirPath, "index.txt")
			// Append if resume is enabled or skip-dedupe is enabled (never truncate with -sd)
			if r.options.Resume || r.options.SkipDedupe {
				indexFile, err = os.OpenFile(indexPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
			} else {
				indexFile, err = os.Create(indexPath)
			}
			if err != nil {
				gologger.Fatal().Msgf("Could not open/create index file '%s': %s\n", indexPath, err)
			}
			defer r.closeOutput(indexFile)
		}

		if r.options.Screenshot {
			var err error
			indexScreenshotPath := filepath.Join(r.options.StoreResponseDir, "screenshot", "index_screenshot.txt")
			// Append if resume is enabled or skip-dedupe is enabled (never truncate with -sd)
			if r.options.Resume || r.options.SkipDedupe {
				indexScreenshotFile, err = os.OpenFile(indexScreenshotPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
			} else {
				indexScreenshotFile, err = os.Create(indexScreenshotPath)
			}
			if err != nil {
				gologger.Fatal().Msgf("Could not open/create index screenshot file '%s': %s\n", indexScreenshotPath, err)
			}
			defer r.closeOutput(indexScreenshotFile)
		}

		for resp := range output {
			if r.options.SniName != "" {
				resp.SNI = r.options.SniName
			}

			if resp.Err != nil {
				// Change the error message if any port value passed explicitly
				if url, err := r.parseURL(resp.URL); err == nil && url.Port() != "" {
					resp.Err = errors.New(strings.ReplaceAll(resp.Err.Error(), "address", "port"))
				}
				gologger.Debug().Msgf("Failed '%s': %s\n", resp.URL, resp.Err)
			}
			if resp.str == "" {
				continue
			}

			// apply matchers and filters
			if r.options.OutputFilterCondition != "" || r.options.OutputMatchCondition != "" {
				if r.options.OutputMatchCondition != "" {
					matched := evalDslExpr(resp, r.options.OutputMatchCondition)
					if !matched {
						continue
					}
				}
				if r.options.OutputFilterCondition != "" {
					matched := evalDslExpr(resp, r.options.OutputFilterCondition)
					if matched {
						continue
					}
				}
			}

			if len(r.options.OutputFilterPageType) > 0 {
				if pageType, ok := resp.KnowledgeBase["PageType"].(string); ok {
					if stringsutil.EqualFoldAny(pageType, r.options.OutputFilterPageType...) {
						if err := logFilteredErrorPage(r.options.OutputFilterErrorPagePath, resp.URL); err != nil {
							r.setOutputError(err)
						}
						continue
					}
				}
			}

			if len(r.options.filterStatusCode) > 0 && sliceutil.Contains(r.options.filterStatusCode, resp.StatusCode) {
				continue
			}
			if len(r.options.filterContentLength) > 0 && sliceutil.Contains(r.options.filterContentLength, resp.ContentLength) {
				continue
			}
			if len(r.options.filterLinesCount) > 0 && sliceutil.Contains(r.options.filterLinesCount, resp.Lines) {
				continue
			}
			if len(r.options.filterWordsCount) > 0 && sliceutil.Contains(r.options.filterWordsCount, resp.Words) {
				continue
			}
			if r.options.filterRegexes != nil {
				shouldContinue := false
				for _, filterRegex := range r.options.filterRegexes {
					if filterRegex.MatchString(resp.Raw) {
						shouldContinue = true
						break
					}
				}
				if shouldContinue {
					continue
				}
			}
			if len(r.options.OutputFilterString) > 0 && stringsutil.ContainsAnyI(resp.Raw, r.options.OutputFilterString...) {
				continue
			}
			if len(r.options.OutputFilterFavicon) > 0 && stringsutil.EqualFoldAny(resp.FavIconMMH3, r.options.OutputFilterFavicon...) {
				continue
			}
			if len(r.options.matchStatusCode) > 0 && !sliceutil.Contains(r.options.matchStatusCode, resp.StatusCode) {
				continue
			}
			if len(r.options.matchContentLength) > 0 && !sliceutil.Contains(r.options.matchContentLength, resp.ContentLength) {
				continue
			}
			if r.options.matchRegexes != nil {
				shouldContinue := false
				for _, matchRegex := range r.options.matchRegexes {
					if !matchRegex.MatchString(resp.Raw) {
						shouldContinue = true
						break
					}
				}
				if shouldContinue {
					continue
				}
			}
			if len(r.options.OutputMatchString) > 0 && !stringsutil.ContainsAnyI(resp.Raw, r.options.OutputMatchString...) {
				continue
			}
			if len(r.options.OutputMatchFavicon) > 0 && !stringsutil.EqualFoldAny(resp.FavIconMMH3, r.options.OutputMatchFavicon...) {
				continue
			}
			if len(r.options.matchLinesCount) > 0 && !sliceutil.Contains(r.options.matchLinesCount, resp.Lines) {
				continue
			}
			if len(r.options.matchWordsCount) > 0 && !sliceutil.Contains(r.options.matchWordsCount, resp.Words) {
				continue
			}
			if len(r.options.OutputMatchCdn) > 0 && !stringsutil.EqualFoldAny(resp.CDNName, r.options.OutputMatchCdn...) {
				continue
			}
			if len(r.options.OutputFilterCdn) > 0 && stringsutil.EqualFoldAny(resp.CDNName, r.options.OutputFilterCdn...) {
				continue
			}

			if r.options.OutputMatchResponseTime != "" {
				filterOps := FilterOperator{flag: "-mrt, -match-response-time"}
				operator, value, err := filterOps.Parse(r.options.OutputMatchResponseTime)
				if err != nil {
					gologger.Fatal().Msg(err.Error())
				}
				// a failed probe has no response time and matches nothing
				respTimeTaken, err := time.ParseDuration(resp.ResponseTime)
				if err != nil || !matchResponseTime(operator, respTimeTaken, value) {
					continue
				}
			}

			if r.options.OutputFilterResponseTime != "" {
				filterOps := FilterOperator{flag: "-frt, -filter-response-time"}
				operator, value, err := filterOps.Parse(r.options.OutputFilterResponseTime)
				if err != nil {
					gologger.Fatal().Msg(err.Error())
				}
				respTimeTaken, err := time.ParseDuration(resp.ResponseTime)
				if err == nil && matchResponseTime(operator, respTimeTaken, value) {
					continue
				}
			}

			// dedupe last, so only responses that passed every matcher and filter
			// count as the seen copy of later ones
			if r.options.FilterOutDuplicates && r.duplicate(&resp) {
				continue
			}

			if !r.options.DisableStdout && (!jsonOrCsvOrMD || multipleStructuredFormats || r.options.OutputAll) {
				gologger.Silent().Msgf("%s\n", resp.str)
			}

			// store responses or chain in directory
			if resp.Err == nil {
				// unsafe results keep the path sent on the wire, which may not be RFC compliant
				URL, _ := r.parseURL(resp.URL)
				domainResponseFile := fmt.Sprintf("%s.txt", resp.FileNameHash)
				hostFilename := strings.ReplaceAll(URL.Host, ":", "_")
				domainResponseBaseDir := filepath.Join(r.options.StoreResponseDir, "response")
				domainScreenshotBaseDir := filepath.Join(r.options.StoreResponseDir, "screenshot")
				responseBaseDir := filepath.Join(domainResponseBaseDir, hostFilename)
				screenshotBaseDir := filepath.Join(domainScreenshotBaseDir, hostFilename)

				var responsePath, screenshotPath, screenshotPathRel string
				// store response
				// A response the analyze step already stored carries its path, and
				// storing it again would write the same bytes a second time.
				if (r.scanopts.StoreResponse || r.scanopts.StoreChain) && resp.StoredResponsePath == "" {
					if r.scanopts.OmitBody && resp.Response != nil {
						resp.Raw = resp.Response.RawHeaders
					}

					responsePath = fileutilz.AbsPathOrDefault(filepath.Join(responseBaseDir, domainResponseFile))
					// URL.EscapedString returns that can be used as filename
					respRaw := resp.Raw
					reqRaw := resp.RequestRaw
					if len(respRaw) > r.scanopts.MaxResponseBodySizeToSave {
						respRaw = respRaw[:r.scanopts.MaxResponseBodySizeToSave]
					}
					data := reqRaw
					if r.options.StoreChain && resp.Response != nil && resp.Response.HasChain() {
						data = append(data, append([]byte("\n"), []byte(resp.Response.GetChain())...)...)
					}
					data = append(data, respRaw...)
					data = append(data, []byte("\n\n\n")...)
					data = append(data, []byte(resp.URL)...)
					if storedPath, err := writeUniqueResultFile(responseBaseDir, responsePath, data, &r.storeNamer); err != nil {
						r.setOutputError(err)
					} else {
						resp.StoredResponsePath = storedPath
						// A suffixed name means an earlier response of this target
						// already took the plain one, so the screenshot has to
						// follow it instead of overwriting the earlier one.
						resp.FileNameHash = strings.TrimSuffix(filepath.Base(storedPath), ".txt")
					}
				}

				// A failed screenshot has no image: writing it would leave an empty
				// file that the index and the HTML summary point at.
				if r.scanopts.Screenshot && len(resp.ScreenshotBytes) > 0 {
					screenshotResponseFile := fmt.Sprintf("%s.png", resp.FileNameHash)
					screenshotPath = fileutilz.AbsPathOrDefault(filepath.Join(screenshotBaseDir, screenshotResponseFile))
					screenshotPathRel = filepath.Join(hostFilename, screenshotResponseFile)
					if err := writeResultFile(screenshotBaseDir, screenshotPath, resp.ScreenshotBytes); err != nil {
						r.setOutputError(err)
					} else {
						resp.ScreenshotPath = screenshotPath
						resp.ScreenshotPathRel = screenshotPathRel
					}

					if r.scanopts.NoScreenshotBytes {
						resp.ScreenshotBytes = []byte{}
					}
				}

				// A response whose storage failed has no path, and a record without
				// one is a row with an empty field that a later run keeps.
				if indexFile != nil && resp.StoredResponsePath != "" {
					indexData := fmt.Sprintf("%s %s (%d %s)\n", resp.StoredResponsePath, resp.URL, resp.StatusCode, http.StatusText(resp.StatusCode))
					r.writeOutput(&indexFile, indexData)
				}
				if indexScreenshotFile != nil && resp.ScreenshotPathRel != "" {
					indexData := fmt.Sprintf("%s %s (%d %s)\n", resp.ScreenshotPathRel, resp.URL, resp.StatusCode, http.StatusText(resp.StatusCode))
					r.writeOutput(&indexScreenshotFile, indexData)
				}

				// Without an image there is no perception hash to compare.
				if r.scanopts.StoreVisionReconClusters && resp.ScreenshotPath != "" {
					foundCluster := false
					pHash, _ := resp.KnowledgeBase["pHash"].(uint64)
					for i, cluster := range r.pHashClusters {
						distance, _ := goimagehash.NewImageHash(pHash, goimagehash.PHash).Distance(goimagehash.NewImageHash(cluster.BasePHash, goimagehash.PHash))
						if distance <= hammingDistanceThreshold {
							r.pHashClusters[i].Hashes = append(r.pHashClusters[i].Hashes, pHashUrl{PHash: pHash, Url: resp.URL})
							foundCluster = true
							break
						}
					}

					if !foundCluster {
						newCluster := pHashCluster{
							BasePHash: pHash,
							Hashes:    []pHashUrl{{PHash: pHash, Url: resp.URL}},
						}
						r.pHashClusters = append(r.pHashClusters, newCluster)
					}
				}
			}

			if plainFile != nil {
				r.writeOutput(&plainFile, handleStripAnsiCharacters(resp.str, r.options.NoColor)+"\n")
			}

			resp = exclusions.filterResult(resp)

			// call the callback function if any
			// be careful and check for result.Err
			if r.options.OnResult != nil {
				r.options.OnResult(resp)
			}

			if r.options.JSONOutput {
				row := resp.JSON(&r.scanopts)
				if exclusions != nil {
					row = string(exclusions.dropJSON([]byte(row)))
				}

				if !r.options.OutputAll && !multipleStructuredFormats {
					gologger.Silent().Msgf("%s\n", row)
				}

				r.writeOutput(&jsonFile, row+"\n")
			}

			if r.options.CSVOutput {
				row := resp.CSVRow(&r.scanopts)
				if exclusions != nil {
					row = dropCSVCells(row, droppedCSVColumns)
				}

				if !r.options.OutputAll && !multipleStructuredFormats {
					gologger.Silent().Msgf("%s\n", row)
				}

				r.writeOutput(&csvFile, row+"\n")
			}

			if r.options.MarkDownOutput || r.options.OutputAll {
				if !markdownHeaderWritten {
					header := resp.MarkdownHeader()
					if exclusions != nil {
						header = exclusions.dropMarkdownColumns(header)
					}
					if !r.options.OutputAll && !multipleStructuredFormats {
						gologger.Silent().Msgf("%s", header)
					}
					// A file the earlier run already filled keeps its header.
					if !mdFileHasContent {
						r.writeOutput(&mdFile, header)
					}
					markdownHeaderWritten = true
				}

				row := resp.MarkdownRow(&r.scanopts)
				if exclusions != nil {
					row = exclusions.dropMarkdownColumns(row)
				}

				if !r.options.OutputAll && !multipleStructuredFormats {
					gologger.Silent().Msgf("%s", row)
				}
				r.writeOutput(&mdFile, row)
			}

			for _, nextStep := range nextSteps {
				nextStep <- resp
			}
		}
	}(output, nextStep)

	// HTML Summary
	// - needs output of previous routine
	// - separate goroutine due to incapability of go templates to render from file
	wgoutput.Add(1)
	go func(output chan Result) {
		defer wgoutput.Done()

		if r.options.Screenshot {
			if err := r.writeScreenshotHTML(output); err != nil {
				r.setOutputError(err)
			}
		}

		// fallthrough if anything is left in the buffer unblocks if screenshot is false
		for range output {
		}
	}(nextStep)

	wg, _ := syncutil.New(syncutil.WithSize(r.options.Threads))

	processItem := func(k string) error {
		select {
		case <-r.interruptCh:
			return nil
		default:
		}

		if r.options.resumeCfg != nil {
			r.options.resumeCfg.current = k
			r.options.resumeCfg.currentIndex++
			if r.options.resumeCfg.currentIndex <= r.options.resumeCfg.Index {
				return nil
			}
		}

		line, ok := r.inputOf(k)
		if !ok {
			return nil
		}
		protocol := r.options.protocol
		// attempt to parse url as is
		if u, err := r.parseURL(line.Target); err == nil {
			if r.options.NoFallbackScheme && u.Scheme == httpx.HTTP || u.Scheme == httpx.HTTPS {
				protocol = u.Scheme
			}
		}

		runProcess := func(times int) {
			for i := 0; i < times; i++ {
				if len(r.options.requestURIs) > 0 {
					for _, p := range r.options.requestURIs {
						scanopts := r.scanopts.Clone()
						scanopts.RequestURI = p
						r.process(line, wg, r.hp, protocol, scanopts, output)
					}
				} else {
					r.process(line, wg, r.hp, protocol, &r.scanopts, output)
				}
			}
		}

		if r.options.Stream {
			runProcess(1)
		} else if v, ok := r.hm.Get(k); ok {
			cnt, err := strconv.Atoi(string(v))
			if err != nil || cnt <= 0 {
				cnt = 1
			}
			runProcess(cnt)
		}

		return nil
	}

	if r.options.Stream {
	stream:
		for {
			select {
			case <-r.interruptCh:
				break stream
			case item, ok := <-streamChan:
				if !ok {
					break stream
				}
				_ = processItem(item)
			}
		}
	} else {
		r.hm.Scan(func(k, _ []byte) error {
			return processItem(string(k))
		})
	}

	wg.Wait()

	close(output)

	wgoutput.Wait()

	if r.scanopts.StoreVisionReconClusters {
		if err := r.writeVisionReconClusters(); err != nil {
			r.setOutputError(err)
		}
	}
}

func (r *Runner) writeScreenshotHTML(output chan Result) (err error) {
	screenshotHtmlPath := filepath.Join(r.options.StoreResponseDir, "screenshot", "screenshot.html")
	screenshotHtml, err := os.Create(screenshotHtmlPath)
	if err != nil {
		return fmt.Errorf("could not create HTML file '%s': %w", screenshotHtmlPath, err)
	}
	defer func() {
		if closeErr := screenshotHtml.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("could not close HTML file '%s': %w", screenshotHtmlPath, closeErr)
		}
	}()

	templateMap := template.FuncMap{
		"safeURL": func(u string) template.URL {
			if osutil.IsWindows() {
				u = filepath.ToSlash(u)
			}
			return template.URL(u)
		},
	}
	tmpl, err := template.
		New("screenshotTemplate").
		Funcs(templateMap).
		Parse(static.HtmlTemplate)
	if err != nil {
		return fmt.Errorf("could not create HTML template: %w", err)
	}

	if err := tmpl.Execute(screenshotHtml, struct {
		Options Options
		Output  chan Result
	}{
		Options: *r.options,
		Output:  output,
	}); err != nil {
		return fmt.Errorf("could not write HTML file '%s': %w", screenshotHtmlPath, err)
	}
	return nil
}

func (r *Runner) writeVisionReconClusters() error {
	visionReconClusters := filepath.Join(r.options.StoreResponseDir, "vision_recon_clusters.json")
	clusterReportJSON, err := json.Marshal(r.pHashClusters)
	if err != nil {
		return fmt.Errorf("could not marshal vision recon clusters: %w", err)
	}
	if err := os.WriteFile(visionReconClusters, clusterReportJSON, 0644); err != nil {
		return fmt.Errorf("could not write vision recon clusters '%s': %w", visionReconClusters, err)
	}
	return nil
}

func handleStripAnsiCharacters(data string, skip bool) string {
	if skip {
		return data
	}
	return stripANSI(data)
}

func logFilteredErrorPage(fileName, url string) (err error) {
	dir := filepath.Dir(fileName)
	if !fileutil.FolderExists(dir) {
		if err := fileutil.CreateFolder(dir); err != nil {
			return fmt.Errorf("could not create directory '%s': %w", dir, err)
		}
	}

	file, err := fileutil.OpenOrCreateFile(fileName)
	if err != nil {
		return fmt.Errorf("could not open/create output file '%s': %w", fileName, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("could not close output file '%s': %w", fileName, closeErr)
		}
	}()

	info := map[string]interface{}{
		"url":           url,
		"time_filtered": time.Now(),
	}

	data, err := json.Marshal(info)
	if err != nil {
		return fmt.Errorf("could not marshal filtered error page: %w", err)
	}

	if _, err := file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("could not write output file '%s': %w", fileName, err)
	}
	return nil
}

func openOrCreateFile(resume bool, filename string) *os.File {
	var err error
	var f *os.File
	if resume {
		f, err = os.OpenFile(filename, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	} else {
		f, err = os.Create(filename)
	}
	if err != nil {
		gologger.Fatal().Msgf("Could not open/create output file '%s': %s\n", filename, err)
	}
	return f
}

// hasContent reports whether a file that was opened for appending already held
// bytes from an earlier run. A header written into such a file lands in the
// middle of it as data, so the writers only write a header into an empty file.
func hasContent(filename string) bool {
	info, err := os.Stat(filename)
	return err == nil && info.Size() > 0
}

func (r *Runner) writeOutput(file **os.File, data string) {
	if *file == nil {
		return
	}
	if _, err := (*file).WriteString(data); err != nil {
		r.setOutputError(fmt.Errorf("could not write output file '%s': %w", (*file).Name(), err))
		*file = nil
	}
}

func (r *Runner) closeOutput(file *os.File) {
	if err := file.Close(); err != nil {
		r.setOutputError(fmt.Errorf("could not close output file '%s': %w", file.Name(), err))
	}
}

func writeResultFile(dir, path string, data []byte) error {
	if err := fileutil.CreateFolder(dir); err != nil {
		return fmt.Errorf("could not create directory '%s': %w", dir, err)
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("could not write file '%s': %w", path, err)
	}
	return nil
}

// storedResponseSuffixCacheSize bounds how many base paths the namer remembers.
// A path only earns an entry once a name was already taken, so a scan that
// stores one response per target keeps none; the bound is what a scan full of
// duplicates cannot grow past.
const storedResponseSuffixCacheSize = 1024

// storedResponseNamer hands out the next suffix to try for a base path, so the
// k-th stored response for one URL does not re-open the k-1 names already taken.
// It only hints where to start: the exclusive open still picks the name, so two
// concurrent responses can never land in one file, and a path the cache has
// dropped falls back to trying from the start, which costs failed opens and
// never overwrites.
type storedResponseNamer struct {
	mu    sync.Mutex
	order *list.List // most recently used first
	next  map[string]*list.Element
}

// suffixEntry is one remembered base path and the suffix to try next for it.
type suffixEntry struct {
	basePath string
	next     int
}

// start is the suffix to try first for basePath.
func (n *storedResponseNamer) start(basePath string) int {
	if n == nil {
		return 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if el, ok := n.next[basePath]; ok {
		n.order.MoveToFront(el)
		return el.Value.(*suffixEntry).next
	}
	return 0
}

// advance records that every suffix below idx is taken for basePath. A path
// whose first name was free is not remembered: there is nothing to skip for it
// until a second response for it collides.
func (n *storedResponseNamer) advance(basePath string, idx int) {
	if n == nil || idx < 2 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.next == nil {
		n.next = map[string]*list.Element{}
		n.order = list.New()
	}
	if el, ok := n.next[basePath]; ok {
		if entry := el.Value.(*suffixEntry); idx > entry.next {
			entry.next = idx
		}
		n.order.MoveToFront(el)
		return
	}
	n.next[basePath] = n.order.PushFront(&suffixEntry{basePath: basePath, next: idx})
	for len(n.next) > storedResponseSuffixCacheSize {
		oldest := n.order.Back()
		if oldest == nil {
			return
		}
		n.order.Remove(oldest)
		delete(n.next, oldest.Value.(*suffixEntry).basePath)
	}
}

// writeUniqueResultFile writes data to path, or to path_1, path_2 ... when the
// name is taken, and returns the path it wrote. It never replaces an existing
// file, so two responses for one target (the same target listed twice with -sd,
// or a repeated scan into the same directory) each keep their own file.
func writeUniqueResultFile(dir, path string, data []byte, namer *storedResponseNamer) (string, error) {
	if err := fileutil.CreateFolder(dir); err != nil {
		return "", fmt.Errorf("could not create directory '%s': %w", dir, err)
	}

	basePath := strings.TrimSuffix(path, ".txt")
	// Start where the last response for this base path stopped instead of at
	// zero: every taken name costs one failed open, so a repeated response that
	// rescanned them all would cost the square of the repeat count. O_EXCL still
	// decides the name, so a file another scan left behind is skipped as before.
	for idx := namer.start(basePath); ; idx++ {
		targetPath := path
		if idx > 0 {
			targetPath = fmt.Sprintf("%s_%d.txt", basePath, idx)
		}

		f, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err == nil {
			_, writeErr := f.Write(data)
			closeErr := f.Close()
			if writeErr != nil || closeErr != nil {
				// The file is this call's own, and it is not the response: drop it so
				// a retry does not leave a truncated copy next to the good one.
				_ = os.Remove(targetPath)
			}
			if writeErr != nil {
				return "", fmt.Errorf("could not write file '%s': %w", targetPath, writeErr)
			}
			if closeErr != nil {
				return "", fmt.Errorf("could not close file '%s': %w", targetPath, closeErr)
			}
			namer.advance(basePath, idx+1)
			return targetPath, nil
		}
		if !os.IsExist(err) {
			return "", fmt.Errorf("could not create file '%s': %w", targetPath, err)
		}
	}
}

func (r *Runner) GetScanOpts() ScanOptions {
	return r.scanopts
}

// Process probes t, read as an input line is.
func (r *Runner) Process(t string, wg *syncutil.AdaptiveWaitGroup, protocol string, scanopts *ScanOptions, output chan Result) {
	if line, ok := r.inputOf(t); ok {
		r.process(line, wg, r.hp, protocol, scanopts, output)
	}
}

func (r *Runner) process(line targetLine, wg *syncutil.AdaptiveWaitGroup, hp *httpx.HTTPX, protocol string, scanopts *ScanOptions, output chan Result) {
	// attempts to set the workpool size to the number of threads
	if r.options.Threads > 0 && wg.Size != r.options.Threads {
		if err := wg.Resize(context.Background(), r.options.Threads); err != nil {
			gologger.Error().Msgf("Could not resize workpool: %s\n", err)
		}
	}

	r.processWith(line, func(work func()) {
		wg.Add()
		go func() {
			defer wg.Done()
			work()
		}()
	}, hp, protocol, scanopts, output, func() {
		if r.options.ShowStatistics {
			r.stats.IncrementCounter("hosts", 1)
		}
	})
}

// hostCounter reports a host once the probes it dispatched have finished: the
// work pool takes them long before they are sent, so a count taken when they are
// handed over says 100% while most of the scan has not started. report is nil
// for the probes derived from a host, which are not hosts of their own.
//
// pending starts at one for the dispatch loop, so it cannot reach zero while
// probes are still being handed over.
type hostCounter struct {
	pending atomic.Int64
	report  func()
}

func newHostCounter(report func()) *hostCounter {
	counter := &hostCounter{report: report}
	counter.pending.Store(1)
	return counter
}

// dispatched records one probe handed to the work pool.
func (c *hostCounter) dispatched() {
	c.pending.Add(1)
}

// finished records one probe that has run, or the dispatch loop handing over the
// last one, and reports the host when the count reaches zero.
func (c *hostCounter) finished() {
	if c.pending.Add(-1) == 0 && c.report != nil {
		c.report()
	}
}

// processWith probes line, handing each probe to run: the work pool runs it in
// a goroutine of its own, a probe found in a response runs it inline.
func (r *Runner) processWith(line targetLine, run func(work func()), hp *httpx.HTTPX, protocol string, scanopts *ScanOptions, output chan Result, countHost func()) {
	protocols := []string{protocol}
	if scanopts.NoFallback || protocol == httpx.HTTPandHTTPS {
		protocols = []string{httpx.HTTPS, httpx.HTTP}
	}

	for target := range r.targetsOf(hp, line) {
		// the probes of this target are counted as one host, whether it is an
		// input line, one of the addresses of a range or one path of a line
		counter := newHostCounter(countHost)
		runTarget := func(work func()) {
			counter.dispatched()
			run(func() {
				// a probe skipped after an output failure still completes the
				// host it belongs to
				defer counter.finished()
				// an interrupted target still counts as done, as the resume
				// checkpoint counts it; an output failure saves no checkpoint
				if r.Err() != nil {
					return
				}
				work()
			})
		}
		// if no custom ports specified then test the default ones
		if customport.Empty() {
			for _, method := range scanopts.Methods {
				for _, prot := range protocols {
					if r.Err() != nil {
						continue
					}
					// sleep for delay time
					time.Sleep(r.options.Delay)
					runTarget(func() {
						result := r.analyze(hp, prot, target, method, line, scanopts)
						output <- result
						if scanopts.TLSProbe && result.TLSData != nil {
							r.probeTLSNames(result, hp, prot, scanopts, output)
						}
						if scanopts.CSPProbe && result.CSPData != nil {
							r.probeCSPDomains(result, hp, prot, scanopts, output)
						}
					})
				}
			}
		}

		for port, wantedProtocolForPort := range customport.Snapshot() {
			// NoFallbackScheme overrides custom ports scheme
			// Example: httpx -u https://www.example.com -ports http:8080,https:443 --no-fallback-scheme
			// In this case, the requests will be created with the target scheme (ignoring the custom ports scheme)
			// Examples: https://www.example.com:8080 and https://www.example.com:443
			if scanopts.NoFallbackScheme {
				wantedProtocolForPort = protocol
			}
			wantedProtocols := []string{wantedProtocolForPort}
			if wantedProtocolForPort == httpx.HTTPandHTTPS {
				wantedProtocols = []string{httpx.HTTPS, httpx.HTTP}
			}
			for _, wantedProtocol := range wantedProtocols {
				for _, method := range scanopts.Methods {
					if r.Err() != nil {
						continue
					}
					// sleep for delay time
					time.Sleep(r.options.Delay)
					target := target
					runTarget(func() {
						if urlx, err := r.parseURL(target.Host); err != nil {
							gologger.Warning().Msgf("failed to update port of %v got %v", target.Host, err)
						} else {
							urlx.UpdatePort(fmt.Sprint(port))
							target.Host = urlx.String()
						}
						result := r.analyze(hp, wantedProtocol, target, method, line, scanopts)
						output <- result
						if scanopts.TLSProbe && result.TLSData != nil {
							r.probeTLSNames(result, hp, wantedProtocol, scanopts, output)
						}
						if scanopts.CSPProbe && result.CSPData != nil {
							r.probeCSPDomains(result, hp, wantedProtocol, scanopts, output)
						}
					})
				}
			}
		}
		counter.finished()
	}
}

// probeTLSNames probes the names of the certificate of result, for -tls-probe.
// The names are probed inline: the caller holds a slot of the work pool, and a
// probe that waited for a second one would never get it once every slot is held
// by a caller in the same wait.
func (r *Runner) probeTLSNames(result Result, hp *httpx.HTTPX, protocol string, scanopts *ScanOptions, output chan Result) {
	names := append(slices.Clone(result.TLSData.SubjectAN), result.TLSData.SubjectCN)
	for _, name := range names {
		if r.IsInterrupted() {
			return
		}
		if r.testAndSet(name) {
			r.processWith(targetLine{Target: name}, inline, hp, protocol, scanopts, output, nil)
		}
	}
}

// probeCSPDomains probes the domains of the CSP of result, for -csp-probe.
// scanopts is shared by every target, so only the copy given to the probes
// turns -csp-probe off, which stops them from probing their own CSP domains.
// The copy is a plain struct copy: ScanOptions.Clone leaves out some fields,
// such as ExcludeCDN and ProbeAllIPS, which the probes still need.
func (r *Runner) probeCSPDomains(result Result, hp *httpx.HTTPX, protocol string, scanopts *ScanOptions, output chan Result) {
	probeopts := *scanopts
	probeopts.CSPProbe = false
	domains := append(slices.Clone(result.CSPData.Domains), result.CSPData.Fqdns...)
	for _, domain := range domains {
		if r.IsInterrupted() {
			return
		}
		domain = cspProbeTarget(domain)
		if r.testAndSet(domain) {
			r.processWith(targetLine{Target: domain}, inline, hp, protocol, &probeopts, output, nil)
		}
	}
}

// cspProbeTarget brackets an ipv6 CSP host, which does not parse as a target
// without brackets.
func cspProbeTarget(domain string) string {
	if strings.Contains(domain, ":") && net.ParseIP(domain) != nil {
		return "[" + domain + "]"
	}
	return domain
}

// inline runs work in the goroutine of the caller.
func inline(work func()) { work() }

// targetsOf returns the targets of an input: the target of a line pinned to an
// ip, or the targets of a plain input.
func (r *Runner) targetsOf(hp *httpx.HTTPX, line targetLine) chan httpx.Target {
	if line.IP == "" {
		return r.targets(hp, line.Target)
	}
	results := make(chan httpx.Target, 1)
	results <- httpx.Target{Host: line.Target, CustomIP: line.IP}
	close(results)
	return results
}

// isVHostInput reports whether target is a vhost,ip input.
func isVHostInput(target string) bool {
	return !stringsutil.HasPrefixAny(target, "http://", "https://") && stringsutil.ContainsAny(target, ",")
}

// returns all the targets within a cidr range or the single target
func (r *Runner) targets(hp *httpx.HTTPX, target string) chan httpx.Target {
	results := make(chan httpx.Target)
	go func() {
		defer close(results)

		target = strings.TrimSpace(target)

		switch {
		case stringsutil.HasPrefixAny(target, "*", "."):
			// A valid target does not contain:
			// trim * and/or . (prefix) from the target to return the domain instead of wildcard
			target = stringsutil.TrimPrefixAny(target, "*", ".")
			if !r.testAndSet(target) {
				return
			}
			results <- httpx.Target{Host: target}
		case asn.IsASN(target):
			cidrIps, err := asn.GetIPAddressesAsStream(target)
			if err != nil {
				gologger.Warning().Msgf("Could not get ASN targets for '%s': %s\n", target, err)
				return
			}
			for ip := range cidrIps {
				results <- httpx.Target{Host: ip}
			}
		case iputil.IsCIDR(target):
			cidrIps, err := mapcidr.IPAddressesAsStream(target)
			if err != nil {
				return
			}
			for ip := range cidrIps {
				results <- httpx.Target{Host: ip}
			}
		case r.options.ProbeAllIPS:
			URL, err := r.parseURL(target)
			if err != nil {
				results <- httpx.Target{Host: target}
				return
			}
			ips, _, _, err := getDNSData(hp, URL.Hostname())
			if err != nil || len(ips) == 0 {
				results <- httpx.Target{Host: target}
				return
			}
			for _, ip := range ips {
				results <- httpx.Target{Host: target, CustomIP: ip}
			}
		case isVHostInput(target):
			idxComma := strings.Index(target, ",")
			results <- httpx.Target{Host: target[idxComma+1:], CustomHost: target[:idxComma]}
		default:
			results <- httpx.Target{Host: target}
		}
	}()
	return results
}

// pinnedKey returns key for a target that is not pinned, and key and ip
// joined by a NUL, which neither holds, for one pinned to ip, from a target
// line or -pa, as the ips of a host fail and respond independently.
func pinnedKey(key, ip string) string {
	if ip == "" {
		return key
	}
	return key + "\x00" + ip
}

// probeSend is one attempt's request and answer, built and sent in one place so
// that two schemes can be in flight at once.
type probeSend struct {
	req       *retryablehttp.Request
	resp      *httpx.Response
	err       error
	queryAuth []authx.KV
	authHdrs  []string
	// url and protocol are the ones this attempt used, so the attempt the rest of
	// analyze works from is the one it sends.
	url      *urlutil.URL
	protocol string
}

// alternateAllowed reports whether the policy lets the alternate scheme be
// sent. A portless input carries no port to compare, so the port the request
// will actually use comes from the scheme: behind a proxy the request reaches
// the target port the policy never saw, so the comparison has to be on the
// effective port rather than on the two explicit ones.
func (r *Runner) alternateAllowed(input, other *urlutil.URL) bool {
	if input == nil || other == nil {
		return false
	}
	// The scheme is checked before the same-port shortcut: a policy that denies
	// the alternate's scheme must not let it through because the port matches.
	if !r.policySchemeAllowed(other.Scheme) {
		return false
	}
	otherPort := effectivePort(other.URL)
	if otherPort == "" {
		return false
	}
	if otherPort == effectivePort(input.URL) {
		// The input check already covered this endpoint.
		return true
	}
	return r.endpointAllowed(other)
}

// policySchemeAllowed reports whether the policy's scheme lists allow scheme.
// Validate takes a host, so a policy that carries scheme lists never sees a
// scheme through it: the scheme has to be asked about on its own, the same way
// the port a portless input reaches is. The rule itself lives in httpx, which
// applies it to the unsafe requests and the pipeline probe.
func (r *Runner) policySchemeAllowed(scheme string) bool {
	if r.hp == nil || scheme == "" {
		return true
	}
	return httpx.SchemeAllowed(r.hp.NetworkPolicy, scheme)
}

// endpointAllowed reports whether the policy allows the endpoint a request to u
// will use. A portless url carries no port for the policy to check and the
// policy only looks at the ports it is given, so the port the request will
// actually use comes from the scheme and is checked on its own: the hostname
// rules match the whole argument, so an anchored allow rule such as
// ^example\.com$ only matches the bare host and has to keep matching it.
func (r *Runner) endpointAllowed(u *urlutil.URL) bool {
	if u == nil {
		return true
	}
	if !r.policySchemeAllowed(u.Scheme) {
		return false
	}
	if !r.hp.NetworkPolicy.Validate(u.Host) {
		return false
	}
	if u.Port() != "" {
		// The host argument already carried the port the request will use.
		return true
	}
	port, err := strconv.Atoi(effectivePort(u.URL))
	if err != nil {
		return true
	}
	return r.hp.NetworkPolicy.ValidatePort(port)
}

// policyDecision is what the network policy leaves of one attempt.
type policyDecision int

const (
	// policySend is an endpoint the policy allows.
	policySend policyDecision = iota
	// policySendOtherScheme is a denied endpoint whose other scheme is allowed:
	// the attempt is made on that scheme instead.
	policySendOtherScheme
	// policySkipAttempt is a denied endpoint that another attempt covers, so it
	// is dropped without an error rather than reported as a failed target.
	policySkipAttempt
	// policyBlockInput is a denied endpoint with nothing allowed to fall back on.
	policyBlockInput
)

// schemeAllowed reports whether the policy allows the endpoint u reaches when
// it is sent on scheme.
func (r *Runner) schemeAllowed(u *urlutil.URL, scheme string) bool {
	other := u.Clone()
	other.Scheme = scheme
	return r.endpointAllowed(other)
}

// fallbackAllowed reports whether the sequential scheme retry may send the other
// scheme for u. The retry moves to the other scheme's default port, which the
// policy may deny: it would then switch the attempt back to the scheme already
// used and send the same request a second time, so a request that changes state
// would act twice on the target.
func (r *Runner) fallbackAllowed(u *urlutil.URL, protocol string) bool {
	if u == nil {
		return false
	}
	return r.endpointAllowed(otherSchemeURL(u, protocol))
}

// otherScheme is the scheme the race and the sequential fallback try after
// protocol.
func otherScheme(protocol string) string {
	if protocol == httpx.HTTP {
		return httpx.HTTPS
	}
	return httpx.HTTP
}

// otherSchemeURL is u on the other scheme, on that scheme's default port when u
// named a default port. The alternate and the sequential fallback reach the
// other scheme's service rather than the port this attempt used, and the policy
// has to be asked about the port the request will actually use, so the url is
// built in one place for both.
func otherSchemeURL(u *urlutil.URL, protocol string) *urlutil.URL {
	if u == nil {
		return nil
	}
	other := otherScheme(protocol)
	otherURL := u.Clone()
	otherURL.Scheme = other
	if other == httpx.HTTP && otherURL.Port() == "443" {
		otherURL.UpdatePort("80")
	} else if other == httpx.HTTPS && otherURL.Port() == "80" {
		otherURL.UpdatePort("443")
	}
	return otherURL
}

// decidePolicy reports what may be sent for an attempt on protocol. A portless
// input carries no port for the policy to check, so the endpoint is resolved
// from the scheme. A guessed scheme that is denied falls back to the other one
// rather than dropping the input, an attempt another one covers is skipped
// quietly, and an input that named the denied scheme is blocked.
func (r *Runner) decidePolicy(protocol, inputScheme string, guessed bool, u *urlutil.URL) (string, policyDecision) {
	if r.endpointAllowed(u) {
		return protocol, policySend
	}
	other := otherScheme(protocol)
	// The other scheme is reached on its own default port, so that is the
	// endpoint the policy is asked about.
	if !r.endpointAllowed(otherSchemeURL(u, protocol)) {
		return protocol, policyBlockInput
	}
	switch {
	case guessed:
		// The host's scheme is unknown: the allowed scheme is the one tried.
		return other, policySendOtherScheme
	case inputScheme == protocol:
		// The input named the scheme the policy denies.
		return protocol, policyBlockInput
	default:
		// This attempt's scheme is not the input's: -probe, an upgrade, or the
		// scheme retry. The input's own attempt is the one that reports.
		return protocol, policySkipAttempt
	}
}

// probeTargetHost names the host:port a retry has to re-parse once a scheme race
// is over. The other scheme is tried on the other default port, so when that
// attempt is the one kept, a retry has to reach the port that was actually
// tried: the sequential scheme retry rewrote target.Host the same way.
func probeTargetHost(host string, tried *urlutil.URL) string {
	if tried == nil || tried.Port() == "" {
		return host
	}
	// The retry re-parses this, so the path and query the input carried have to
	// survive the port rewrite: a TLS upgrade of a plaintext 400 would otherwise
	// ask for "/" instead of the path that was asked.
	suffix := host
	// A scheme marker only counts before the path: an input that named its
	// scheme starts with it, while a "://" inside the path, the query or the
	// fragment is data, and a query may even begin with one.
	if i := strings.Index(suffix, "://"); i >= 0 && !strings.ContainsAny(suffix[:i], "/?#") {
		suffix = suffix[i+3:]
	} else {
		// a protocol-relative input names its host after the "//"
		suffix = strings.TrimPrefix(suffix, "//")
	}
	// A fragment is not a path, so its contents do not start one either.
	if i := strings.IndexAny(suffix, "/?#"); i >= 0 {
		suffix = suffix[i:]
	} else {
		suffix = ""
	}
	hostPort := net.JoinHostPort(tried.Hostname(), tried.Port())
	if tried.User != nil {
		// The request a retry builds takes its credentials from the url, so a
		// rewrite that dropped the userinfo would send the upgrade without them.
		hostPort = tried.User.String() + "@" + hostPort
	}
	return hostPort + suffix
}

// probeSchemes tries the guessed scheme and, when it has not answered by half the
// timeout, the other one as well, without cancelling the first. The guessed
// scheme's answer is the one kept when it comes: on a real host the other scheme
// is usually a redirect to it, so an answer that arrives first would report that
// redirect instead of the page. A host that answers nothing still costs one and a
// half timeouts rather than two.
func (r *Runner) probeSchemes(target httpx.Target, scanopts *ScanOptions, hp *httpx.HTTPX, method string, url *urlutil.URL, guessed, other string, timeout time.Duration) probeSend {
	// The guessed attempt takes its token before it starts and before the timer
	// runs: the wait for a token is not time the probe had, so it must not bring
	// the other scheme forward. With the wait counted, a scan whose threads queue
	// for tokens sends the other scheme for a host that is about to answer.
	if r.ratelimiter != nil {
		r.ratelimiter.Take()
	}
	guessedCh := make(chan probeSend, 1)
	go func() {
		guessedCh <- r.buildAndSend(context.Background(), target, scanopts, hp, method, url, guessed)
	}()

	otherURL := otherSchemeURL(url, guessed)
	// The other attempt's request and token wait share a context that ends when
	// the race discards it: a request still in flight when the guessed answer is
	// kept is cancelled instead of running on to its timeout and reading a body.
	otherCtx, stopOther := context.WithCancel(context.Background())
	otherKept := false
	defer func() {
		if !otherKept {
			stopOther()
		}
	}()
	// The alternate endpoint is gated the way the sequential retry in the merge
	// base was: -maxhr has to skip a host:port already known to be unresponsive,
	// and a failed alternate has to count against its own endpoint rather than
	// against the one the input named.
	otherHostPort := ""
	if otherURL.Host != "" {
		otherHostPort = pinnedKey(net.JoinHostPort(otherURL.Host, otherURL.Port()), target.CustomIP)
	}
	inputHostPort := pinnedKey(net.JoinHostPort(url.Host, url.Port()), target.CustomIP)
	otherGated := func() bool {
		if otherHostPort == "" || r.options.HostMaxErrors < 0 || !r.HostErrorsCache.Has(otherHostPort) {
			return false
		}
		numberOfErrors, err := r.HostErrorsCache.GetIFPresent(otherHostPort)
		return err == nil && numberOfErrors >= r.options.HostMaxErrors
	}
	otherCh := make(chan probeSend, 1)
	startOther := func() {
		if otherGated() {
			otherCh <- probeSend{err: errOtherGated}
			return
		}
		// The other scheme is tried on the other default port, which the policy
		// check on the input never saw: a policy that allows 443 and not 80 has
		// to stop the alternate rather than have the race reach around it.
		if !r.alternateAllowed(url, otherURL) {
			otherCh <- probeSend{err: errOtherNotAllowed}
			return
		}
		go func() {
			if r.ratelimiter != nil && r.ratelimiter.TakeContext(otherCtx) != nil {
				otherCh <- probeSend{err: errNoSchemeToken}
				return
			}
			otherCh <- r.buildAndSend(otherCtx, target, scanopts, hp, method, otherURL, other)
		}()
	}
	// A request that changes state must not be sent on both schemes: the
	// alternate is started at the half timeout only for methods a second send
	// cannot act twice for. For the others it waits for the guessed attempt to
	// fail, which is the order the merge base sent them in.
	raceOther := raceableMethod(method)

	timer := time.NewTimer(timeout / 2)
	defer timer.Stop()
	var guessedSend probeSend
	select {
	case guessedSend = <-guessedCh:
		// A failed attempt is not an answer: a guessed scheme that refuses
		// instantly says nothing about the other one, so the other one starts at
		// once instead of waiting out the half timeout.
		if guessedSend.err == nil {
			return guessedSend
		}
		startOther()
	case <-timer.C:
		if !raceOther {
			// The method is not safe to send twice: let the guessed attempt
			// finish, and only a failure starts the other one.
			guessedSend = <-guessedCh
			if guessedSend.err == nil {
				return guessedSend
			}
			startOther()
			break
		}
		startOther()
		// The guessed attempt keeps running with its own timeout, and its answer
		// is the one kept when it comes: a handshake that is only slower than the
		// half is still an answer, and it is the answer the target is reported on.
		guessedSend = <-guessedCh
		if guessedSend.err == nil {
			// The other attempt is the one discarded: stop it and wait for it to
			// return so it cannot outlive the scan and its client. A TLS grab it
			// started (-ztls -tls-grab) runs after its own request is done, with a
			// context of its own that stopping the request cannot end, so the
			// answer that is already decided is not held for it.
			stopOther()
			select {
			case <-otherCh:
			case <-time.After(discardedGrabGrace):
			}
			return guessedSend
		}
	}
	// The guessed scheme did not answer, so the other one's answer is the one to
	// report, whatever it is.
	otherSend := <-otherCh
	if errors.Is(otherSend.err, errNoSchemeToken) || errors.Is(otherSend.err, errOtherGated) || errors.Is(otherSend.err, errOtherNotAllowed) {
		// the other attempt was never sent: the race was over before it had a
		// token, or -maxhr already knows its endpoint is unresponsive. The guessed
		// attempt's failure is what the target reports.
		return guessedSend
	}
	// The caller records a failure of the endpoint the input named, so counting
	// the alternate here as well would count one failed race twice when both
	// schemes were tried on the same port.
	if otherSend.err != nil && otherHostPort != "" && otherHostPort != inputHostPort && r.options.HostMaxErrors >= 0 {
		r.recordHostError(otherHostPort)
	}
	otherKept = true
	return otherSend
}

// raceableMethod reports whether a request with method can be sent on both
// schemes without the server acting on it twice.
func raceableMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// discardedGrabGrace is how long a discarded attempt is waited for once it has
// been stopped. Its request ends at once, but a TLS grab it started runs with a
// context of its own and cannot be stopped with it, so the answer the race has
// already decided is not held for the whole grab timeout.
const discardedGrabGrace = 250 * time.Millisecond

// errNoSchemeToken reports an attempt that was never sent because the race it
// belonged to ended while it was still queued for a rate-limit token.
var errNoSchemeToken = errors.New("no rate-limit token for the other scheme")

// errOtherGated reports an attempt that was never sent because -maxhr already
// counts its endpoint as unresponsive.
var errOtherGated = errors.New("other scheme skipped as previously unresponsive")

// errOtherNotAllowed reports an attempt that was never sent because the network
// policy does not allow the port the other scheme is tried on.
var errOtherNotAllowed = errors.New("other scheme skipped by the network policy")

// buildAndSend builds the request for protocol on url and sends it. The attempt
// is bounded by the client timeout alone, as it is for a host whose scheme is
// already known, so a response the client timeout cut is still the answer.
func (r *Runner) buildAndSend(ctx context.Context, target httpx.Target, scanopts *ScanOptions, hp *httpx.HTTPX, method string, url *urlutil.URL, protocol string) probeSend {
	out := probeSend{url: url, protocol: protocol}
	ctx = httpx.WithHost(httpx.WithDialCancel(ctx), url.Hostname(), target.CustomIP)
	out.req, out.err = hp.NewRequestWithContext(ctx, method, url.String())
	if out.err != nil {
		return out
	}

	if target.CustomHost != "" {
		out.req.Host = target.CustomHost
	}

	if !scanopts.LeaveDefaultPorts {
		switch {
		case protocol == httpx.HTTP && strings.HasSuffix(out.req.Host, ":80"):
			out.req.Host = strings.TrimSuffix(out.req.Host, ":80")
		case protocol == httpx.HTTPS && strings.HasSuffix(out.req.Host, ":443"):
			out.req.Host = strings.TrimSuffix(out.req.Host, ":443")
		}
	}

	hp.SetCustomHeaders(out.req, hp.CustomHeaders)

	// Apply auth strategies if auth provider is configured
	if r.authProvider != nil {
		if strategies := r.authProvider.LookupURLX(url); len(strategies) > 0 {
			lastCookieHeader := -1
			if scanopts.Unsafe {
				// A -H Cookie line is a raw header key in unsafe mode. Merge it
				// before the auth strategies so a cookie strategy adds to that
				// one line, unless a header strategy sets Cookie itself, since
				// that would replace the merged header. In that case merge after
				// the last Cookie header strategy applies so its value and the
				// -H cookie stay on one line.
				for i, strategy := range strategies {
					hs, ok := strategy.(*authx.HeadersAuthStrategy)
					if !ok {
						continue
					}
					for _, header := range hs.Data.Headers {
						if strings.EqualFold(header.Key, "Cookie") {
							lastCookieHeader = i
							break
						}
					}
				}
				if lastCookieHeader == -1 {
					httpx.MergeUnsafeCookieHeaders(out.req.Header)
				}
			}
			before := out.req.Header.Clone()
			for i, strategy := range strategies {
				strategy.ApplyOnRR(out.req)
				if i == lastCookieHeader {
					httpx.MergeUnsafeCookieHeaders(out.req.Header)
				}
				if qs, ok := strategy.(*authx.QueryAuthStrategy); ok {
					out.queryAuth = append(out.queryAuth, qs.Data.Params...)
				}
			}
			for name, values := range out.req.Header {
				if slices.Equal(before[name], values) {
					continue
				}
				separator := ", "
				if strings.EqualFold(name, "Cookie") {
					separator = "; "
				}
				out.authHdrs = append(out.authHdrs, name+": "+strings.Join(values, separator))
			}
		}
	}

	if scanopts.Unsafe {
		// rawhttp frames and replays the body itself, and FrameUnsafeBody sizes
		// it without copying when the reader is seekable, so the body stays the
		// plain string reader here.
		if scanopts.RequestBody != "" {
			out.req.ContentLength = int64(len(scanopts.RequestBody))
			out.req.Body = httpx.StringBody(scanopts.RequestBody)
		} else {
			out.req.ContentLength = 0
			out.req.Body = nil
		}
	} else if err := httpx.SetRequestBody(out.req, scanopts.RequestBody); err != nil {
		// The retryable form keeps a reader and a GetBody, so a retry and a
		// 307/308 redirect send the body again instead of announcing a length
		// they no longer fill.
		out.err = err
		return out
	}

	// with rawhttp we should say to the server to close the connection, otherwise it will remain open
	if scanopts.Unsafe {
		out.req.Header.Add("Connection", "close")
	}
	out.resp, out.err = hp.Do(out.req, httpx.UnsafeOptions{})
	if r.options.ShowStatistics {
		r.stats.IncrementCounter("requests", 1)
	}
	return out
}

func (r *Runner) analyze(hp *httpx.HTTPX, protocol string, target httpx.Target, method string, input targetLine, scanopts *ScanOptions) Result {
	origInput := input.key()
	origProtocol := protocol
	if protocol == httpx.HTTPorHTTPS || protocol == httpx.HTTPandHTTPS {
		protocol = determineMostLikelySchemeOrder(target.Host)
	}
	retried := false
	// A host whose scheme is unknown is tried with the scheme that is most likely
	// for it, and the other one starts when that one has not answered by half the
	// -timeout: a connection that accepts and then never answers would hold the
	// whole -timeout before the fallback even started. Both attempts are in
	// flight from then on, and the guessed scheme's answer is the one kept when
	// it comes, so a host that answers late is reported on its own scheme.
	schemeRaced := false
	tlsUpgraded := false
	// The plaintext attempt is kept until an HTTPS one has actually succeeded.
	// URL is cloned because the retry rewrites its scheme in place, while the
	// restored value is used by downstream probes such as SupportHTTP2.
	var (
		keptResp     *httpx.Response
		keptReq      *retryablehttp.Request
		keptURL      *urlutil.URL
		keptProtocol string
	)
retry:
	if scanopts.VHostInput && target.CustomHost == "" {
		return Result{Input: origInput}
	}
	URL, err := r.parseURL(target.Host)
	if err != nil {
		return Result{URL: target.Host, Input: origInput, Err: err}
	}
	// The scheme the input itself named, empty for a bare host, before the
	// attempt's own scheme replaces it.
	inputScheme := URL.Scheme

	// check if we have to skip the host:port as a result of a previous failure
	hostPort := pinnedKey(net.JoinHostPort(URL.Host, URL.Port()), target.CustomIP)
	if r.options.HostMaxErrors >= 0 && r.HostErrorsCache.Has(hostPort) {
		numberOfErrors, err := r.HostErrorsCache.GetIFPresent(hostPort)
		if err == nil && numberOfErrors >= r.options.HostMaxErrors {
			return Result{URL: target.Host, Err: errors.New("skipping as previously unresponsive")}
		}
	}

	// check if the combination host:port should be skipped if belonging to a cdn
	skip, reason := r.skip(URL, target, origInput)
	if skip {
		return reason
	}

	URL.Scheme = protocol

	// The scheme is known now, so a portless input has a port the policy can be
	// asked about: without this the policy sees a bare host and a denied default
	// port is reached, through a proxy as well as directly.
	guessedScheme := origProtocol == httpx.HTTPorHTTPS || origProtocol == httpx.HTTPandHTTPS
	if chosen, decision := r.decidePolicy(protocol, inputScheme, guessedScheme, URL); decision != policySend {
		switch decision {
		case policySendOtherScheme:
			gologger.Debug().Msgf("Network policy denies %s for %s, trying %s\n", protocol, URL.Hostname(), chosen)
			// The other scheme is reached on its own default port, as the race and
			// the sequential fallback reach it: an explicit :80 or :443 moves with it.
			switchedPort := otherSchemeURL(URL, protocol).Port()
			protocol, URL.Scheme = chosen, chosen
			if switchedPort != URL.Port() {
				URL.UpdatePort(switchedPort)
				// The endpoint moved with the scheme, so the budget that counts is
				// the switched port's. Counting under the port the input named
				// gives a host listed on both :80 and :443 a second budget for the
				// one endpoint it is probed on, and skips the attempt on a budget
				// that was never spent.
				hostPort = pinnedKey(net.JoinHostPort(URL.Host, URL.Port()), target.CustomIP)
				if r.options.HostMaxErrors >= 0 && r.HostErrorsCache.Has(hostPort) {
					if numberOfErrors, err := r.HostErrorsCache.GetIFPresent(hostPort); err == nil && numberOfErrors >= r.options.HostMaxErrors {
						return Result{URL: target.Host, Err: errors.New("skipping as previously unresponsive")}
					}
				}
			}
			// The other scheme is the one the policy denies, so the sequential
			// fallback must not send it: it would replay a request that changes
			// state, on a scheme that is not allowed anyway.
			retried = true
		case policySkipAttempt:
			gologger.Debug().Msgf("Network policy denies %s for %s, this attempt is skipped\n", protocol, URL.Hostname())
			return Result{Input: origInput}
		default:
			gologger.Debug().Msgf("Skipping target due to network policy: %s:%s\n", URL.Hostname(), effectivePort(URL.URL))
			return Result{URL: target.Host, Input: origInput, Err: errors.New("target host is not allowed by network policy")}
		}
	}

	if !strings.Contains(target.Host, URL.Port()) {
		URL.TrimPort()
	}

	// retry with unsafe
	if err := URL.MergePath(scanopts.RequestURI, scanopts.Unsafe); err != nil {
		gologger.Debug().Msgf("failed to merge paths of url %v and %v", URL.String(), scanopts.RequestURI)
	}
	// Both schemes are tried at once for a host whose scheme is unknown, the
	// second one starting at the half timeout without cancelling the first, so the
	// race replaces the sequential scheme retry. Unsafe mode is left out, as its
	// requests go through rawhttp with no context of their own.
	var send probeSend
	if !schemeRaced && origProtocol == httpx.HTTPorHTTPS && r.options.Timeout > 0 && !scanopts.Unsafe {
		schemeRaced = true
		other := otherScheme(protocol)
		send = r.probeSchemes(target, scanopts, hp, method, URL, protocol, other, time.Duration(r.options.Timeout)*time.Second)
		// The other scheme is tried on the other default port. When it is the
		// attempt that answered, target.Host has to name the port that was tried,
		// because a retry below re-parses it: the 400 upgrade of a plaintext answer
		// goes back through the retry, and it has to reach the TLS service on the
		// port that answered rather than the one the input named. Only a port that
		// actually changed needs that: rewriting it otherwise drops the input's
		// path and query, which the upgrade then asks without.
		if send.protocol != protocol && send.url != nil && send.url.Port() != URL.Port() {
			target.Host = probeTargetHost(target.Host, send.url)
		}
		// Both schemes have had their own timeout by the time the race returns,
		// answered or not, so the sequential scheme retry has nothing left to do.
		retried = true
	} else {
		if r.ratelimiter != nil {
			r.ratelimiter.Take()
		}
		send = r.buildAndSend(context.Background(), target, scanopts, hp, method, URL, protocol)
	}
	URL, protocol = send.url, send.protocol
	req, resp, err := send.req, send.resp, send.err
	queryAuthParams, authHeaders := send.queryAuth, send.authHdrs
	if err != nil && req == nil {
		return Result{URL: URL.String(), Input: origInput, Err: err}
	}
	// Fall back to the response already in hand rather than asking again: a
	// transient or one-shot service may not answer a second time.
	if err != nil && keptResp != nil {
		resp, err, req, URL, protocol = keptResp, nil, keptReq, keptURL, keptProtocol
		keptResp, keptReq, keptURL = nil, nil, nil
	}
	// A 400 to a plaintext probe is a successful transaction, so the scheme
	// retry below never fires and a TLS-only port is reported as plain http.
	// Attempt HTTPS through the normal client path, which starts with the same
	// handshake: a port that does not speak TLS fails there and the response
	// kept above is restored. Unsafe mode bypasses the scheme retry entirely.
	if err == nil && !tlsUpgraded && !scanopts.Unsafe && origProtocol == httpx.HTTPorHTTPS &&
		protocol == httpx.HTTP && resp != nil && resp.StatusCode == http.StatusBadRequest &&
		r.schemeAllowed(URL, httpx.HTTPS) {
		keptResp, keptReq, keptURL, keptProtocol = resp, req, URL.Clone(), protocol
		protocol = httpx.HTTPS
		tlsUpgraded = true
		goto retry
	}
	var requestDump []byte
	if scanopts.Unsafe {
		// hp.Do consumed req.Body, so restore it before dumping
		if scanopts.RequestBody != "" {
			req.ContentLength = int64(len(scanopts.RequestBody))
			req.Body = httpx.StringBody(scanopts.RequestBody)
		}
		dumpHeaders, dumpBody, errDump := httpx.FrameUnsafeBody(req.Header, req.Body)
		if errDump != nil {
			return Result{URL: URL.String(), Input: origInput, Err: errDump}
		}
		requestDump, errDump = rawhttp.DumpRequestRaw(req.Method, req.String(), "", dumpHeaders, dumpBody, rawhttp.DefaultOptions)
		if errDump != nil {
			return Result{URL: URL.String(), Input: origInput, Err: errDump}
		}
		// DumpRequestRaw rewrites every LF in the dump to CRLF, body included,
		// so put the original body bytes back
		if scanopts.RequestBody != "" {
			converted := []byte(strings.ReplaceAll(scanopts.RequestBody, "\n", "\r\n"))
			if bytes.HasSuffix(requestDump, converted) {
				requestDump = append(requestDump[:len(requestDump)-len(converted)], scanopts.RequestBody...)
			}
		}
	} else {
		// Create a copy on the fly of the request body
		if scanopts.RequestBody != "" {
			req.ContentLength = int64(len(scanopts.RequestBody))
			req.Body = io.NopCloser(strings.NewReader(scanopts.RequestBody))
		}
		var errDump error
		requestDump, errDump = httputil.DumpRequestOut(req.Request, true)
		if errDump != nil {
			return Result{URL: URL.String(), Input: origInput, Err: errDump}
		}
		// The original req.Body gets modified indirectly by httputil.DumpRequestOut so we set it again to nil if it was empty
		// Otherwise redirects like 307/308 would fail (as they require the body to be sent along)
		if len(scanopts.RequestBody) == 0 {
			req.ContentLength = 0
			req.Body = nil
		}
	}
	// fix the final output url
	// query auth values are needed on the wire but stay out of the reported URL
	var rawURL string
	if r.options.Unsafe {
		rawURL = req.String()
	} else {
		u := *req.Request.URL
		rawFragment := u.Fragment
		u.Fragment, u.RawFragment = "", ""
		rawURL = u.String()
		if rawFragment != "" {
			rawURL += "#" + rawFragment
		}
	}
	fullURL := stripQueryAuth(rawURL, queryAuthParams)
	if parsedURL, errParse := r.parseURL(fullURL); errParse != nil {
		return Result{URL: URL.String(), Input: origInput, Err: errParse}
	} else if r.options.Unsafe {
		// unsafe mode keeps the path as sent on the wire
		if wireTarget := unsafeWireTarget(requestDump); wireTarget != "" && len(queryAuthParams) == 0 {
			fullURL = parsedURL.Scheme + "://" + parsedURL.Host + wireTarget
		} else {
			fullURL = parsedURL.String()
		}
	}

	chainQueryAuth := r.chainQueryAuthParams(resp, queryAuthParams)
	if len(queryAuthParams) > 0 {
		requestDump = []byte(stripQueryAuthFromDump(string(requestDump), queryAuthParams))
	}

	if r.options.Debug || r.options.DebugRequests {
		gologger.Info().Msgf("Dumped HTTP request for %s\n\n", fullURL)
		gologger.Print().Msgf("%s", string(requestDump))
	}
	if (r.options.Debug || r.options.DebugResponse) && resp != nil {
		gologger.Info().Msgf("Dumped HTTP response for %s\n\n", fullURL)
		gologger.Print().Msgf("%s", resp.Raw)
	}

	builder := &strings.Builder{}
	if scanopts.LeaveDefaultPorts {
		builder.WriteString(stringz.AddURLDefaultPort(fullURL))
	} else {
		builder.WriteString(stringz.RemoveURLDefaultPort(fullURL))
	}

	if r.options.Probe {
		builder.WriteString(" [")

		outputStatus := "SUCCESS"
		if err != nil {
			outputStatus = "FAILED"
		}

		if !scanopts.OutputWithNoColor && err != nil {
			builder.WriteString(aurora.Red(outputStatus).String())
		} else if !scanopts.OutputWithNoColor && err == nil {
			builder.WriteString(aurora.Green(outputStatus).String())
		} else {
			builder.WriteString(outputStatus)
		}

		builder.WriteRune(']')
	}
	if err != nil {
		if errors.Is(err, httpx.ErrPinnedThroughProxy) {
			r.pinnedProxyWarning.Do(func() {
				gologger.Error().Msgf("Targets pinned to an ip, by a target line or -pa, cannot be probed through the proxy of HTTP_PROXY or HTTPS_PROXY, which resolves the host itself: add their hosts to NO_PROXY\n")
			})
		}
		errString := ""
		errString = err.Error()
		splitErr := strings.Split(errString, ":")
		errString = strings.TrimSpace(splitErr[len(splitErr)-1])

		// The fallback endpoint may be one the policy denies. The retry would
		// then be switched back to the scheme this attempt already used, and the
		// same request would go out twice: only a scheme the policy allows is
		// retried.
		if !retried && origProtocol == httpx.HTTPorHTTPS && r.fallbackAllowed(URL, protocol) {
			// switch protocol and adjust the port accordingly: the fallback
			// reaches the other scheme's default port, and a retry re-parses
			// target.Host, so it has to name the port that is tried.
			fallback := otherSchemeURL(URL, protocol)
			if fallback.Port() != URL.Port() {
				target.Host = probeTargetHost(target.Host, fallback)
			}
			URL, protocol = fallback, fallback.Scheme
			retried = true
			goto retry
		}

		// mark the host:port as failed to avoid further checks
		if r.options.HostMaxErrors >= 0 {
			r.recordHostError(hostPort)
		}

		if r.options.Probe {
			// the pinned ip tells apart the failures of the ips of a host
			if target.CustomIP != "" {
				_, _ = fmt.Fprintf(builder, " [%s]", target.CustomIP)
			}
			return Result{URL: URL.String(), Input: origInput, Timestamp: time.Now(), Err: err, Failed: err != nil, Error: errString, HostIP: target.CustomIP, str: builder.String()}
		} else {
			return Result{URL: URL.String(), Input: origInput, Timestamp: time.Now(), Err: err}
		}
	}

	if scanopts.OutputStatusCode {
		builder.WriteString(" [")
		setColor := func(statusCode int) {
			if !scanopts.OutputWithNoColor {
				// Color the status code based on its value
				switch {
				case statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices:
					builder.WriteString(aurora.Green(strconv.Itoa(statusCode)).String())
				case statusCode >= http.StatusMultipleChoices && statusCode < http.StatusBadRequest:
					builder.WriteString(aurora.Yellow(strconv.Itoa(statusCode)).String())
				case statusCode >= http.StatusBadRequest && statusCode < http.StatusInternalServerError:
					builder.WriteString(aurora.Red(strconv.Itoa(statusCode)).String())
				case statusCode >= http.StatusInternalServerError:
					builder.WriteString(aurora.Bold(aurora.Yellow(strconv.Itoa(statusCode))).String())
				default:
					builder.WriteString(strconv.Itoa(statusCode))
				}
			} else {
				builder.WriteString(strconv.Itoa(statusCode))
			}
		}
		for i, chainItem := range resp.Chain {
			setColor(chainItem.StatusCode)
			if i != len(resp.Chain)-1 {
				builder.WriteRune(',')
			}
		}
		if r.options.Unsafe {
			setColor(resp.StatusCode)
		}
		builder.WriteRune(']')
	}

	location := stripQueryAuth(resp.GetHeader("Location"), chainQueryAuth)
	if scanopts.OutputLocation {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(location).String())
		} else {
			builder.WriteString(location)
		}
		builder.WriteRune(']')
	}

	if scanopts.OutputMethod {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(method).String())
		} else {
			builder.WriteString(method)
		}
		builder.WriteRune(']')
	}

	if scanopts.OutputContentLength {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(strconv.Itoa(resp.ContentLength)).String())
		} else {
			builder.WriteString(strconv.Itoa(resp.ContentLength))
		}
		builder.WriteRune(']')
	}

	if scanopts.OutputContentType {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(resp.GetHeaderPart("Content-Type", ";")).String())
		} else {
			builder.WriteString(resp.GetHeaderPart("Content-Type", ";"))
		}
		builder.WriteRune(']')
	}

	var title string
	var generator string
	if httpx.CanHaveTitleTag(resp.GetHeaderPart("Content-Type", ";")) {
		title = httpx.ExtractTitle(resp)
		generator = httpx.ExtractGenerator(resp)
	}

	if scanopts.OutputTitle && title != "" {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Cyan(title).String())
		} else {
			builder.WriteString(title)
		}
		builder.WriteRune(']')
	}

	var bodyPreview string
	if r.options.ResponseBodyPreviewSize > 0 && resp != nil {
		bodyPreview = string(resp.Data)
		if stringsutil.EqualFoldAny(r.options.StripFilter, "html", "xml") {
			bodyPreview = r.hp.Sanitize(bodyPreview, true, true)
		} else {
			bodyPreview = strings.ReplaceAll(bodyPreview, "\n", "\\n")
			bodyPreview = httputilz.NormalizeSpaces(bodyPreview)
		}
		// trim before truncating, so leading space does not use up the limit
		bodyPreview = strings.TrimSpace(bodyPreview)
		if len(bodyPreview) > r.options.ResponseBodyPreviewSize {
			runes := 0
			for i := range bodyPreview {
				if runes == r.options.ResponseBodyPreviewSize {
					bodyPreview = bodyPreview[:i]
					break
				}
				runes++
			}
		}
		bodyPreview = strings.TrimSpace(bodyPreview)
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Blue(bodyPreview).String())
		} else {
			builder.WriteString(bodyPreview)
		}
		builder.WriteRune(']')
	}

	serverHeader := resp.GetHeader("Server")
	if scanopts.OutputServerHeader {
		_, _ = fmt.Fprintf(builder, " [%s]", serverHeader)
	}

	var (
		serverResponseRaw  string
		request            string
		rawResponseHeaders string
		responseHeaders    map[string]interface{}
		linkRequest        []NetworkRequest
	)

	if scanopts.ResponseHeadersInStdout {
		responseHeaders = normalizeHeaders(resp.Headers)
	}

	// The body is only copied into a string where one is read: the copy costs
	// the whole body, and the common path never needs it.
	var respData string
	if r.ditClassifier != nil {
		respData = responseBodyString(resp, r.options.NoDecode)
	}

	if scanopts.ResponseInStdout || r.options.OutputMatchCondition != "" || r.options.OutputFilterCondition != "" {
		serverResponseRaw = responseBodyString(resp, r.options.NoDecode)
		request = string(requestDump)
		responseHeaders = normalizeHeaders(resp.Headers)
		rawResponseHeaders = resp.RawHeaders
	} else if scanopts.Base64ResponseInStdout {
		serverResponseRaw = stringz.Base64([]byte(responseBodyString(resp, r.options.NoDecode)))
		request = stringz.Base64(requestDump)
		responseHeaders = normalizeHeaders(resp.Headers)
		rawResponseHeaders = stringz.Base64([]byte(resp.RawHeaders))
	}

	// check for virtual host
	isvhost := false
	if scanopts.VHost {
		if r.ratelimiter != nil {
			r.ratelimiter.Take()
		}
		isvhost, _ = hp.IsVirtualHost(req, httpx.UnsafeOptions{})
		if isvhost {
			builder.WriteString(" [vhost]")
		}
	}

	// web socket
	isWebSocket := isWebSocket(resp)
	if scanopts.OutputWebSocket && isWebSocket {
		builder.WriteString(" [websocket]")
	}

	pipeline := false
	if scanopts.Pipeline {
		port := 0
		if portStr := URL.Port(); portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil {
				port = p
			}
		}
		if r.ratelimiter != nil {
			r.ratelimiter.Take()
		}
		pipeline = hp.SupportPipeline(protocol, method, URL.Host, port)
		if pipeline {
			builder.WriteString(" [pipeline]")
		}
		if r.options.ShowStatistics {
			r.stats.IncrementCounter("requests", 1)
		}
	}

	var http2 bool
	// if requested probes for http2
	if scanopts.HTTP2Probe {
		if r.ratelimiter != nil {
			r.ratelimiter.Take()
		}
		http2 = hp.SupportHTTP2(protocol, method, URL.String())
		if http2 {
			builder.WriteString(" [http2]")
		}
		if r.options.ShowStatistics {
			r.stats.IncrementCounter("requests", 1)
		}
	}

	var ip string
	if target.CustomIP != "" {
		ip = target.CustomIP
	} else {
		if onlyHost, _, err := net.SplitHostPort(URL.Host); err == nil && iputil.IsIP(onlyHost) {
			ip = onlyHost
		} else {
			// the ip this request was dialed to or, if it was not dialed to
			// its host, as through a proxy, the last ip the dialer dialed to
			// the host, which may be another request's
			ip = httpx.DialedIP(req.Context())
			if ip == "" {
				ip = hp.Dialer.GetDialedIP(URL.Host)
			}
			if ip == "" {
				ip = hp.Dialer.GetDialedIP(onlyHost)
			}
		}
	}

	var asnResponse *AsnResponse
	if r.options.Asn {
		results, _ := asnmap.DefaultClient.GetData(ip)
		if len(results) > 0 {
			var cidrs []string
			ipnets, _ := asnmap.GetCIDR(results)
			for _, ipnet := range ipnets {
				cidrs = append(cidrs, ipnet.String())
			}
			asnResponse = &AsnResponse{
				AsNumber:  fmt.Sprintf("AS%v", results[0].ASN),
				AsName:    results[0].Org,
				AsCountry: results[0].Country,
				AsRange:   cidrs,
			}
			builder.WriteString(" [")
			if !scanopts.OutputWithNoColor {
				builder.WriteString(aurora.Magenta(asnResponse.String()).String())
			} else {
				builder.WriteString(asnResponse.String())
			}
			builder.WriteRune(']')
		}
	}

	if scanopts.OutputIP || scanopts.ProbeAllIPS || target.CustomIP != "" {
		_, _ = fmt.Fprintf(builder, " [%s]", ip)
	}

	var onlyHost string
	onlyHost, _, err = net.SplitHostPort(URL.Host)
	if err != nil {
		onlyHost = URL.Host
	}
	var allIps, cnames, resolvers []string
	// like curl --resolve, a target line gives the ip of its host, which is
	// not resolved
	if input.IP == "" {
		allIps, cnames, resolvers, err = getDNSData(hp, onlyHost)
		if err != nil {
			allIps = append(allIps, ip)
		}
	}

	var ips4, ips6 []string
	for _, ip := range allIps {
		switch {
		case iputil.IsIPv4(ip):
			ips4 = append(ips4, ip)
		case iputil.IsIPv6(ip):
			ips6 = append(ips6, ip)
		}
	}

	if scanopts.OutputCName && len(cnames) > 0 {
		// Print only the first CNAME (full list in json)
		_, _ = fmt.Fprintf(builder, " [%s]", cnames[0])
	}

	isCDN, cdnName, cdnType, err := hp.CdnCheck(ip)
	if scanopts.OutputCDN == "true" && isCDN && err == nil {
		_, _ = fmt.Fprintf(builder, " [%s]", cdnName)
	}

	if scanopts.OutputResponseTime {
		_, _ = fmt.Fprintf(builder, " [%s]", resp.Duration)
	}

	technologyDetails := make(map[string]wappalyzer.AppInfo)
	var technologies []string
	if scanopts.TechDetect {
		usedRuntimeDetection := false
		contentType, _, contentTypeErr := mime.ParseMediaType(http.Header(resp.Headers).Get("Content-Type"))
		if scanopts.TechDetectRuntime && r.browser != nil && method == http.MethodGet && target.CustomIP == "" && target.CustomHost == "" &&
			(resp.StatusCode < 300 || resp.StatusCode >= 400) &&
			contentTypeErr == nil && (contentType == "text/html" || contentType == "application/xhtml+xml") {
			runtimeMatches, err := r.fingerprintTechnologiesWithRuntime(req.String(), append(slices.Clone(r.options.CustomHeaders), authHeaders...), resp.Headers, resp.Data, scanopts.ScreenshotTimeout, scanopts.ScreenshotIdle)
			if err != nil && len(queryAuthParams) > 0 {
				// Browser errors can include the authenticated URL.
				gologger.Warning().Msgf("Could not run runtime technology detection '%s'", fullURL)
			} else if err != nil {
				gologger.Warning().Msgf("Could not run runtime technology detection '%s': %s", fullURL, err)
			}
			// on collection errors runtimeMatches still holds passive and partial runtime matches;
			// it is empty only when navigation failed, in which case we fall back to passive detection
			if len(runtimeMatches) > 0 {
				for match := range runtimeMatches {
					technologies = append(technologies, match)
					if info, ok := r.technologyInfo(match); ok {
						technologyDetails[match] = info
					}
				}
				usedRuntimeDetection = true
			}
		}
		if !usedRuntimeDetection {
			matches := r.wappalyzer.FingerprintWithInfo(resp.Headers, resp.Data)
			for match, data := range matches {
				technologies = append(technologies, match)
				technologyDetails[match] = data
			}
		}
	}

	var extractRegex []string
	// extract regex
	var extractResult = map[string][]string{}
	if scanopts.extractRegexps != nil {
		// sorted so the output and extract_regex do not depend on map order
		regexes := make([]string, 0, len(scanopts.extractRegexps))
		for regex := range scanopts.extractRegexps {
			regexes = append(regexes, regex)
		}
		sort.Strings(regexes)
		for _, regex := range regexes {
			matches := customextract.FindAll(scanopts.extractRegexps[regex], string(resp.Raw))
			if len(matches) > 0 {
				matches = sliceutil.Dedupe(matches)
				builder.WriteString(" [" + strings.Join(matches, ",") + "]")
				extractResult[regex] = matches
				extractRegex = append(extractRegex, matches...)
			}
		}
	}

	var rawFinalURL, finalURL string
	if resp.HasChain() {
		// Populate finalURL with the last URL in the chain, but just print it out in CLI mode if OutputLocation is set.
		// This way, we can still use the finalURL in JSON output.
		rawFinalURL = resp.GetChainLastURL()
		finalURL = stripQueryAuth(rawFinalURL, chainQueryAuth)
		if scanopts.OutputLocation {
			builder.WriteString(" [")
			if !scanopts.OutputWithNoColor {
				builder.WriteString(aurora.Magenta(finalURL).String())
			} else {
				builder.WriteString(finalURL)
			}
			builder.WriteRune(']')
		}
	}

	var faviconMMH3, faviconMD5, faviconPath, faviconURL string
	var faviconData []byte
	if scanopts.Favicon {
		var err error
		faviconMMH3, faviconMD5, faviconPath, faviconData, faviconURL, err = r.HandleFaviconHash(hp, req, resp.Data, rawFinalURL, true)
		faviconURL = stripQueryAuth(faviconURL, chainQueryAuth)
		if err == nil {
			// -mfc and -ffc compute the hash to filter on it, but only -favicon
			// asks for it in the output
			if r.options.Favicon {
				builder.WriteString(" [")
				if !scanopts.OutputWithNoColor {
					builder.WriteString(aurora.Magenta(faviconMMH3).String())
				} else {
					builder.WriteString(faviconMMH3)
				}
				builder.WriteRune(']')
			}
		} else {
			gologger.Warning().Msgf("could not calculate favicon hash for path %v : %s", faviconPath, err)
		}
	}

	stripQueryAuthFromChain(resp.Chain, chainQueryAuth)

	hashesMap := make(map[string]interface{})
	if scanopts.Hashes != "" {
		hs := strings.Split(scanopts.Hashes, ",")
		outputHashes := !(r.options.JSONOutput || r.options.OutputAll) //nolint
		if outputHashes {
			builder.WriteString(" [")
		}
		for index, hashType := range hs {
			var (
				hashHeader, hashBody string
			)
			hashType = strings.ToLower(hashType)
			switch hashType {
			case "md5":
				hashBody = hashes.Md5(resp.Data)
				hashHeader = hashes.Md5([]byte(resp.RawHeaders))
			case "mmh3":
				hashBody = hashes.Mmh3(resp.Data)
				hashHeader = hashes.Mmh3([]byte(resp.RawHeaders))
			case "sha1":
				hashBody = hashes.Sha1(resp.Data)
				hashHeader = hashes.Sha1([]byte(resp.RawHeaders))
			case "sha256":
				hashBody = hashes.Sha256(resp.Data)
				hashHeader = hashes.Sha256([]byte(resp.RawHeaders))
			case "sha512":
				hashBody = hashes.Sha512(resp.Data)
				hashHeader = hashes.Sha512([]byte(resp.RawHeaders))
			case "simhash":
				hashBody = hashes.Simhash(resp.Data)
				hashHeader = hashes.Simhash([]byte(resp.RawHeaders))
			}
			if hashBody != "" {
				hashesMap[fmt.Sprintf("body_%s", hashType)] = hashBody
				hashesMap[fmt.Sprintf("header_%s", hashType)] = hashHeader
				if outputHashes {
					if !scanopts.OutputWithNoColor {
						builder.WriteString(aurora.Magenta(hashBody).String())
					} else {
						builder.WriteString(hashBody)
					}
					if index != len(hs)-1 {
						builder.WriteString(",")
					}
				}
			}
		}
		if outputHashes {
			builder.WriteRune(']')
		}
	}
	if scanopts.OutputLinesCount {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(resp.Lines).String())
		} else {
			_, _ = fmt.Fprintf(builder, "%d", resp.Lines)
		}
		builder.WriteRune(']')
	}
	jarmhash := ""
	if r.options.Jarm {
		// jarm opens its own connections, so it takes the same route as the
		// request: through the proxy when one applies to this URL. A proxy that
		// cannot be built is not a reason to connect directly, since the
		// handshakes would then leave from this machine, so the fingerprint is
		// skipped instead.
		jarmDialer, err := r.hp.ProbeDialer(fullURL)
		if err != nil {
			// the error is not printed: a proxy url that does not parse is
			// quoted in it, with its password
			gologger.Debug().Msgf("jarm skipped for %s: could not build the probe dialer\n", fullURL)
			jarmDialer = nil
		}
		if jarmDialer != nil {
			jarmhash = jarm.Jarm(jarmDialer, fullURL, r.options.Timeout)
		}
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(jarmhash).String())
		} else {
			_, _ = fmt.Fprintf(builder, "%s", jarmhash)
		}
		builder.WriteRune(']')
	}
	if scanopts.OutputWordsCount {
		builder.WriteString(" [")
		if !scanopts.OutputWithNoColor {
			builder.WriteString(aurora.Magenta(resp.Words).String())
		} else {
			_, _ = fmt.Fprintf(builder, "%d", resp.Words)
		}
		builder.WriteRune(']')
	}

	// store responses or chain in directory
	domainFile := pinnedKey(method+":"+URL.EscapedString(), target.CustomIP)
	hash := hashes.Sha1([]byte(domainFile))
	domainResponseFile := fmt.Sprintf("%s.txt", hash)
	hostFilename := strings.ReplaceAll(URL.Host, ":", "_")

	domainResponseBaseDir := filepath.Join(scanopts.StoreResponseDirectory, "response")
	responseBaseDir := filepath.Join(domainResponseBaseDir, hostFilename)

	var responsePath, fileNameHash string
	// store response — when matchers/filters are active, defer writing to the
	// output loop so only matched responses are persisted to disk.
	if scanopts.StoreResponse || scanopts.StoreChain {
		fileNameHash = hash

		if !r.options.HasMatcherOrFilter() {
			if r.options.OmitBody {
				resp.Raw = resp.RawHeaders
			}
			// URL.EscapedString returns that can be used as filename
			respRaw := resp.Raw
			reqRaw := requestDump
			if len(respRaw) > scanopts.MaxResponseBodySizeToSave {
				respRaw = respRaw[:scanopts.MaxResponseBodySizeToSave]
			}
			data := reqRaw
			if scanopts.StoreChain && resp.HasChain() {
				data = append(data, append([]byte("\n"), []byte(resp.GetChain())...)...)
			}
			data = append(data, respRaw...)
			data = append(data, []byte("\n\n\n")...)
			data = append(data, []byte(fullURL)...)
			// responsePath stays empty unless the write succeeds: the output loop
			// reads it to know the response is on disk, and a path for a file that
			// was never written would hide the failure from it.
			requestedPath := fileutilz.AbsPathOrDefault(filepath.Join(responseBaseDir, domainResponseFile))
			storedPath, storeErr := writeUniqueResultFile(responseBaseDir, requestedPath, data, &r.storeNamer)
			if storeErr != nil {
				gologger.Error().Msgf("%s", storeErr)
			} else {
				fileNameHash = strings.TrimSuffix(filepath.Base(storedPath), ".txt")
				responsePath = storedPath
			}
		}
	}

	parsed, err := r.parseURL(fullURL)
	if err != nil {
		return Result{URL: fullURL, Input: origInput, Err: errors.Wrap(err, "could not parse url")}
	}

	finalPort := parsed.Port()
	if finalPort == "" {
		if parsed.Scheme == "http" {
			finalPort = "80"
		} else {
			finalPort = "443"
		}
	}
	finalPath := parsed.RequestURI()
	if finalPath == "" {
		finalPath = "/"
	}
	var chainStatusCodes []int
	if resp.HasChain() {
		chainStatusCodes = append(chainStatusCodes, resp.GetChainStatusCodes()...)
	}
	var chainItems []httpx.ChainItem
	if scanopts.ChainInStdout && resp.HasChain() {
		chainItems = append(chainItems, resp.GetChainAsSlice()...)
	}

	// screenshot
	var (
		screenshotBytes []byte
		headlessBody    string
	)
	var pHash uint64
	if scanopts.Screenshot {
		var err error
		screenshotBytes, headlessBody, linkRequest, err = r.browser.ScreenshotWithBody(
			fullURL,
			scanopts.ScreenshotTimeout,
			scanopts.ScreenshotIdle,
			r.options.CustomHeaders,
			scanopts.IsScreenshotFullPage(),
			r.options.JavascriptCodes,
		)
		if err != nil {
			gologger.Warning().Msgf("Could not take screenshot '%s': %s", fullURL, err)
		} else {
			pHash, err = calculatePerceptionHash(screenshotBytes)
			if err != nil {
				gologger.Warning().Msgf("%v: %s", err, fullURL)
			}

			// As we now have headless body, we can also use it for detecting
			// more technologies in the response. This is a quick trick to get
			// more detected technologies.
			if techDetectRequired(r.options) {
				moreMatches := r.wappalyzer.FingerprintWithInfo(resp.Headers, []byte(headlessBody))
				for match, data := range moreMatches {
					technologies = append(technologies, match)
					technologyDetails[match] = data
				}
				technologies = sliceutil.Dedupe(technologies)
			}
		}
		if scanopts.NoHeadlessBody {
			headlessBody = ""
		}
	}

	if scanopts.TechDetect && len(technologies) > 0 {
		sort.Strings(technologies)
		technologies := strings.Join(technologies, ",")
		// only print to console if tech-detect flag is enabled
		// scanopts.TechDetect implicitly enabled for json , csv and asset-upload
		if r.options.TechDetect {
			builder.WriteString(" [")
			if !scanopts.OutputWithNoColor {
				builder.WriteString(aurora.Magenta(technologies).String())
			} else {
				builder.WriteString(technologies)
			}
			builder.WriteRune(']')
		}
	}

	var cpeMatches []CPEInfo
	if r.cpeDetector != nil {
		cpeMatches = r.cpeDetector.Detect(title, string(resp.Data), faviconMMH3)
		cpeMatches = EnrichCPEVersions(cpeMatches, technologies)
		if len(cpeMatches) > 0 && r.options.CPEDetect {
			for _, cpe := range cpeMatches {
				builder.WriteString(" [")
				if !scanopts.OutputWithNoColor {
					builder.WriteString(aurora.Cyan(cpe.CPE).String())
				} else {
					builder.WriteString(cpe.CPE)
				}
				builder.WriteRune(']')
			}
		}
	}

	var wpInfo *WordPressInfo
	if r.wpDetector != nil {
		wpInfo = r.wpDetector.Detect(string(resp.Data))
		if wpInfo.HasData() && r.options.WordPress {
			if len(wpInfo.Plugins) > 0 {
				builder.WriteString(" [")
				if !scanopts.OutputWithNoColor {
					builder.WriteString(aurora.Green("wp-plugins:" + strings.Join(wpInfo.Plugins, ",")).String())
				} else {
					builder.WriteString("wp-plugins:" + strings.Join(wpInfo.Plugins, ","))
				}
				builder.WriteRune(']')
			}
			if len(wpInfo.Themes) > 0 {
				builder.WriteString(" [")
				if !scanopts.OutputWithNoColor {
					builder.WriteString(aurora.Green("wp-themes:" + strings.Join(wpInfo.Themes, ",")).String())
				} else {
					builder.WriteString("wp-themes:" + strings.Join(wpInfo.Themes, ","))
				}
				builder.WriteRune(']')
			}
		}
	}

	result := Result{
		Timestamp:         time.Now(),
		Request:           request,
		LinkRequest:       linkRequest,
		ResponseHeaders:   responseHeaders,
		RawHeaders:        rawResponseHeaders,
		Scheme:            parsed.Scheme,
		Port:              finalPort,
		Path:              finalPath,
		Raw:               resp.Raw,
		URL:               fullURL,
		Input:             origInput,
		ContentLength:     resp.ContentLength,
		ChainStatusCodes:  chainStatusCodes,
		Chain:             chainItems,
		StatusCode:        resp.StatusCode,
		Location:          location,
		ContentType:       resp.GetHeaderPart("Content-Type", ";"),
		Title:             title,
		Generator:         generator,
		str:               builder.String(),
		VHost:             isvhost,
		WebServer:         serverHeader,
		ResponseBody:      serverResponseRaw,
		BodyPreview:       bodyPreview,
		WebSocket:         isWebSocket,
		TLSData:           resp.TLSData,
		CSPData:           resp.CSPData,
		Pipeline:          pipeline,
		HTTP2:             http2,
		Method:            method,
		Host:              parsed.Hostname(),
		HostIP:            ip,
		A:                 ips4,
		AAAA:              ips6,
		CNAMEs:            cnames,
		CDN:               isCDN,
		CDNName:           cdnName,
		CDNType:           cdnType,
		ResponseTime:      resp.Duration.String(),
		Technologies:      technologies,
		FinalURL:          finalURL,
		FavIconMMH3:       faviconMMH3,
		FavIconMD5:        faviconMD5,
		FaviconPath:       faviconPath,
		FaviconURL:        faviconURL,
		Hashes:            hashesMap,
		Extracts:          extractResult,
		JarmHash:          jarmhash,
		Lines:             resp.Lines,
		Words:             resp.Words,
		ASN:               asnResponse,
		ExtractRegex:      extractRegex,
		ScreenshotBytes:   screenshotBytes,
		HeadlessBody:      headlessBody,
		KnowledgeBase:     r.classifyPage(headlessBody, respData, pHash),
		TechnologyDetails: technologyDetails,
		Resolvers:         resolvers,
		RequestRaw:        requestDump,
		Response:          resp,
		FaviconData:       faviconData,
		FileNameHash:      fileNameHash,
		CPE:               cpeMatches,
		WordPress:         wpInfo,
	}
	if resp.BodyDomains != nil {
		result.Fqdns = resp.BodyDomains.Fqdns
		result.Domains = resp.BodyDomains.Domains
	}
	// The analyze step stored the response itself when no matcher or filter was
	// active; the output loop reads this to know it must not store it again.
	result.StoredResponsePath = responsePath
	if r.options.Trace {
		result.Trace = req.TraceInfo
	}
	return result
}

func (r *Runner) skip(URL *urlutil.URL, target httpx.Target, origInput string) (bool, Result) {
	if r.skipCDNPort(URL.Hostname(), target.CustomIP, URL.Port()) {
		gologger.Debug().Msgf("Skipping cdn target: %s:%s\n", URL.Host, URL.Port())
		return true, Result{URL: target.Host, Input: origInput, Err: errors.New("cdn target only allows ports 80 and 443")}
	}

	if !r.hp.NetworkPolicy.Validate(URL.Host) {
		gologger.Debug().Msgf("Skipping target due to network policy: %s\n", URL.Hostname())
		return true, Result{URL: target.Host, Input: origInput, Err: errors.New("target host is not allowed by network policy")}
	}

	return false, Result{}
}

func calculatePerceptionHash(screenshotBytes []byte) (uint64, error) {
	reader := bytes.NewReader(screenshotBytes)
	img, _, err := image.Decode(reader)
	if err != nil {
		return 0, errors.Wrap(err, "failed to decode screenshot")

	}

	pHash, err := goimagehash.PerceptionHash(img)
	if err != nil {
		return 0, errors.Wrap(err, "failed to calculate perceptual hash")
	}

	return pHash.GetHash(), nil
}

func (r *Runner) HandleFaviconHash(hp *httpx.HTTPX, req *retryablehttp.Request, currentResp []byte, finalURL string, defaultProbe bool) (string, string, string, []byte, string, error) {
	// Check if current URI is ending with .ico => use current body without additional requests
	if path.Ext(req.Path) == ".ico" {
		mmh3, md5h, err := r.calculateFaviconHashWithRaw(currentResp)
		return mmh3, md5h, req.Path, currentResp, req.String(), err
	}

	// Parse HTML: collect <link rel="...icon..."> hrefs + optional <base href>
	hrefs, baseHref, err := extractPotentialFavIconsURLs(currentResp)
	if err != nil {
		return "", "", "", nil, "", err
	}

	// If none found and probing allowed, add default /favicon.ico
	if len(hrefs) == 0 && defaultProbe {
		hrefs = append(hrefs, "/favicon.ico")
	}

	// Determine base URL: prefer finalURL (redirect target) then apply <base href>
	baseNet, _ := url.Parse(req.String())
	if finalURL != "" {
		if u, err := url.Parse(finalURL); err == nil {
			baseNet = u
		}
	}
	if baseHref != "" {
		if bu, err := url.Parse(baseHref); err == nil {
			baseNet = baseNet.ResolveReference(bu)
		}
	}

	// net/http sets Host to the URL host; any other value was set by the user
	// (-H "Host: ..." or a vhost,ip input) and selects the virtual host the
	// target serves. It has to be kept for an icon on the hostname the request
	// was sent to. An icon elsewhere, such as the target of a redirect or a
	// CDN, is requested by its own host.
	explicitHost := req.Host
	if explicitHost == req.URL.Host {
		explicitHost = ""
	}
	requestHostname := req.Hostname()

	var (
		faviconMMH3 string
		faviconMD5  string
		faviconPath string
		faviconURL  string
		faviconData []byte
		tries       int // network fetch attempts
	)

	// Iterate candidates (.ico first ordering handled in extractPotentialFavIconsURLs)
	for _, raw := range hrefs {
		if tries == 2 {
			break
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}

		// data: URL (base64) favicon
		if stringz.IsBase64Icon(raw) {
			data, err := stringz.DecodeBase64Icon(raw)
			if err != nil {
				continue
			}
			mmh3, md5h, err := r.calculateFaviconHashWithRaw(data)
			if err != nil {
				continue
			}
			return mmh3, md5h, "data:", data, "", nil
		}
		// Any other data: URL cannot be fetched and must not use up a try.
		if len(raw) >= len("data:") && strings.EqualFold(raw[:len("data:")], "data:") {
			continue
		}

		// Resolve relative/absolute href
		parsedHref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		resolvedNet := baseNet.ResolveReference(parsedHref)
		resolvedURL, err := urlutil.ParseURL(resolvedNet.String(), r.options.Unsafe)
		if err != nil {
			continue
		}

		// each attempt gets its own clone of the page request, so what one
		// attempt dropped for its host cannot follow the next one
		clone := req.Clone(httpx.PinnedContext(req.Request))
		clone.SetURL(resolvedURL)
		// The icon of a redirect target or a CDN is fetched by its own host; a
		// Host header set by -H or a vhost,ip input still selects the virtual
		// host of the hostname the request was sent to.
		clone.Host = faviconRequestHost(explicitHost, requestHostname, resolvedURL)
		// An icon on another host is another origin, so it does not carry the
		// page's credentials.
		r.scopeFaviconCredentials(clone, req.URL, resolvedURL)
		respFav, err := hp.Do(clone, httpx.UnsafeOptions{})
		if err != nil || len(respFav.Data) == 0 {
			tries++
			// Root fallback: directory-relative failed and raw had no leading slash.
			// Absolute hrefs (with a scheme) have no relative form to retry.
			if !parsedHref.IsAbs() && !strings.HasPrefix(raw, "/") {
				rootResolvedNet := baseNet.ResolveReference(&url.URL{Path: "/" + raw})
				rootResolvedURL, err2 := urlutil.ParseURL(rootResolvedNet.String(), r.options.Unsafe)
				if err2 != nil {
					continue
				}
				rootClone := req.Clone(httpx.PinnedContext(req.Request))
				rootClone.SetURL(rootResolvedURL)
				rootClone.Host = faviconRequestHost(explicitHost, requestHostname, rootResolvedURL)
				r.scopeFaviconCredentials(rootClone, req.URL, rootResolvedURL)
				if respFav2, err3 := hp.Do(rootClone, httpx.UnsafeOptions{}); err3 == nil && len(respFav2.Data) > 0 {
					respFav = respFav2
					clone = rootClone
				} else {
					continue
				}
			} else {
				continue
			}
		}

		// Hash favicon bytes
		mmh3, md5h, err := r.calculateFaviconHashWithRaw(respFav.Data)
		if err != nil {
			continue
		}
		faviconMMH3 = mmh3
		faviconMD5 = md5h
		faviconPath = raw
		faviconURL = clone.String()
		faviconData = respFav.Data
		gologger.Debug().Msgf("favicon resolved url=%s raw_href=%s size=%d bytes", faviconURL, faviconPath, len(faviconData))
		break
	}

	return faviconMMH3, faviconMD5, faviconPath, faviconData, faviconURL, nil
}

// scopeFaviconCredentials applies to a favicon fetch the same scope rule the
// redirect hook applies to a hop. The clone carries the credentials the page's
// request was sent with, so an icon served from another host would take them to
// a host they are not scoped to: a cookie or an authorization header set with
// -H is dropped in both the canonical and the raw unsafe-mode form, and so are
// the secrets the secret file applied for the page's URL. Nothing is added for
// the icon's host: its own secrets would land in the URL and in the debug line
// that the caller redacts with the page's list, and an icon that needs them is
// not worth that. An icon on the page's own host keeps everything, as before.
func (r *Runner) scopeFaviconCredentials(faviconReq *retryablehttp.Request, pageURL, faviconURL *urlutil.URL) {
	if faviconReq == nil || pageURL == nil || faviconURL == nil {
		return
	}
	pageHost := pageURL.Hostname()
	faviconHost := faviconURL.Hostname()
	if pageHost == "" || faviconHost == "" {
		return
	}
	// the secrets were matched against the page's host and port, so an icon on
	// the same hostname on another port is another service and does not get them
	if sameHostScope(faviconHost, pageHost) && sameAuthority(faviconURL, pageURL) {
		return
	}
	httpx.DeleteUnsafeHeader(faviconReq.Header, "Cookie")
	httpx.DeleteUnsafeHeader(faviconReq.Header, "Authorization")
	// a redirect that stays on the icon's host would otherwise have the page's
	// -H cookies re-applied, since the icon's host is the initial host there
	httpx.WithoutCustomCookies(faviconReq)
	if r.authProvider == nil {
		return
	}
	for _, strategy := range r.authProvider.LookupURLX(pageURL) {
		strategy.RemoveOnRR(faviconReq)
	}
}

// sameAuthority reports whether two URLs name the same host and port, counting
// the scheme's default port as the port it stands for.
func sameAuthority(a, b *urlutil.URL) bool {
	return authorityWithPort(a) == authorityWithPort(b)
}

func authorityWithPort(u *urlutil.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// sameHostScope reports whether child is parent or one of its subdomains, the
// scope a -H cookie and a secret-file entry are kept within.
func sameHostScope(child, parent string) bool {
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

// faviconRequestHost returns the Host header of a favicon request. A Host
// explicitly set on the page request (-H "Host: ..." or a vhost,ip input)
// selects the virtual host the target serves, so it is kept for an icon on the
// hostname the request was sent to. An icon on another hostname, such as the
// target of a redirect or a CDN, is requested by its own host.
func faviconRequestHost(explicitHost, requestHostname string, resolvedURL *urlutil.URL) string {
	if resolvedURL.Host == "" {
		return explicitHost
	}
	if explicitHost != "" && strings.EqualFold(resolvedURL.Hostname(), requestHostname) {
		return explicitHost
	}
	return resolvedURL.Host
}

func (r *Runner) calculateFaviconHashWithRaw(data []byte) (string, string, error) {
	hashNum, md5Hash, err := stringz.FaviconHash(data)
	if err != nil {
		return "", "", errkit.Wrapf(err, "could not calculate favicon hash")
	}
	return fmt.Sprintf("%d", hashNum), md5Hash, nil
}

func extractPotentialFavIconsURLs(resp []byte) (candidates []string, baseHref string, err error) {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(resp))
	if err != nil {
		return nil, "", err
	}

	if b := doc.Find("base[href]").First(); b.Length() == 1 {
		if v, ok := b.Attr("href"); ok {
			baseHref = strings.TrimSpace(v)
		}
	}

	doc.Find("link[rel]").Each(func(_ int, s *goquery.Selection) {
		rel := strings.ToLower(strings.TrimSpace(s.AttrOr("rel", "")))
		href := strings.TrimSpace(s.AttrOr("href", ""))
		if href == "" {
			return
		}
		// "alternate" alone marks feeds and translations, not icons;
		// "alternate icon" is still matched through its "icon" token.
		for _, tok := range strings.Fields(rel) {
			switch tok {
			case "icon", "shortcut", "shortcut-icon", "apple-touch-icon", "mask-icon":
				candidates = append(candidates, href)
				return
			}
		}
	})

	sort.SliceStable(candidates, func(i, j int) bool {
		ai := strings.HasSuffix(strings.ToLower(candidates[i]), ".ico")
		aj := strings.HasSuffix(strings.ToLower(candidates[j]), ".ico")
		if ai == aj {
			return candidates[i] < candidates[j]
		}
		return ai && !aj
	})

	return candidates, baseHref, nil
}

// rateLimitRedirectHeadroom is the queueing one request can see before its last
// redirect is sent: every hop the client may follow waits for its own slot, so
// the slack has to scale with the number of hops. It is zero when the limiter is
// unlimited or redirects are not followed, so a plain probe keeps the timeout
// the user asked for.
func rateLimitRedirectHeadroom(options *Options) time.Duration {
	if !options.FollowRedirects && !options.FollowHostRedirects {
		return 0
	}
	interval := rateLimitInterval(options)
	if interval == 0 {
		return 0
	}
	// runner.New keeps the client default when this option is not positive.
	hops := options.MaxRedirects
	if hops <= 0 {
		hops = httpx.DefaultOptions.MaxRedirects
	}
	return interval * time.Duration(hops)
}

// rateLimitInterval is the longest a single rate-limit take can wait, which is
// what a followed redirect may have to wait for its slot. The limiter hands out
// its whole burst at once and refills it once per period, so a take on an empty
// bucket waits for the next tick, not for one slot's share of it. Other workers
// may already be queued ahead, and every refill serves one burst across the
// whole queue.
func rateLimitInterval(options *Options) time.Duration {
	var period time.Duration
	var burst int
	if options.RateLimitMinute > 0 {
		period = time.Minute
		burst = options.RateLimitMinute
	} else if options.RateLimit > 0 {
		period = time.Second
		burst = options.RateLimit
	}
	if burst <= 0 {
		return 0
	}
	waiters := options.Threads
	if waiters < 1 {
		waiters = 1
	}
	periods := (waiters + burst - 1) / burst
	return period * time.Duration(periods)
}

// SaveResumeConfig to file
func (r *Runner) SaveResumeConfig() error {
	var resumeCfg ResumeCfg
	resumeCfg.Index = r.options.resumeCfg.currentIndex
	resumeCfg.ResumeFrom = r.options.resumeCfg.current
	return goconfig.Save(resumeCfg, DefaultResumeFile)
}

// JSON the result
func (r Result) JSON(scanopts *ScanOptions) string { //nolint
	if scanopts != nil && len(r.ResponseBody) > scanopts.MaxResponseBodySizeToSave {
		r.ResponseBody = r.ResponseBody[:scanopts.MaxResponseBodySizeToSave]
	}

	if js, err := json.Marshal(r); err == nil {
		return string(js)
	}

	return ""
}

// CSVHeader the CSV headers
func (r Result) CSVHeader() string { //nolint
	return csvHeader()
}

// csvPlainNumber matches a signed decimal number. It cannot run as a formula,
// so the CSV guard leaves it alone (a negative favicon hash stays searchable).
var csvPlainNumber = regexp.MustCompile(`^[+-]?[0-9]+(\.[0-9]+)?$`)

// CSVRow the CSV Row
func (r Result) CSVRow(scanopts *ScanOptions) string { //nolint
	if scanopts != nil && len(r.ResponseBody) > scanopts.MaxResponseBodySizeToSave {
		r.ResponseBody = r.ResponseBody[:scanopts.MaxResponseBodySizeToSave]
	}

	return r.csvRow()
}

// skipCDNPort reports whether a target is skipped as its ip is a CDN ip and
// port is not allowed for one. The ip is the one the target is pinned to, or
// else the first ip of host.
func (r *Runner) skipCDNPort(host, ip, port string) bool {
	// if the option is not enabled we don't skip
	if !r.scanopts.ExcludeCDN {
		return false
	}
	if ip == "" {
		// uses the dealer to pre-resolve the target
		dnsData, err := r.hp.Dialer.GetDNSData(host)
		// if we get an error the target cannot be resolved, so we return false so that the program logic continues as usual and handles the errors accordingly
		if err != nil || dnsData == nil {
			return false
		}
		// pick the first ip as target
		ip = firstDNSIP(dnsData.A, dnsData.AAAA)
		if ip == "" {
			return false
		}
	}

	isCdnIP, _, _, err := r.hp.CdnCheck(ip)
	if err != nil {
		return false
	}

	// If the target is part of the CDN ips range - only ports 80 and 443 are allowed
	if isCdnIP && port != "80" && port != "443" {
		return true
	}

	return false
}

// firstDNSIP returns the first A record, or the first AAAA record for hosts without one.
func firstDNSIP(a, aaaa []string) string {
	if len(a) > 0 {
		return a[0]
	}
	if len(aaaa) > 0 {
		return aaaa[0]
	}
	return ""
}

// unsafeWireTarget returns the request target from the first line of a raw
// HTTP request dump, or "" if the dump does not start with an HTTP/1 line.
func unsafeWireTarget(dump []byte) string {
	line, _, _ := bytes.Cut(dump, []byte("\n"))
	parts := strings.Fields(string(line))
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return ""
	}
	return parts[1]
}

// parseURL parses url based on cli option(unsafe)
func (r *Runner) parseURL(url string) (*urlutil.URL, error) {
	urlx, err := urlutil.ParseURL(stringz.NormalizeScheme(url), r.options.Unsafe)
	if err != nil {
		gologger.Debug().Msgf("failed to parse url %v got %v in unsafe:%v", url, err, r.options.Unsafe)
	}
	return urlx, err
}

func getDNSData(hp *httpx.HTTPX, hostname string) (ips, cnames, resolvers []string, err error) {
	dnsData, err := hp.Dialer.GetDNSData(hostname)
	if err != nil {
		return nil, nil, nil, err
	}
	ips = make([]string, 0, len(dnsData.A)+len(dnsData.AAAA))
	ips = append(ips, dnsData.A...)
	ips = append(ips, dnsData.AAAA...)
	cnames = dnsData.CNAME
	resolvers = append(resolvers, dnsData.Resolver...)
	return
}

func normalizeHeaders(headers map[string][]string) map[string]interface{} {
	normalized := make(map[string]interface{}, len(headers))
	for k, v := range headers {
		normalized[strings.ReplaceAll(strings.ToLower(k), "-", "_")] = strings.Join(v, ", ")
	}
	return normalized
}

var (
	// Connection: Upgrade alone is not enough: servers send it for h2c too.
	// Upgrade may list several protocols, optionally versioned (RFC 9110 7.8).
	webSocketHeaders = regexp.MustCompile(`(?mi)^(?:Sec-WebSocket-Accept:[ \t]*\S|Upgrade:(?:[^\r\n]*,)?[ \t]*websocket(?:/[^,\r\n]*)?[ \t]*(?:,|\r?$))`)
	webSocketBody    = regexp.MustCompile(`{"socket":true,"socketUrl":"wss?://.*"}|{"sid":"[^"]*","upgrades":\["websocket"\].*}`)
)

func isWebSocket(resp *httpx.Response) bool {
	return resp.StatusCode == 101 ||
		webSocketHeaders.MatchString(resp.RawHeaders) ||
		webSocketBody.Match(resp.RawData)
}

// stripANSI removes ANSI color codes from a string using pre-compiled regex
func stripANSI(str string) string {
	return ansiRegex.ReplaceAllString(str, "")
}

// stripQueryAuth removes the query parameters added by query auth, keeping the
// other parameters as they were written
func stripQueryAuth(rawURL string, params []authx.KV) string {
	if len(params) == 0 {
		return rawURL
	}
	base, query, hasQuery := strings.Cut(rawURL, "?")
	if !hasQuery {
		return rawURL
	}
	query, fragment, hasFragment := strings.Cut(query, "#")
	pairs := strings.Split(query, "&")
	for _, p := range params {
		encodedKey := urlutil.ParamEncode(p.Key)
		encodedValue := urlutil.ParamEncode(p.Value)
		decodedKey, errDecodedKey := url.QueryUnescape(p.Key)
		if errDecodedKey != nil {
			decodedKey = p.Key
		}
		decodedValue, errDecodedValue := url.QueryUnescape(p.Value)
		if errDecodedValue != nil {
			decodedValue = p.Value
		}
		for i := len(pairs) - 1; i >= 0; i-- {
			key, value, _ := strings.Cut(pairs[i], "=")
			if (key == p.Key || key == encodedKey) && (value == p.Value || value == encodedValue) {
				pairs = append(pairs[:i], pairs[i+1:]...)
				continue
			}
			k, errKey := url.QueryUnescape(key)
			v, errValue := url.QueryUnescape(value)
			if errKey == nil && errValue == nil && (k == p.Key || k == decodedKey) && (v == p.Value || v == decodedValue) {
				pairs = append(pairs[:i], pairs[i+1:]...)
			}
		}
	}
	out := base
	if len(pairs) > 0 {
		out += "?" + strings.Join(pairs, "&")
	}
	if hasFragment {
		out += "#" + fragment
	}
	return out
}

// chainQueryAuthParams collects query auth parameters from the initial request
// and any redirect hops so final_url and Location do not expose secrets applied
// to the initial target or a redirect destination.
func (r *Runner) chainQueryAuthParams(resp *httpx.Response, initial []authx.KV) []authx.KV {
	if r.authProvider == nil || resp == nil {
		return initial
	}
	urls := resp.GetRequestURLs()
	if len(urls) <= 1 {
		return initial
	}
	seen := make(map[authx.KV]struct{}, len(initial))
	params := make([]authx.KV, 0, len(initial))
	addParams := func(kvs []authx.KV) {
		for _, kv := range kvs {
			if _, ok := seen[kv]; ok {
				continue
			}
			seen[kv] = struct{}{}
			params = append(params, kv)
		}
	}
	addParams(initial)
	for _, requestURL := range urls {
		if requestURL == "" {
			continue
		}
		parsed, err := url.Parse(requestURL)
		if err != nil {
			continue
		}
		for _, strategy := range r.authProvider.LookupURL(parsed) {
			if qs, ok := strategy.(*authx.QueryAuthStrategy); ok {
				addParams(qs.Data.Params)
			}
		}
	}
	return params
}

// stripQueryAuthFromChain removes query auth secrets from the chain copies
// kept for stored responses and JSON output while keeping the wire requests.
func stripQueryAuthFromChain(chain []pdhttputil.ChainItem, params []authx.KV) {
	if len(params) == 0 {
		return
	}
	for i := range chain {
		chain[i].RequestURL = stripQueryAuth(chain[i].RequestURL, params)
		chain[i].Location = stripQueryAuth(chain[i].Location, params)
		chain[i].Request = []byte(stripQueryAuthFromDump(string(chain[i].Request), params))
		chain[i].Response = []byte(stripQueryAuthFromDump(string(chain[i].Response), params))
	}
}

// stripQueryAuthFromDump removes query auth secrets from a raw HTTP request
// or response dump's request target and URL-bearing headers.
func stripQueryAuthFromDump(dump string, params []authx.KV) string {
	if dump == "" || len(params) == 0 {
		return dump
	}
	sep := "\r\n"
	headerEnd := strings.Index(dump, sep+sep)
	if headerEnd == -1 {
		sep = "\n"
		headerEnd = strings.Index(dump, sep+sep)
	}
	if headerEnd == -1 {
		headerEnd = len(dump)
	}
	header, rest := dump[:headerEnd], dump[headerEnd:]
	lines := strings.Split(header, sep)
	for i, line := range lines {
		if i == 0 {
			parts := strings.SplitN(line, " ", 3)
			if len(parts) == 3 && !strings.HasPrefix(parts[0], "HTTP/") {
				parts[1] = stripQueryAuth(parts[1], params)
				lines[i] = strings.Join(parts, " ")
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "referer", "location", "content-location":
			lines[i] = name + ":" + stripQueryAuth(value, params)
		}
	}
	return strings.Join(lines, sep) + rest
}
