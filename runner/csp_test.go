package runner

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	customport "github.com/projectdiscovery/httpx/common/customports"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/stretchr/testify/require"
)

// -csp-probe probes the domains of the Content-Security-Policy, so it must
// have them extracted without -efqdn, which also adds the domains of the body.
func TestCSPProbeExtractsCSPDomains(t *testing.T) {
	r, err := New(&Options{CSPProbe: true})
	require.NoError(t, err)
	defer r.Close()
	require.True(t, r.hp.Options.ExtractCSP)
	require.False(t, r.hp.Options.ExtractFqdn)
}

// Every input with a CSP gets its CSP domains probed, not only the first one,
// even though the probes of the first one turn -csp-probe off for themselves.
func TestCSPProbeProbesCSPDomainsOfEveryTarget(t *testing.T) {
	cspServer := func(domain string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self' https://cdn."+domain)
		}))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}

	options := &Options{
		Threads:         5,
		RateLimit:       100,
		Retries:         0,
		Timeout:         2,
		Methods:         http.MethodGet,
		Delay:           -1,
		CSPProbe:        true,
		InputTargetHost: []string{cspServer("csp-one.invalid"), cspServer("csp-two.invalid")},
	}

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	for _, domain := range []string{"csp-one.invalid", "cdn.csp-one.invalid", "csp-two.invalid", "cdn.csp-two.invalid"} {
		require.True(t, r.seen(domain), "CSP domain %s was not probed", domain)
	}
}

// An ipv6 CSP host is probed in brackets, as a bare one is no valid target.
func TestCSPProbeTargetBracketsIPv6(t *testing.T) {
	r := &Runner{options: &Options{}}
	for domain, want := range map[string]string{
		"2001:db8::1":       "[2001:db8::1]",
		"::1":               "[::1]",
		"::ffff:192.0.2.10": "[::ffff:192.0.2.10]",
		"192.0.2.10":        "192.0.2.10",
		"api.example.com":   "api.example.com",
	} {
		target := cspProbeTarget(domain)
		require.Equal(t, want, target)
		_, err := r.parseURL(target)
		require.NoError(t, err, target)
	}
}

// -csp-probe probes the CSP domains with -ports too, as -tls-probe does.
func TestCSPProbeProbesCSPDomainsWithCustomPorts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self' https://cdn.csp-ports.invalid")
	}))
	defer srv.Close()
	srvURL, err := url.Parse(srv.URL)
	require.NoError(t, err)
	port, err := strconv.Atoi(srvURL.Port())
	require.NoError(t, err)

	oldPorts := customport.Ports
	customport.Ports = map[int]string{port: httpx.HTTP}
	defer func() { customport.Ports = oldPorts }()

	r, err := New(&Options{
		Threads:         5,
		RateLimit:       100,
		Timeout:         2,
		Methods:         http.MethodGet,
		Delay:           -1,
		CSPProbe:        true,
		InputTargetHost: []string{srvURL.Hostname()},
	})
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	for _, domain := range []string{"csp-ports.invalid", "cdn.csp-ports.invalid"} {
		require.True(t, r.seen(domain), "CSP domain %s was not probed", domain)
	}
}

// A response's CSP is target-controlled, so -csp-probe bounds the probes one
// response can trigger: a page listing 250 domains must not cost 250 requests.
func TestCSPProbeIsBoundedPerResponse(t *testing.T) {
	const domains = 250
	sources := make([]string, 0, domains)
	for i := 0; i < domains; i++ {
		sources = append(sources, "https://csp-cap-"+strconv.Itoa(i)+".invalid")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src "+strings.Join(sources, " "))
	}))
	defer srv.Close()

	r, err := New(&Options{
		Threads:         5,
		RateLimit:       1000,
		Timeout:         1,
		Methods:         http.MethodGet,
		Delay:           -1,
		CSPProbe:        true,
		InputTargetHost: []string{strings.TrimPrefix(srv.URL, "http://")},
	})
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()

	probed := 0
	for i := 0; i < domains; i++ {
		if r.seen("csp-cap-" + strconv.Itoa(i) + ".invalid") {
			probed++
		}
	}
	require.LessOrEqual(t, probed, 100, "a single CSP made httpx probe %d domains", probed)
	require.Positive(t, probed, "no CSP domain was probed at all")
}

// captureWriter keeps the debug lines a scan writes, so a test can read what the
// cap reported.
type captureWriter struct{ buf *bytes.Buffer }

func (w captureWriter) Write(data []byte, _ levels.Level) { w.buf.Write(data) }

// The debug line counts distinct domains: a policy that repeats a host past the
// cap loses that host once, not once per repeat, and the number it says the
// policy named is the number of names rather than the number of lines.
func TestCSPProbeReportsDistinctDroppedDomains(t *testing.T) {
	const distinct = 100
	sources := make([]string, 0, distinct+11)
	for i := 0; i < distinct; i++ {
		sources = append(sources, "csp-report-"+strconv.Itoa(i)+".invalid")
	}
	// past the cap: five repeats of a host the policy already named, and three
	// hosts it did not
	for i := 0; i < 5; i++ {
		sources = append(sources, "csp-report-0.invalid")
	}
	for i := distinct; i < distinct+3; i++ {
		sources = append(sources, "csp-report-"+strconv.Itoa(i)+".invalid")
	}
	// and three repeats of a host past the cap that was never probed: it is one
	// domain the cap kept out, not four
	for i := 0; i < 3; i++ {
		sources = append(sources, "csp-report-"+strconv.Itoa(distinct)+".invalid")
	}

	// The debug line is what the cap reports to the user, so the test reads it.
	// The logger has no getters, so what it starts with is restored by hand.
	buf := &bytes.Buffer{}
	gologger.DefaultLogger.SetWriter(captureWriter{buf: buf})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	defer func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	}()

	r, err := New(&Options{
		Threads:   5,
		RateLimit: 1000,
		Timeout:   1,
		Methods:   http.MethodGet,
		Delay:     -1,
		CSPProbe:  true,
	})
	require.NoError(t, err)
	defer r.Close()

	// The extractor hands the probe distinct names, but the probe is what has to
	// count them: a policy that repeats a host must not read as more domains
	// lost than the cap actually took away.
	result := Result{URL: "https://target.example/", CSPData: &httpx.CSPData{Domains: sources}}
	output := make(chan Result, len(sources)*4)
	r.probeCSPDomains(result, r.hp, "http", &r.scanopts, output)

	require.Contains(t, buf.String(), "named 103 domains; probed 100, dropped 3 past the cap of 100",
		"the cap reported something other than the distinct domains it kept out")
}
