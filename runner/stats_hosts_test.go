package runner

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestHostsAreCountedWhenTheirProbesFinish covers the progress counter: it used
// to count a host as done when its probes were handed to the work pool, so with
// a rate limit the line read 100% while most of the scan had not been sent yet.
func TestHostsAreCountedWhenTheirProbesFinish(t *testing.T) {
	release := make(chan struct{})
	var released sync.Once
	unblock := func() { released.Do(func() { close(release) }) }

	var inFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		<-release
	}))
	// the handlers of a failed run must not hold the server open
	defer srv.Close()
	defer unblock()

	targets := []string{srv.URL + "/a", srv.URL + "/b", srv.URL + "/c", srv.URL + "/d"}
	options := &Options{
		Threads:         4,
		RateLimit:       100,
		Retries:         0,
		Timeout:         20,
		Methods:         http.MethodGet,
		Delay:           -1,
		ShowStatistics:  true,
		InputTargetHost: targets,
		OnResult:        func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.RunEnumeration()
	}()

	require.Eventually(t, func() bool { return inFlight.Load() == int32(len(targets)) },
		10*time.Second, 10*time.Millisecond, "every target of the scan has to be in flight")

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok)
	require.Zero(t, hosts, "no host is done while every probe of the scan is still running")

	unblock()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the scan did not finish")
	}

	hosts, _ = r.stats.GetCounter("hosts")
	require.EqualValues(t, len(targets), hosts, "every host is done once its probes have finished")
}

// TestHostsCountEveryAddressOfARange covers the unit the counter and the total
// share: a range line is one input line but several hosts, and totalHosts counts
// every address of it.
func TestHostsCountEveryAddressOfARange(t *testing.T) {
	options := &Options{
		Threads:         4,
		RateLimit:       100,
		Retries:         0,
		Timeout:         1,
		Methods:         http.MethodGet,
		Delay:           -1,
		ShowStatistics:  true,
		InputTargetHost: []string{"127.0.0.0/30"},
		OnResult:        func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok)
	total, ok := r.stats.GetStatic("totalHosts")
	require.True(t, ok)
	require.EqualValues(t, 4, total, "the four addresses of the range are four hosts")
	require.EqualValues(t, total, hosts, "every address of the range is counted once it is probed")
}

// TestDerivedProbesAreNotCountedAsHosts covers the -tls-probe and -csp-probe
// half of the fix: the names those probes take from a response are probes of
// the host that answered, not hosts of the scan, and counting them made the
// progress line report more hosts than the input held.
func TestDerivedProbesAreNotCountedAsHosts(t *testing.T) {
	certificate := selfSignedCertificate(t, "derived.example.test")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self' https://csp.example.test")
		_, _ = fmt.Fprintf(w, "<title>tls %s</title>", r.Host)
	})
	server := serve(t, listen(t, "127.0.0.1:0"), handler, &tls.Config{Certificates: []tls.Certificate{certificate}})

	var (
		subjectNames []string
		cspDomains   []string
	)
	options := &Options{
		Threads:         1,
		Timeout:         5,
		Methods:         http.MethodGet,
		TLSProbe:        true,
		CSPProbe:        true,
		TLSGrab:         true,
		ShowStatistics:  true,
		InputTargetHost: []string{server.URL},
		OnResult: func(result Result) {
			if result.TLSData != nil {
				subjectNames = append(subjectNames, result.TLSData.SubjectAN...)
				if result.TLSData.SubjectCN != "" {
					subjectNames = append(subjectNames, result.TLSData.SubjectCN)
				}
			}
			if result.CSPData != nil {
				cspDomains = append(cspDomains, result.CSPData.Domains...)
				cspDomains = append(cspDomains, result.CSPData.Fqdns...)
			}
		},
	}
	require.NoError(t, options.ValidateOptions())

	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	// both derived probes have to run for the count below to mean anything:
	// neither name resolves, so the probes fail, which is enough to be counted
	require.Contains(t, subjectNames, "derived.example.test", "the certificate name has to reach -tls-probe")
	require.Contains(t, cspDomains, "csp.example.test", "the CSP domain has to reach -csp-probe")

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok)
	require.EqualValues(t, 1, hosts, "a name derived from the response is a probe of the input host, not a host of its own")
}

// TestHostsTotalCountsResolvedAddressesWithProbeAllIPs covers the total with
// -pa: each address the host resolves to is a target of its own, so totalHosts
// has to count it, or the finished scan reads above 100%.
func TestHostsTotalCountsResolvedAddressesWithProbeAllIPs(t *testing.T) {
	options := &Options{
		Threads:         1,
		Timeout:         1,
		Methods:         http.MethodGet,
		Delay:           -1,
		ProbeAllIPS:     true,
		ShowStatistics:  true,
		InputTargetHost: []string{"http://localhost"},
		OnResult:        func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	ips, _, _, err := getDNSData(r.hp, "localhost")
	require.NoError(t, err)
	if len(ips) < 2 {
		t.Skipf("localhost resolves to %d address, need several", len(ips))
	}

	r.prepareInput()

	total, ok := r.stats.GetStatic("totalHosts")
	require.True(t, ok)
	require.EqualValues(t, len(ips), total, "every address -pa probes is one host of the total")
}

// TestHostsTotalCountsTargetsAndInputFile covers -u together with -l: both are
// scanned, so the total has to count both, or the scan reads above 100%.
func TestHostsTotalCountsTargetsAndInputFile(t *testing.T) {
	burpItem := func(path string) string {
		return "<item><url>http://127.0.0.1/" + path + `</url><request base64="false"></request><response base64="false"></response></item>`
	}
	for _, tc := range []struct {
		name, mode, content string
	}{
		{"list", "", "http://127.0.0.1/c\nhttp://127.0.0.1/d\nhttp://127.0.0.1/e\n"},
		{"burp", "burp", "<items>" + burpItem("c") + burpItem("d") + burpItem("e") + "</items>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputFile := filepath.Join(t.TempDir(), "input")
			require.NoError(t, os.WriteFile(inputFile, []byte(tc.content), 0600))

			r, err := New(&Options{
				Threads:         1,
				Timeout:         1,
				Methods:         http.MethodGet,
				ShowStatistics:  true,
				InputTargetHost: []string{"http://127.0.0.1/a", "http://127.0.0.1/b"},
				InputFile:       inputFile,
				InputMode:       tc.mode,
				OnResult:        func(Result) {},
			})
			require.NoError(t, err)
			defer r.Close()

			r.prepareInput()

			total, ok := r.stats.GetStatic("totalHosts")
			require.True(t, ok)
			require.EqualValues(t, 5, total, "two -u targets and three lines of the file")
		})
	}
}
