package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/proto"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"github.com/stretchr/testify/require"
)

// The page exposes jQuery only at runtime. The name is assembled in script, so
// passive header and body fingerprinting cannot see it.
const runtimeOnlyPage = `<html><head><title>runtime probe</title></head><body>
<p>hello</p>
<script>var a = 'jQ' + 'uery'; window[a] = { fn: { jquery: '3.7.1' } };</script>
</body></html>`

func TestRuntimeFingerprintingWithBrowser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, runtimeOnlyPage)
	}))
	defer srv.Close()

	browser, err := NewBrowser("", true, nil)
	if err != nil {
		t.Skipf("no local chrome available: %v", err)
	}
	defer browser.Close()

	wp, err := wappalyzer.New()
	require.NoError(t, err)

	page, cleanup, err := browser.NavigateForRuntime(srv.URL, 20*time.Second, time.Second, nil)
	require.NoError(t, err)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	passive := wp.FingerprintWithInfo(map[string][]string{"Content-Type": {"text/html"}}, []byte(runtimeOnlyPage))
	require.NotContains(t, passive, "jQuery", "page must not be detectable without runtime evidence")

	matches, err := wp.FingerprintWithRuntime(ctx, map[string][]string{"Content-Type": {"text/html"}}, []byte(runtimeOnlyPage), wappalyzer.RuntimeOptions{
		Collector: newRuntimeCollector(page),
		Timeout:   20 * time.Second,
	})
	require.NoError(t, err)
	require.Contains(t, matches, "jQuery:3.7.1")
}

func TestNavigateForRuntimeCleanupIsSafe(t *testing.T) {
	browser, err := NewBrowser("", true, nil)
	if err != nil {
		t.Skipf("no local chrome available: %v", err)
	}
	defer browser.Close()

	// The target refuses connections. Depending on the browser, navigation either
	// fails or loads an error page, so the test accepts both. Cleanup must be
	// callable on either path.
	page, cleanup, err := browser.NavigateForRuntime("http://127.0.0.1:1/", 3*time.Second, time.Second, nil)
	require.NotNil(t, cleanup)
	if err != nil {
		require.Nil(t, page)
	} else {
		require.NotNil(t, page)
	}
	require.NotPanics(t, cleanup)
	require.NotPanics(t, cleanup)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	page, cleanup, err = browser.NavigateForRuntime(srv.URL, 2*time.Second, 0, nil)
	require.NoError(t, err)
	defer cleanup()
	target := proto.TargetGetTargetInfo{TargetID: page.TargetID}
	_, err = target.Call(browser.engine)
	require.NoError(t, err)

	<-page.GetContext().Done()
	require.ErrorIs(t, page.GetContext().Err(), context.DeadlineExceeded)
	cleanup()
	targets, err := (proto.TargetGetTargets{}).Call(browser.engine)
	require.NoError(t, err)
	for _, remaining := range targets.TargetInfos {
		require.NotEqual(t, page.TargetID, remaining.TargetID, "expired page target should have been destroyed")
	}
}

func TestRunnerRuntimeResponseEligibility(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	for _, tc := range []struct {
		name        string
		path        string
		method      string
		customIP    string
		customHost  string
		follow      bool
		status      int
		wantRuntime bool
	}{
		{name: "unfollowed redirect", path: "/redirect", method: http.MethodGet, status: http.StatusMovedPermanently},
		{name: "JSON", path: "/json", method: http.MethodGet, status: http.StatusOK},
		{name: "followed redirect", path: "/redirect", method: http.MethodGet, follow: true, status: http.StatusOK, wantRuntime: true},
		{name: "POST", path: "/final", method: http.MethodPost, status: http.StatusOK},
		{name: "pinned target", path: "/final", method: http.MethodGet, customIP: "127.0.0.1", status: http.StatusOK},
		{name: "custom host", path: "/vhost", method: http.MethodGet, customHost: "vhost.example", status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var navigations atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Header.Get("Sec-Fetch-Mode") == "navigate" {
					navigations.Add(1)
				}
				if req.URL.Path != "/vhost" {
					w.Header().Set("Server", "nginx")
				}
				switch req.URL.Path {
				case "/redirect":
					w.Header().Set("Content-Type", "text/html")
					http.Redirect(w, req, "/final", http.StatusMovedPermanently)
				case "/json":
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprint(w, `{"ok":true}`)
				case "/final":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = fmt.Fprint(w, runtimeOnlyPage)
				case "/vhost":
					// The passive marker is only served for the requested virtual host.
					if req.Host == "vhost.example" {
						w.Header().Set("Server", "nginx")
					}
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = fmt.Fprint(w, runtimeOnlyPage)
				}
			}))
			defer srv.Close()

			options := &Options{
				Threads:            1,
				Timeout:            5,
				TechDetect:         true,
				TechDetectRuntime:  true,
				UseInstalledChrome: true,
				ScreenshotTimeout:  10 * time.Second,
				FollowRedirects:    tc.follow,
				MaxRedirects:       5,
			}
			require.NoError(t, options.ValidateOptions())
			r, err := New(options)
			require.NoError(t, err)
			defer r.Close()

			target := httpx.Target{Host: srv.URL + tc.path, CustomIP: tc.customIP, CustomHost: tc.customHost}
			if tc.customIP != "" {
				target.Host = strings.Replace(target.Host, "127.0.0.1", "localhost", 1)
			}
			result := r.analyze(r.hp, httpx.HTTP, target, tc.method, targetLine{Target: target.Host, IP: target.CustomIP}, &r.scanopts)

			require.NoError(t, result.Err)
			require.Equal(t, tc.status, result.StatusCode)
			require.Contains(t, result.Technologies, "Nginx")
			if tc.wantRuntime {
				require.Positive(t, navigations.Load())
				require.Contains(t, result.Technologies, "jQuery:3.7.1")
			} else {
				require.Zero(t, navigations.Load())
				require.NotContains(t, result.Technologies, "jQuery:3.7.1")
			}
		})
	}
}

func TestRunnerRuntimeHeaderIsolation(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	const token = "test-runtime-token"
	var sameOriginHeaders, crossOriginHeaders atomic.Pointer[http.Header]
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		crossOriginHeaders.Store(&req.Header)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/same-origin":
			sameOriginHeaders.Store(&req.Header)
			w.WriteHeader(http.StatusNoContent)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, `%s<img src="/same-origin"><img src="%s/other-origin">`, runtimeOnlyPage, other.URL)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: BearerToken
    domains:
      - %s
    token: %s
`, srv.Listener.Addr(), token)), 0o600))

	results := probe(t, &Options{
		TechDetect:         true,
		TechDetectRuntime:  true,
		UseInstalledChrome: true,
		ScreenshotTimeout:  10 * time.Second,
		CustomHeaders:      []string{"X-Test: same-origin"},
		SecretFile:         secrets,
	}, srv.URL)

	require.Len(t, results, 1)
	require.Contains(t, results[0].Technologies, "jQuery:3.7.1")
	sameOrigin := sameOriginHeaders.Load()
	require.NotNil(t, sameOrigin)
	require.Equal(t, "same-origin", sameOrigin.Get("X-Test"))
	require.Equal(t, "Bearer "+token, sameOrigin.Get("Authorization"))
	crossOrigin := crossOriginHeaders.Load()
	require.NotNil(t, crossOrigin)
	require.Empty(t, crossOrigin.Get("X-Test"))
	require.Empty(t, crossOrigin.Get("Authorization"))
}

func TestRunnerRuntimeQueryAuthAndCollectionTimeout(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("chrome is not installed")
	}

	const secret = "SECRET-QUERY-KEY"
	const slowRuntimePage = `<html><script>
		window['jQ' + 'uery'] = { fn: { get jquery() {
			const until = performance.now() + 2000;
			while (performance.now() < until) {}
			return '3.7.1';
		} } };
	</script></html>`
	const errorPage = `<html><script>
		Object.defineProperty(document, 'scripts', { get() { throw new Error(location.href); } });
	</script></html>`
	var queryMu sync.Mutex
	browserQueries := make(map[string]string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/timeout" && req.URL.Path != "/error" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		browserRequest := req.Header.Get("Sec-Fetch-Mode") == "navigate"
		if browserRequest {
			queryMu.Lock()
			browserQueries[req.URL.Path] = req.URL.Query().Get("api_key")
			queryMu.Unlock()
		}
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		if req.URL.Path == "/timeout" {
			if browserRequest {
				time.Sleep(1500 * time.Millisecond)
			}
			_, _ = fmt.Fprint(w, slowRuntimePage)
		} else {
			_, _ = fmt.Fprint(w, errorPage)
		}
	}))
	defer srv.Close()

	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte(fmt.Sprintf(`id: test
info:
  name: test
static:
  - type: Query
    domains:
      - %s
    params:
      - key: api_key
        value: %s
`, srv.Listener.Addr(), secret)), 0o600))

	logged := &runtimeWarningRecorder{}
	gologger.DefaultLogger.SetWriter(logged)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	timeoutURL := srv.URL + "/timeout?keep=1"
	errorURL := srv.URL + "/error?keep=1"
	results := probe(t, &Options{
		TechDetect:         true,
		TechDetectRuntime:  true,
		UseInstalledChrome: true,
		ScreenshotTimeout:  3 * time.Second,
		SecretFile:         secrets,
	}, timeoutURL, errorURL)

	require.Len(t, results, 2)
	var resultURLs []string
	for _, result := range results {
		require.Contains(t, result.Technologies, "Nginx")
		require.NotContains(t, result.Technologies, "jQuery:3.7.1")
		resultURLs = append(resultURLs, result.URL)
	}
	require.ElementsMatch(t, []string{timeoutURL, errorURL}, resultURLs)
	queryMu.Lock()
	defer queryMu.Unlock()
	require.Equal(t, map[string]string{"/timeout": secret, "/error": secret}, browserQueries)
	logged.mu.Lock()
	defer logged.mu.Unlock()
	require.Len(t, logged.warnings, 2)
	warnings := strings.Join(logged.warnings, "\n")
	require.Contains(t, warnings, timeoutURL)
	require.Contains(t, warnings, errorURL)
	require.NotContains(t, warnings, "api_key")
	require.NotContains(t, warnings, secret)
}

type runtimeWarningRecorder struct {
	mu       sync.Mutex
	warnings []string
}

func (w *runtimeWarningRecorder) Write(data []byte, level levels.Level) {
	if level == levels.LevelWarning && strings.Contains(string(data), "Could not run runtime technology detection") {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.warnings = append(w.warnings, string(data))
	}
}
