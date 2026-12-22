package runner

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/clistats"
	"github.com/stretchr/testify/require"
)

var statsSummaryPattern = regexp.MustCompile(`^\[\d+:\d{2}:\d{2}\] \| RPS: (\d+) \| Requests: (\d+) \| Hosts: \d+/(\d+) \(\d+%\)\n$`)

func TestStatsMetricsConcurrentScrape(t *testing.T) {
	release := make(chan struct{})
	var released sync.Once
	unblock := func() { released.Do(func() { close(release) }) }

	var inFlight atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		inFlight.Add(1)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer unblock()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	metricsPort := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	options := &Options{
		Threads:          2,
		RateLimit:        100,
		Retries:          0,
		Timeout:          10,
		Methods:          http.MethodGet,
		Delay:            -1,
		NoFallbackScheme: true,
		DisableStdout:    true,
		ShowStatistics:   true,
		StatsInterval:    60,
		MetricsPort:      metricsPort,
		InputTargetHost:  []string{srv.URL},
		OnResult:         func(Result) {},
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.RunEnumeration()
	}()
	defer func() {
		unblock()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("scan did not finish")
		}
	}()

	require.Eventually(t, func() bool { return inFlight.Load() == 1 },
		10*time.Second, 10*time.Millisecond, "target probe did not reach server")

	// Ensure elapsed duration is non-zero even on coarse timer resolutions.
	require.Eventually(t, func() bool {
		startedAt, ok := r.stats.GetStatic("startedAt")
		return ok && time.Since(startedAt.(time.Time)) > 0
	}, time.Second, time.Millisecond)

	metricsURL := fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort)
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	const (
		workers = 8
		scrapes = 10
	)
	errs := make(chan error, workers*scrapes)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range scrapes {
				resp, err := client.Get(metricsURL)
				if err != nil {
					errs <- err
					continue
				}
				var payload struct {
					Summary string `json:"summary"`
				}
				decErr := json.NewDecoder(resp.Body).Decode(&payload)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- fmt.Errorf("unexpected status %d", resp.StatusCode)
					continue
				}
				if decErr != nil {
					errs <- decErr
					continue
				}
				if !statsSummaryPattern.MatchString(payload.Summary) {
					errs <- fmt.Errorf("corrupted metrics summary: %q", payload.Summary)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
}

func TestMakePrintCallbackIsolatesRunners(t *testing.T) {
	newStats := func(requests uint64) clistats.StatisticsClient {
		s, err := clistats.New()
		require.NoError(t, err)
		s.AddStatic("startedAt", time.Now().Add(-time.Second))
		s.AddStatic("totalHosts", 1)
		s.AddCounter("hosts", 0)
		s.AddCounter("requests", requests)
		return s
	}

	cb1 := makePrintCallback()
	cb2 := makePrintCallback()

	_ = cb1(newStats(100))

	summary, ok := cb2(newStats(20)).(string)
	require.True(t, ok)
	matches := statsSummaryPattern.FindStringSubmatch(summary)
	require.Len(t, matches, 4, "unexpected summary format: %q", summary)

	rps, err := strconv.ParseUint(matches[1], 10, 64)
	require.NoError(t, err)
	require.GreaterOrEqual(t, rps, uint64(1), "second runner RPS was polluted by first runner: %q", summary)
	require.LessOrEqual(t, rps, uint64(20), "second runner RPS wrapped around: %q", summary)
}
