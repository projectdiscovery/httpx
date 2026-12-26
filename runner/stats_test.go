package runner

import (
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"
	"time"

	"github.com/projectdiscovery/clistats"
	"github.com/stretchr/testify/require"
)

func TestStatsWithStream(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	metricsPort := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())

	r, err := New(&Options{
		InputTargetHost: []string{target.URL},
		Stream:          true,
		ShowStatistics:  true,
		MetricsPort:     metricsPort,
		Timeout:         5,
		Threads:         1,
		DisableStdin:    true,
		OnResult:        func(Result) {},
	})
	require.NoError(t, err)
	defer r.Close()

	r.RunEnumeration()

	hosts, ok := r.stats.GetCounter("hosts")
	require.True(t, ok, "-stats should be started in stream mode")
	require.EqualValues(t, 1, hosts)
	requests, ok := r.stats.GetCounter("requests")
	require.True(t, ok)
	require.Positive(t, requests)
}

func TestStatsSummaryWithoutTotal(t *testing.T) {
	stats, err := clistats.New()
	require.NoError(t, err)
	stats.AddStatic("startedAt", time.Now())
	stats.AddStatic("totalHosts", 0)
	stats.AddCounter("hosts", 3)
	stats.AddCounter("requests", 3)

	summary := makePrintCallback()(stats).(string)
	require.Contains(t, summary, "Hosts: 3\n")
	require.NotContains(t, summary, "%")
}

func TestMakePrintCallbackRPSUsesInterval(t *testing.T) {
	stats, err := clistats.New()
	require.NoError(t, err)
	// Scan started 100s ago, so dividing the increment by the total elapsed
	// time (~100s) would report RPS: 0 even at ~100 req/s.
	stats.AddStatic("startedAt", time.Now().Add(-100*time.Second))
	stats.AddStatic("totalHosts", 100)
	stats.AddCounter("hosts", 10)
	stats.AddCounter("requests", 500)

	cb := makePrintCallback()
	before := time.Now()
	_ = cb(stats)

	time.Sleep(250 * time.Millisecond)
	stats.IncrementCounter("requests", 25)
	summary := cb(stats).(string)
	// the interval between the two samples is at most this window
	window := time.Since(before)

	m := regexp.MustCompile(`RPS: (\d+)`).FindStringSubmatch(summary)
	require.Len(t, m, 2, "expected RPS in summary %q", summary)
	rps, err := strconv.Atoi(m[1])
	require.NoError(t, err)
	minRPS := int(25 / window.Seconds())
	require.GreaterOrEqual(t, minRPS, 1)
	require.GreaterOrEqual(t, rps, minRPS, "expected interval RPS of 25 requests over at most %s, got %d in %q", window, rps, summary)
	require.LessOrEqual(t, rps, 100, "interval is at least 250ms, got %d in %q", rps, summary)
}
