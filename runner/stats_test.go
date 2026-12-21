package runner

import (
	"net"
	"net/http"
	"net/http/httptest"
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
