package jarm

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/jarm-go"
)

const (
	poolCount   = 3
	defaultPort = 443
)

type target struct {
	Host string
	Port int
}

// fingerprint probes a single host/port
func fingerprint(dialer *fastdialer.Dialer, t target, duration int) string {
	results := []string{}
	addr := net.JoinHostPort(t.Host, fmt.Sprintf("%d", t.Port))
	timeout := time.Duration(duration) * time.Second

	ctx, cancel := context.WithTimeout(context.Background(), (time.Duration(duration*poolCount) * time.Second))
	defer cancel()

	pool, err := newOneTimePool(ctx, addr, poolCount)
	if err != nil {
		return ""
	}
	pool.FastDialer = dialer
	// one connection per probe, so a caller that took a slot per probe is
	// charged for every connection the pool opens
	pool.maxConns = len(jarm.GetProbes(t.Host, t.Port))

	defer pool.Close() //nolint
	go pool.Run()      //nolint

	for _, probe := range jarm.GetProbes(t.Host, t.Port) {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			return ""
		}
		if conn == nil {
			return ""
		}
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err = conn.Write(jarm.BuildProbe(probe))
		if err != nil {
			_ = conn.Close()
			return ""
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		buff := make([]byte, 1484)
		_, _ = conn.Read(buff)
		_ = conn.Close()
		ans, err := jarm.ParseServerHello(buff, probe)
		if err != nil {
			return ""
		}
		results = append(results, ans)
	}
	return jarm.RawHashToFuzzyHash(strings.Join(results, ","))
}

func Jarm(dialer *fastdialer.Dialer, host string, duration int) string {
	t := target{}
	if u, err := url.Parse(host); err == nil {
		if u.Scheme == "http" {
			return ""
		}
		t.Host = u.Hostname()
		if portStr := u.Port(); portStr != "" {
			if p, err := strconv.Atoi(portStr); err == nil {
				t.Port = p
			}
		}
	}
	if t.Port == 0 {
		t.Port = defaultPort
	}
	return fingerprint(dialer, t, duration)
}

// Probes is the number of connections Jarm opens to host: none for an http
// target, one per probe otherwise. A caller that rate limits takes this many
// slots before it calls Jarm.
func Probes(host string) int {
	if u, err := url.Parse(host); err == nil && u.Scheme == "http" {
		return 0
	}
	return len(jarm.GetProbes("", 0))
}
