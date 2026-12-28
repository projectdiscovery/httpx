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

// options customise how a fingerprint opens its connections.
type options struct {
	beforeDial func()
}

// Option customises a fingerprint.
type Option func(*options)

// WithBeforeDial runs fn before every connection the fingerprint opens,
// including the pool's prefetches and the dials it retries after a failure. A
// caller that has to account for each network attempt passes its admission
// check here, so the whole fingerprint is admitted connection by connection
// rather than once for the operation.
func WithBeforeDial(fn func()) Option {
	return func(o *options) {
		if fn != nil {
			o.beforeDial = fn
		}
	}
}

// fingerprint probes a single host/port
func fingerprint(dialer *fastdialer.Dialer, t target, duration int, beforeDial func()) string {
	results := []string{}
	addr := net.JoinHostPort(t.Host, fmt.Sprintf("%d", t.Port))
	timeout := time.Duration(duration) * time.Second

	// The fingerprint's budget is time spent working, not time spent waiting for
	// admission: a scan that is told to make one request a minute would
	// otherwise spend its whole deadline in the first wait and report nothing.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watchdog := time.AfterFunc(time.Duration(duration*poolCount)*time.Second, cancel)
	defer watchdog.Stop()
	if beforeDial != nil {
		admitted := beforeDial
		beforeDial = func() {
			watchdog.Stop()
			admitted()
			watchdog.Reset(time.Duration(duration*poolCount) * time.Second)
		}
	}

	pool, err := newOneTimePool(ctx, addr, poolCount)
	if err != nil {
		return ""
	}
	pool.FastDialer = dialer
	pool.BeforeDial = beforeDial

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

func Jarm(dialer *fastdialer.Dialer, host string, duration int, opts ...Option) string {
	config := &options{}
	for _, opt := range opts {
		opt(config)
	}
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
	return fingerprint(dialer, t, duration, config.beforeDial)
}
