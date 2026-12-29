package runner

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// countingLimiter counts the slots a scan takes without waiting for them, so a
// test can see how many requests the scan allowed itself.
type countingLimiter struct {
	mu    sync.Mutex
	takes int
}

func (l *countingLimiter) Take() {
	l.mu.Lock()
	l.takes++
	l.mu.Unlock()
}

func (l *countingLimiter) TakeContext(context.Context) error {
	l.Take()
	return nil
}

func (l *countingLimiter) Stop() {}

func (l *countingLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.takes
}

// A probe sends connections of its own, so it has to take a slot like the main
// request: -rl is what the user allowed the whole scan, not just the probe.
func TestProbesTakeARateLimitSlot(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.Header().Set("Content-Type", "image/x-icon")
			_, _ = w.Write(testFaviconGIF)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><head><link rel="icon" href="/favicon.ico"></head><body>ok</body></html>`)
	}))
	defer srv.Close()

	slots := func(configure func(*Options)) int {
		limiter := &countingLimiter{}
		options := &Options{
			Threads:                   1,
			RateLimit:                 1,
			Retries:                   0,
			Timeout:                   5,
			Delay:                     -1,
			Methods:                   http.MethodGet,
			NoFallbackScheme:          true,
			DisableStdout:             true,
			InputTargetHost:           []string{srv.URL},
			MaxResponseBodySizeToRead: 1 << 20,
			MaxResponseBodySizeToSave: 1 << 20,
			OnResult:                  func(Result) {},
		}
		configure(options)
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.ratelimiter = limiter
		r.RunEnumeration()
		require.NoError(t, r.Err())
		return limiter.count()
	}

	require.Equal(t, 1, slots(func(*Options) {}), "the main request takes one slot")

	require.Equal(t, 1, slots(func(o *Options) { o.Jarm = true }),
		"-jarm sends nothing to an http target, so it takes no slot")
	require.GreaterOrEqual(t, slots(func(o *Options) { o.Favicon = true }), 2,
		"-favicon fetches the icon and has to take a slot")
	require.GreaterOrEqual(t, slots(func(o *Options) { o.Jarm = true; o.Favicon = true }), 2,
		"-favicon and a jarm fingerprint that sends nothing take one slot each")
}

// A runner without a limiter does not panic when a probe asks for a slot.
func TestTakeProbeSlotWithoutALimiter(t *testing.T) {
	r := &Runner{}
	require.NotPanics(t, r.takeProbeSlot)
}

// countingListener counts the connections a fixture accepts, so a test can
// compare the slots a scan took with the connections it opened.
type countingListener struct {
	net.Listener
	accepted atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// A JARM fingerprint opens one connection per probe. -rl is what the user
// allowed the whole scan, so each of those connections takes a slot: charging
// the fingerprint once let ten handshakes go out on a single slot.
func TestJarmTakesASlotPerConnection(t *testing.T) {
	ln := &countingListener{}
	// connections accepted while the page was served belong to the main request;
	// everything accepted after that is the fingerprint
	var atResponse atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atResponse.Store(ln.accepted.Load())
		_, _ = io.WriteString(w, "ok")
	}))
	ln.Listener = srv.Listener
	srv.Listener = ln
	srv.StartTLS()
	defer srv.Close()

	limiter := &countingLimiter{}
	options := &Options{
		Threads:                   1,
		RateLimit:                 1,
		Retries:                   0,
		Timeout:                   5,
		Delay:                     -1,
		Methods:                   http.MethodGet,
		NoFallbackScheme:          true,
		DisableStdout:             true,
		Jarm:                      true,
		InputTargetHost:           []string{srv.URL},
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		OnResult:                  func(Result) {},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.ratelimiter = limiter
	r.RunEnumeration()
	require.NoError(t, r.Err())

	mainConns := int(atResponse.Load())
	jarmConns := int(ln.accepted.Load()) - mainConns
	require.Greater(t, jarmConns, 1, "the fingerprint opened more than one connection")
	require.GreaterOrEqual(t, limiter.count()-1, jarmConns,
		"every connection the fingerprint opened took a slot")
}

// requestCountingServer answers every HTTP request it reads on a connection and
// counts them, so a test can compare the requests a probe sent with the slots
// the scan took.
type requestCountingServer struct {
	net.Listener
	requests atomic.Int64
}

func newRequestCountingServer(t *testing.T) *requestCountingServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &requestCountingServer{Listener: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if !strings.HasPrefix(line, "GET ") {
						continue
					}
					// drain the request headers
					for {
						header, err := reader.ReadString('\n')
						if err != nil || strings.TrimSpace(header) == "" {
							break
						}
					}
					srv.requests.Add(1)
					if _, err := io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

// The pipeline probe writes ten requests on one connection. -rl is what the
// user allowed the whole scan, so each of those requests takes a slot: charging
// the probe once let ten requests leave in one burst at -rl 1.
func TestPipelineProbeTakesASlotPerRequest(t *testing.T) {
	srv := newRequestCountingServer(t)

	limiter := &countingLimiter{}
	options := &Options{
		Threads:                   1,
		RateLimit:                 1,
		Retries:                   0,
		Timeout:                   5,
		Delay:                     -1,
		Methods:                   http.MethodGet,
		NoFallbackScheme:          true,
		DisableStdout:             true,
		Pipeline:                  true,
		InputTargetHost:           []string{"http://" + srv.Addr().String()},
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		OnResult:                  func(Result) {},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.ratelimiter = limiter
	r.RunEnumeration()
	require.NoError(t, r.Err())

	// the probe writes asynchronously to the fixture, so let the last writes land
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && limiter.count() < int(srv.requests.Load()) {
		time.Sleep(20 * time.Millisecond)
	}
	sent := int(srv.requests.Load())
	require.Greater(t, sent, 1, "the pipeline probe wrote more than one request")
	require.GreaterOrEqual(t, limiter.count(), sent+1, "the probe's connection and every request it wrote took a slot")
}

// The virtual-host probe sends the target request and a random-host request.
// Both take a slot, so -rl counts them like any other request.
func TestVirtualHostProbeTakesASlotPerRequest(t *testing.T) {
	srv := newRequestCountingServer(t)

	limiter := &countingLimiter{}
	options := &Options{
		Threads:                   1,
		RateLimit:                 1,
		Retries:                   0,
		Timeout:                   5,
		Delay:                     -1,
		Methods:                   http.MethodGet,
		NoFallbackScheme:          true,
		DisableStdout:             true,
		VHost:                     true,
		InputTargetHost:           []string{"http://" + srv.Addr().String()},
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		OnResult:                  func(Result) {},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.ratelimiter = limiter
	r.RunEnumeration()
	require.NoError(t, r.Err())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && limiter.count() < int(srv.requests.Load()) {
		time.Sleep(20 * time.Millisecond)
	}
	sent := int(srv.requests.Load())
	require.Greater(t, sent, 1, "the virtual-host probe sent more than one request")
	require.GreaterOrEqual(t, limiter.count(), sent, "every request the probe sent took a slot")
}

type slowLimiter struct{ delay time.Duration }

func (l *slowLimiter) Take()                             { time.Sleep(l.delay) }
func (l *slowLimiter) TakeContext(context.Context) error { l.Take(); return nil }
func (l *slowLimiter) Stop()                             {}

// A low limit whose wait is longer than the time jarm has for a fingerprint
// still gives the hash: the slots are taken before jarm starts its clock.
func TestJarmHashSurvivesASlowLimiter(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	hash := func(limiter probeLimiter) string {
		options := &Options{
			Threads: 1, RateLimit: 1, Timeout: 1, Delay: -1, Methods: http.MethodGet,
			NoFallbackScheme: true, DisableStdout: true, Jarm: true,
			InputTargetHost:           []string{srv.URL},
			MaxResponseBodySizeToRead: 1 << 20,
			MaxResponseBodySizeToSave: 1 << 20,
		}
		var got string
		options.OnResult = func(res Result) { got = res.JarmHash }
		require.NoError(t, options.ValidateOptions())
		r, err := New(options)
		require.NoError(t, err)
		defer r.Close()
		r.ratelimiter = limiter
		r.RunEnumeration()
		return got
	}

	want := hash(&countingLimiter{})
	require.NotEmpty(t, want)
	// 11 slots at 400ms is 4.4s, longer than 3 times the 1s timeout
	require.Equal(t, want, hash(&slowLimiter{delay: 400 * time.Millisecond}))
}
