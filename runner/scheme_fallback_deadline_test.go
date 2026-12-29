package runner

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/httpx/common/httpx"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// probeServer answers on one port with a behaviour per scheme, so a test can
// hold one scheme silent while the other answers.
type probeServer struct {
	addr    string
	onPlain func(net.Conn)
	onTLS   func(net.Conn)
	done    chan struct{}
	wg      sync.WaitGroup
}

func newProbeServer(t *testing.T, onPlain, onTLS func(net.Conn)) *probeServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &probeServer{addr: listener.Addr().String(), onPlain: onPlain, onTLS: onTLS, done: make(chan struct{})}
	t.Cleanup(func() {
		// handlers of silent connections stay blocked on purpose: close the
		// listener and let them end with the test rather than wait for them
		close(server.done)
		_ = listener.Close()
	})
	server.wg.Add(1)
	go func() {
		defer server.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.wg.Add(1)
			go func() {
				defer server.wg.Done()
				defer func() { _ = conn.Close() }()
				// peek, so the handler still reads the whole first record
				buffered := bufio.NewReader(conn)
				_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
				first, err := buffered.Peek(1)
				if err != nil {
					return
				}
				peeked := &peekedConn{Conn: conn, reader: buffered}
				if first[0] == 0x16 {
					server.onTLS(peeked)
					return
				}
				server.onPlain(peeked)
			}()
		}
	}()
	return server
}

// peekedConn reads through the buffered reader that peeked at the first byte.
type peekedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func writeOK(conn net.Conn) {
	_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
}

func (s *probeServer) tlsConfig(t *testing.T) *tls.Config {
	t.Helper()
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificate := certServer.TLS.Certificates[0]
	certServer.Close()
	return &tls.Config{Certificates: []tls.Certificate{certificate}}
}

// scanTarget probes target with a single thread and returns the results and how
// long the scan took.
func scanTarget(t *testing.T, target string, timeout int) ([]Result, time.Duration) {
	t.Helper()
	return scanTargetWith(t, target, timeout, nil)
}

// scanTargetWith is scanTarget with the options a test needs changed.
func scanTargetWith(t *testing.T, target string, timeout int, tweak func(*Options)) ([]Result, time.Duration) {
	t.Helper()
	return scanTargetsWith(t, []string{target}, timeout, tweak)
}

// scanTargetsWith is scanTargetWith over several inputs.
func scanTargetsWith(t *testing.T, targets []string, timeout int, tweak func(*Options)) ([]Result, time.Duration) {
	t.Helper()
	var (
		mu      sync.Mutex
		results []Result
	)
	options := &Options{
		Threads:   1,
		RateLimit: 10,
		Retries:   0,
		Timeout:   timeout,
		Methods:   http.MethodGet,
		Delay:     -1,
		OnResult: func(r Result) {
			if r.Err != nil || r.URL == "" {
				return
			}
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
		InputTargetHost: targets,
	}
	if tweak != nil {
		tweak(options)
	}
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()

	started := time.Now()
	r.RunEnumeration()
	elapsed := time.Since(started)

	mu.Lock()
	defer mu.Unlock()
	return append([]Result(nil), results...), elapsed
}

// TestProbeTargetHostFollowsThePortThatWasTried covers the host a retry re-parses
// once the race is over. The other scheme is tried on the other default port, so
// when that attempt answers, the 400 upgrade that follows has to reach the port
// that answered rather than the one the input named. This is the `-u
// localhost:443` row: 443 is closed, port 80 answers the plaintext probe with a
// 400, and the upgrade has to be asked of the TLS service on 80.
func TestProbeTargetHostFollowsThePortThatWasTried(t *testing.T) {
	parse := func(raw string) *urlutil.URL {
		t.Helper()
		parsed, err := urlutil.ParseAbsoluteURL(raw, false)
		require.NoError(t, err)
		return parsed
	}

	require.Equal(t, "localhost:80", probeTargetHost("localhost:443", parse("http://localhost:80")),
		"the port the other scheme was tried on is the one a retry has to reach")
	require.Equal(t, "127.0.0.1:8443", probeTargetHost("127.0.0.1:8443", parse("https://127.0.0.1:8443")),
		"a port that is not a default one stays as it is")
	require.Equal(t, "localhost", probeTargetHost("localhost", parse("http://localhost")),
		"a bare host names no port, and the retry keeps the input")
	require.Equal(t, "localhost:80/a?b=1", probeTargetHost("localhost:443/a?b=1", parse("http://localhost:80/a?b=1")),
		"the path and query the input carried have to survive the port rewrite")
	require.Equal(t, "example.com:80/a?b=1", probeTargetHost("https://example.com:443/a?b=1", parse("http://example.com:80/a?b=1")),
		"an input that named its scheme keeps the path and query too")
	require.Equal(t, "localhost:80/redirect?url=https://example.com/x",
		probeTargetHost("localhost:443/redirect?url=https://example.com/x", parse("http://localhost:80/redirect?url=https://example.com/x")),
		"a scheme marker in the query is data, not a separator")
	require.Equal(t, "localhost:80/?next=https://example.com/x",
		probeTargetHost("localhost:443/?next=https://example.com/x", parse("http://localhost:80/?next=https://example.com/x")),
		"a query that starts with a scheme marker keeps the whole query")
	require.Equal(t, "example.com:80#section/path",
		probeTargetHost("example.com:443#section/path", parse("http://example.com:80")),
		"a fragment is not a path, and its contents are not a path either")
	require.Equal(t, "example.com:80#https://example.com/x",
		probeTargetHost("example.com:443#https://example.com/x", parse("http://example.com:80")),
		"a scheme marker inside a fragment is data")
	require.Equal(t, "user:pass@localhost:80/a?b=1",
		probeTargetHost("user:pass@localhost:443/a?b=1", parse("http://user:pass@localhost:80/a?b=1")),
		"the userinfo the input carried has to survive the port rewrite")
	require.Equal(t, "example.com:80/a",
		probeTargetHost("//example.com:443/a", parse("http://example.com:80/a")),
		"a protocol-relative input's host is not part of its path")
	require.Equal(t, "example.com:80",
		probeTargetHost("//example.com:443", parse("http://example.com:80")),
		"a protocol-relative input with no path keeps none")
	require.Equal(t, "user:pass@example.com:80?b=1",
		probeTargetHost("//user:pass@example.com:443?b=1", parse("http://user:pass@example.com:80?b=1")),
		"a protocol-relative input keeps its userinfo and query")
}

// TestSilentPlaintextProbeStartsTheOtherSchemeAtTheHalfTimeout covers a port
// that accepts a connection and never answers the plaintext attempt, which is
// the one a bare host:port is tried with first, while the same port answers over
// https. The https attempt has to be sent at the half timeout rather than after
// the whole one, so a port that never answers cannot hold the fallback back.
func TestSilentPlaintextProbeStartsTheOtherSchemeAtTheHalfTimeout(t *testing.T) {
	var tlsCfg *tls.Config
	// the plaintext attempt is accepted and never answered, which is what a
	// silent port looks like
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	var (
		mu          sync.Mutex
		tlsAnswered time.Time
	)
	server := newProbeServer(t, func(net.Conn) { <-hold }, func(conn net.Conn) {
		mu.Lock()
		tlsAnswered = time.Now()
		mu.Unlock()
		tlsConn := tls.Server(conn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		writeOK(tlsConn)
	})
	tlsCfg = server.tlsConfig(t)
	const timeout = 8

	started := time.Now()
	results, elapsed := scanTarget(t, server.addr, timeout)

	require.Len(t, results, 1)
	require.Equal(t, "https", results[0].Scheme, "the https answer is the one that exists")
	mu.Lock()
	answered := tlsAnswered
	mu.Unlock()
	require.False(t, answered.IsZero(), "the https attempt has to be sent at all")
	require.Less(t, answered.Sub(started), 6*time.Second,
		"the other scheme is tried at the half timeout, not after the whole %ds timeout", timeout)
	require.Less(t, elapsed, 3*time.Duration(timeout)*time.Second/2,
		"a host that answers nothing on the guessed scheme costs it one timeout, not two")
}

// TestSlowPlaintextAnswerIsStillFound covers a host whose plaintext answer is
// slower than the half timeout: the https attempt finds nothing, so the guessed
// scheme has to get its own timeout.
func TestSlowPlaintextAnswerIsStillFound(t *testing.T) {
	server := newProbeServer(t, func(conn net.Conn) {
		time.Sleep(4 * time.Second)
		writeOK(conn)
	}, func(net.Conn) {})

	results, _ := scanTarget(t, server.addr, 6)

	require.Len(t, results, 1)
	require.Equal(t, "http", results[0].Scheme)
	require.Equal(t, http.StatusOK, results[0].StatusCode)
}

// TestGuessedSchemeAnswerIsKeptWhenTheOtherSchemeAnswersFirst covers the scheme
// flip: the guessed scheme answers after the other one already has, and the
// answer kept has to be the guessed one. On a real host the other scheme is
// usually a redirect to the guessed one, so keeping the first answer to arrive
// reports that redirect instead of the page.
func TestGuessedSchemeAnswerIsKeptWhenTheOtherSchemeAnswersFirst(t *testing.T) {
	var tlsCfg *tls.Config
	// the plaintext attempt is the guessed one for a high port, and it answers
	// after the half timeout
	server := newProbeServer(t, func(conn net.Conn) {
		time.Sleep(5 * time.Second)
		writeOK(conn)
	}, func(conn net.Conn) {
		tlsConn := tls.Server(conn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		writeOK(tlsConn)
	})
	tlsCfg = server.tlsConfig(t)
	const timeout = 8

	results, elapsed := scanTarget(t, server.addr, timeout)

	require.Len(t, results, 1)
	require.Equal(t, "http", results[0].Scheme,
		"the guessed scheme's answer is the one kept, even when the other one arrives first")
	require.Equal(t, http.StatusOK, results[0].StatusCode)
	require.Greater(t, elapsed, 4500*time.Millisecond,
		"the https answer that arrives at the half timeout is not the one reported")
}

// TestSlowHttpsWithAHangingPlaintextPortIsStillFound covers the shape a
// maintainer reported: the plaintext attempt is accepted and never answered, and
// the same port answers https after three seconds. The answer has to be found,
// and the target must not cost two timeouts.
func TestSlowHttpsWithAHangingPlaintextPortIsStillFound(t *testing.T) {
	var tlsCfg *tls.Config
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	server := newProbeServer(t, func(net.Conn) { <-hold }, func(conn net.Conn) {
		time.Sleep(3 * time.Second)
		tlsConn := tls.Server(conn, tlsCfg)
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		writeOK(tlsConn)
	})
	tlsCfg = server.tlsConfig(t)
	const timeout = 8

	results, elapsed := scanTarget(t, server.addr, timeout)

	require.Len(t, results, 1)
	require.Equal(t, "https", results[0].Scheme)
	require.Less(t, elapsed, 3*time.Duration(timeout)*time.Second/2,
		"a slow https answer is found without waiting out two timeouts")
}

// TestSilentHostCostsOneTimeout covers a host that answers nothing on either
// scheme: with both attempts in flight the wait is the timeout plus the half the
// other one started at, not two timeouts.
func TestSilentHostCostsOneTimeout(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	server := newProbeServer(t, func(net.Conn) { <-hold }, func(net.Conn) { <-hold })
	const timeout = 4

	results, elapsed := scanTarget(t, server.addr, timeout)

	require.Empty(t, results)
	// the guessed attempt runs its own timeout, and the other one, which started
	// at the half, is bounded by its own: one and a half timeouts in total
	require.Less(t, elapsed, 6500*time.Millisecond, "a host that answers nothing costs one and a half timeouts")
}

// TestFollowRedirectKeepsTheRedirectWhenItsTargetHangs covers -fr against a
// redirect whose target never answers: the redirect response is what the host
// answered with, and it has to be reported rather than dropped for the timeout
// of the request that followed it.
func TestFollowRedirectKeepsTheRedirectWhenItsTargetHangs(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	hanging := newProbeServer(t, func(net.Conn) { <-hold }, func(net.Conn) { <-hold })
	server := newProbeServer(t, func(conn net.Conn) {
		_, _ = conn.Write([]byte("HTTP/1.1 302 Found\r\nLocation: http://" + hanging.addr +
			"/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}, func(net.Conn) {})
	const timeout = 4

	results, elapsed := scanTargetWith(t, server.addr, timeout, func(options *Options) {
		options.FollowRedirects = true
	})

	require.Len(t, results, 1)
	require.Equal(t, http.StatusFound, results[0].StatusCode,
		"the redirect the host answered with is reported even though its target hangs")
	require.Equal(t, "http", results[0].Scheme)
	// A followed redirect gets the whole chain's queueing budget at once, not one
	// hop's worth: rateLimitRedirectHeadroom is the slot interval times -maxr, the
	// deadline is extended to it on the first follow, and the h2 probe does the
	// same per hop (TestRedirectHeadroomOnlyAppliesAfterRedirect,
	// TestHTTP2ProbeSlotWaitOutlivesTimeout and
	// TestHTTP2RequestDeadlineCarriesOneSlotPerHop pin that). A target that never
	// answers therefore spends that budget, so the bound is the chain budget plus
	// the timeout rather than twice the timeout.
	chainBudget := time.Duration(timeout) * time.Second
	if hops := httpx.DefaultOptions.MaxRedirects; hops > 0 {
		// a slot takes one second with one thread and -rl 10
		chainBudget += time.Duration(hops) * time.Second
	}
	require.Less(t, elapsed, chainBudget+2*time.Second,
		"the redirect was kept, but the scan took %s against a chain budget of %s", elapsed, chainBudget)
}

// TestDiscardedOtherSchemeRequestIsCancelled covers a guessed scheme that
// answers after the other scheme has been sent: the other request is the one
// discarded, and it has to be cancelled when the guessed answer is kept rather
// than run on to its timeout after the scan has returned.
func TestDiscardedOtherSchemeRequestIsCancelled(t *testing.T) {
	otherSeen := make(chan struct{})
	otherClosed := make(chan struct{})
	var seenOnce, closedOnce sync.Once
	server := newProbeServer(t, func(conn net.Conn) {
		// answer only once the other scheme is in flight, so that attempt is the
		// one left running when the guessed answer is kept
		select {
		case <-otherSeen:
		case <-time.After(3 * time.Second):
		}
		writeOK(conn)
	}, func(conn net.Conn) {
		seenOnce.Do(func() { close(otherSeen) })
		buf := make([]byte, 1024)
		for {
			if _, err := conn.Read(buf); err != nil {
				closedOnce.Do(func() { close(otherClosed) })
				return
			}
		}
	})
	const timeout = 4

	results, _ := scanTarget(t, server.addr, timeout)

	require.Len(t, results, 1)
	require.Equal(t, "http", results[0].Scheme)
	select {
	case <-otherClosed:
	case <-time.After(time.Second):
		t.Fatal("the discarded https attempt stayed open after the scan returned")
	}
}

// TestRateLimitedTargetDoesNotRaceItsOwnToken covers a scan whose threads queue
// for rate-limit tokens: the wait for a token is not time the probe had, so it
// must not bring the other scheme forward. With a token a second, one thread and
// a 1s timeout, every target but the first waits longer than the half timeout
// for its token, and used to be sent on the other scheme too: the same headers,
// on the other port, for an answer that was then thrown away.
func TestRateLimitedTargetDoesNotRaceItsOwnToken(t *testing.T) {
	var tlsCfg *tls.Config
	var handshakes atomic.Int32
	// one server per target: the runner probes a repeated input once, and the
	// only addresses a test can rely on are the ones it binds itself
	targets := make([]string, 4)
	for i := range targets {
		server := newProbeServer(t, func(conn net.Conn) {
			writeOK(conn)
		}, func(conn net.Conn) {
			handshakes.Add(1)
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			writeOK(tlsConn)
		})
		targets[i] = server.addr
		tlsCfg = server.tlsConfig(t)
	}

	results, _ := scanTargetsWith(t, targets, 1, func(options *Options) {
		options.RateLimit = 1
	})

	require.Len(t, results, len(targets), "every target answers on the guessed scheme")
	// a leftover attempt is sent as soon as it has a token, so give it the time
	// it would need to reach the server before counting handshakes
	time.Sleep(500 * time.Millisecond)
	require.Zero(t, handshakes.Load(), "a target queued for its token is not probed on the other scheme")
}

// A request that changes state must not go out on both schemes: the alternate
// is started at the half timeout only for methods a second send cannot act
// twice for. With POST the other scheme waits for the guessed attempt to fail,
// which is the order the merge base sent them in.
func TestUnsafeMethodIsNotSentOnBothSchemes(t *testing.T) {
	var conns atomic.Int64
	hold := func(conn net.Conn) {
		conns.Add(1)
		buf := make([]byte, 1024)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}
	server := newProbeServer(t, hold, hold)

	done := make(chan struct{})
	go func() {
		defer close(done)
		scanTargetWith(t, server.addr, 4, func(options *Options) {
			options.Methods = http.MethodPost
		})
	}()

	// Past the half timeout the guessed attempt is still in flight, so a second
	// connection here would be the POST sent twice.
	time.Sleep(3 * time.Second)
	require.EqualValues(t, 1, conns.Load(), "the other scheme was sent before the guessed attempt failed")

	<-done
}

// TestDiscardedAlternateGrabDoesNotHoldTheAnswer covers a discarded alternate
// whose TLS grab cannot be stopped: with -ztls -tls-grab the alternate grabs the
// TLS service after its own request is done, with a context of its own, so
// stopping the request does not end the grab. The answer the race already
// decided must not be held for the grab's timeout.
func TestDiscardedAlternateGrabDoesNotHoldTheAnswer(t *testing.T) {
	const timeout = 4
	var tlsCfg *tls.Config
	var (
		mu      sync.Mutex
		tlsSeen int
	)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	server := newProbeServer(t,
		func(conn net.Conn) {
			// the guessed plaintext attempt answers after the alternate started
			time.Sleep(7 * timeout * time.Second / 10)
			writeOK(conn)
		},
		func(conn net.Conn) {
			mu.Lock()
			tlsSeen++
			seen := tlsSeen
			mu.Unlock()
			if seen > 1 {
				// the grab of the discarded alternate: accepted, never answered
				<-hold
				return
			}
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			writeOK(tlsConn)
		})
	tlsCfg = server.tlsConfig(t)

	results, elapsed := scanTargetWith(t, server.addr, timeout, func(o *Options) {
		o.ZTLS = true
		o.TLSGrab = true
	})
	require.NotEmpty(t, results, "the guessed answer has to be reported")
	require.Less(t, elapsed, time.Duration(timeout)*time.Second,
		"the discarded alternate's TLS grab held the answer for its own timeout")
}
