package runner

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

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
		InputTargetHost: []string{target},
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

// TestSilentPlaintextProbeDoesNotWaitTheWholeTimeout covers a port that accepts
// a connection and never answers the plaintext attempt, which is the one a bare
// host:port is tried with first, while the same port answers over https: the
// speculative attempt used to hold the whole -timeout before the https fallback
// started.
func TestSilentPlaintextProbeDoesNotWaitTheWholeTimeout(t *testing.T) {
	var tlsCfg *tls.Config
	// the plaintext attempt is accepted and never answered, which is what a
	// silent port looks like
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	server := newProbeServer(t, func(net.Conn) { <-hold }, func(conn net.Conn) {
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
	require.Equal(t, "https", results[0].Scheme, "the https answer is the one that exists")
	require.Less(t, elapsed, 6*time.Second,
		"the fallback must start at the speculative deadline, not at the whole %ds timeout", timeout)
}

// TestSlowPlaintextAnswerIsStillFound covers a host whose plaintext answer is
// slower than the speculative deadline: the https attempt finds nothing, so the
// guessed scheme has to get its full -timeout.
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

// TestSlowHttpsWithAHangingPlaintextPortIsFoundInItsOwnTime covers the shape a
// maintainer timed: the plaintext attempt is accepted and never answered, and
// the same port answers https after three seconds. Both are in flight at once,
// so the answer is found when it comes rather than after two timeouts.
func TestSlowHttpsWithAHangingPlaintextPortIsFoundInItsOwnTime(t *testing.T) {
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
	require.Less(t, elapsed, 7500*time.Millisecond,
		"the slow scheme answers when it comes, not after both timeouts")
}

// TestSilentHostCostsOneTimeout covers a host that answers nothing on either
// scheme: with both attempts in flight the wait is the timeout, not the timeout
// plus the fallback.
func TestSilentHostCostsOneTimeout(t *testing.T) {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	server := newProbeServer(t, func(net.Conn) { <-hold }, func(net.Conn) { <-hold })
	const timeout = 4

	results, elapsed := scanTarget(t, server.addr, timeout)

	require.Empty(t, results)
	// the guessed attempt runs its full timeout, and the other one, which started
	// at the half, is bounded by its own: one and a half timeouts in total
	require.Less(t, elapsed, 6500*time.Millisecond, "a host that answers nothing costs one and a half timeouts")
}
