package runner

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A probe that opens its own connections has to take the route its request took,
// through the proxy when one applies to that URL. -jarm used the shared dialer,
// so its handshakes left from this machine while the request went through the
// proxy: a scan through a proxy leaked the address the user was hiding.
func TestJarmProbeGoesThroughTheProxy(t *testing.T) {
	for _, scheme := range []string{"http://", "ftp://"} {
		t.Run(strings.TrimSuffix(scheme, "://"), func(t *testing.T) {
			testJarmProbeRoute(t, scheme)
		})
	}
}

// testJarmProbeRoute scans an https target through a tunnel proxy whose URL uses
// proxyScheme and checks that every handshake the target completed came from a
// tunnel the proxy opened. The ftp case covers a proxy httpx cannot build a
// probe dialer for: the main request still goes through the proxy, and the
// fingerprint has to be skipped rather than dial the target directly.
func testJarmProbeRoute(t *testing.T, proxyScheme string) {
	t.Helper()

	var targetMu sync.Mutex
	// the peer address of every handshake the target completed
	var handshakePeers []string
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>ok</body></html>")
	}))
	target.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		targetMu.Lock()
		handshakePeers = append(handshakePeers, info.Conn.RemoteAddr().String())
		targetMu.Unlock()
		return nil, nil
	}}
	target.StartTLS()
	defer func() { target.Close() }()

	var proxyMu sync.Mutex
	// the address the proxy's own connection to the target came from, one per
	// tunnel it opened
	var tunnelSources []string
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				reader := bufio.NewReader(conn)
				req, err := http.ReadRequest(reader)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				// a proxy URL whose scheme is not http reaches Go as CONNECT //host:port
				addr := req.Host
				if req.URL != nil && req.URL.Host != "" {
					addr = req.URL.Host
				}
				addr = strings.TrimPrefix(strings.TrimPrefix(addr, "//"), "/")
				upstream, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()
				proxyMu.Lock()
				tunnelSources = append(tunnelSources, upstream.LocalAddr().String())
				proxyMu.Unlock()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() { _, _ = io.Copy(upstream, reader) }()
				_, _ = io.Copy(conn, upstream)
			}(conn)
		}
	}()

	options := &Options{
		Threads:                   1,
		RateLimit:                 100,
		Retries:                   0,
		Timeout:                   5,
		Delay:                     -1,
		Methods:                   http.MethodGet,
		NoFallbackScheme:          true,
		DisableStdout:             true,
		InputTargetHost:           []string{target.URL},
		MaxResponseBodySizeToRead: 1 << 20,
		MaxResponseBodySizeToSave: 1 << 20,
		Proxy:                     proxyScheme + listener.Addr().String(),
		Jarm:                      true,
		OnResult:                  func(Result) {},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
	require.NoError(t, r.Err())

	// every handshake the target completed has to come from a tunnel the proxy
	// opened; a direct handshake would carry this machine's own source port
	// instead, which no tunnel used
	matches := func() (int, []string) {
		proxyMu.Lock()
		sources := append([]string(nil), tunnelSources...)
		proxyMu.Unlock()
		targetMu.Lock()
		peers := append([]string(nil), handshakePeers...)
		targetMu.Unlock()
		fromProxy := 0
		var direct []string
		for _, peer := range peers {
			if slices.Contains(sources, peer) {
				fromProxy++
				continue
			}
			direct = append(direct, peer)
		}
		return fromProxy, direct
	}

	// the proxy tunnels on its own goroutines, so let the last ones land: wait
	// until no new handshake has arrived for a moment
	var fromProxy int
	var direct []string
	lastCount, stable := -1, 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		fromProxy, direct = matches()
		if count := fromProxy + len(direct); count == lastCount {
			if stable++; stable >= 6 {
				break
			}
		} else {
			lastCount, stable = count, 0
		}
		time.Sleep(50 * time.Millisecond)
	}
	fromProxy, direct = matches()

	require.Positive(t, fromProxy, "the request went through the proxy")
	require.Empty(t, direct, "handshakes that did not come through a proxy tunnel")
	// -jarm fingerprints the target, so an http proxy tunnels more than the one
	// request: a run that skipped the fingerprint would pass the checks above.
	// An ftp proxy cannot build the probe dialer, so the fingerprint is skipped
	// there and the request alone is the expected result.
	if proxyScheme == "http://" {
		require.Greater(t, fromProxy, 1, "the fingerprint did not reach the target through the proxy")
	}
}
