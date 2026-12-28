package runner

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	var targetMu sync.Mutex
	handshakes := 0
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>ok</body></html>")
	}))
	target.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		targetMu.Lock()
		handshakes++
		targetMu.Unlock()
		return nil, nil
	}}
	target.StartTLS()
	defer func() { target.Close() }()

	var proxyMu sync.Mutex
	connects := 0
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
				proxyMu.Lock()
				connects++
				proxyMu.Unlock()
				upstream, err := net.Dial("tcp", req.Host)
				if err != nil {
					return
				}
				defer func() { _ = upstream.Close() }()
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
		Proxy:                     "http://" + listener.Addr().String(),
		Jarm:                      true,
		OnResult:                  func(Result) {},
	}
	require.NoError(t, options.ValidateOptions())
	r, err := New(options)
	require.NoError(t, err)
	defer r.Close()
	r.RunEnumeration()
	require.NoError(t, r.Err())

	// the proxy tunnels on its own goroutines, so let the last ones land
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		proxyMu.Lock()
		seen := connects
		proxyMu.Unlock()
		targetMu.Lock()
		made := handshakes
		targetMu.Unlock()
		if seen >= made && made > 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	proxyMu.Lock()
	seen := connects
	proxyMu.Unlock()
	targetMu.Lock()
	made := handshakes
	targetMu.Unlock()

	require.Greater(t, made, 1, "the scan made more than the one request")
	require.GreaterOrEqual(t, seen, made, "every handshake went through the proxy")
}
