package httpx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDoUnsafe_UsesSNIName checks that -sni reaches the TLS handshake of an
// unsafe request, as it does for a regular one.
func TestDoUnsafe_UsesSNIName(t *testing.T) {
	gotSNI := make(chan string, 4)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	ts.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotSNI <- hello.ServerName
			return nil, nil
		},
	}
	ts.StartTLS()
	defer ts.Close()

	for _, unsafe := range []bool{false, true} {
		options := DefaultOptions
		options.CdnCheck = "false"
		options.Timeout = 2 * time.Second
		options.RetryMax = 0
		options.Unsafe = unsafe
		options.SniName = "sni.example.com"
		ht, err := New(&options)
		require.NoError(t, err)

		req, err := ht.NewRequest(http.MethodGet, ts.URL+"/")
		require.NoError(t, err)
		resp, err := ht.Do(req, UnsafeOptions{})
		require.NoError(t, err, "unsafe=%v", unsafe)
		require.Equal(t, http.StatusOK, resp.StatusCode, "unsafe=%v", unsafe)

		select {
		case sni := <-gotSNI:
			require.Equal(t, "sni.example.com", sni, "unsafe=%v", unsafe)
		default:
			t.Fatalf("unsafe=%v: no TLS handshake seen", unsafe)
		}
		for len(gotSNI) > 0 {
			<-gotSNI
		}
	}
}
