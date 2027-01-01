package httpx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestTLSHostPortStripsIPv6BracketsWithoutPort(t *testing.T) {
	tests := []struct {
		rawURL   string
		wantHost string
		wantPort string
	}{
		{rawURL: "https://[::1]/", wantHost: "::1", wantPort: "443"},
		{rawURL: "https://[::1]:8443/", wantHost: "::1", wantPort: "8443"},
		{rawURL: "https://example.com/", wantHost: "example.com", wantPort: "443"},
		{rawURL: "https://example.com:8443/", wantHost: "example.com", wantPort: "8443"},
	}

	for _, tc := range tests {
		req, err := http.NewRequest(http.MethodGet, tc.rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest(%q): %v", tc.rawURL, err)
		}
		gotHost, gotPort := tlsHostPort(req.URL)
		if gotHost != tc.wantHost || gotPort != tc.wantPort {
			t.Errorf("tlsHostPort(%q) = (%q, %q), want (%q, %q)", tc.rawURL, gotHost, gotPort, tc.wantHost, tc.wantPort)
		}
	}
}

func TestTLSGrabIPv6WithoutPort(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://[::1]/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	h := &HTTPX{}
	got := h.TLSGrab(&http.Response{
		Request: req,
		TLS: &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{cert},
		},
	})
	if got == nil {
		t.Fatal("TLSGrab returned nil")
	}
	if got.Host != "::1" || got.Port != "443" {
		t.Fatalf("TLSGrab got Host=%q Port=%q, want Host=%q Port=%q", got.Host, got.Port, "::1", "443")
	}
	if got.MisMatched {
		t.Fatalf("TLSGrab got MisMatched=true for IPv6 cert SAN ::1, want false")
	}

	otherReq, err := http.NewRequest(http.MethodGet, "https://[::2]/", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	other := h.TLSGrab(&http.Response{
		Request: otherReq,
		TLS: &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{cert},
		},
	})
	if other == nil || !other.MisMatched {
		t.Fatalf("TLSGrab got MisMatched=false for host ::2 against cert SAN ::1, want true")
	}
}

func TestConvertCertificateToResponseDoesNotMutateDNSNames(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		Subject:      pkix.Name{CommonName: "*.cn.example"},
		DNSNames:     []string{"a.example", "b.example", "c.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cap(cert.DNSNames) == len(cert.DNSNames) {
		t.Skip("parsed DNSNames has no spare capacity")
	}
	spare := cert.DNSNames[:cap(cert.DNSNames)]
	spare[len(cert.DNSNames)] = "untouched"

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp := convertCertificateToResponse("a.example", cert)
			if !resp.WildCardCert {
				t.Errorf("WildCardCert=false for CN *.cn.example, want true")
			}
		}()
	}
	wg.Wait()
	if spare[len(cert.DNSNames)] != "untouched" {
		t.Fatalf("convertCertificateToResponse wrote %q into cert.DNSNames backing array", spare[len(cert.DNSNames)])
	}
}

func TestZTLSGrabClosesConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	closed := make(chan struct{})
	var closeOnce sync.Once
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closeOnce.Do(func() { close(closed) })
		}
	}
	srv.StartTLS()
	defer srv.Close()

	opts := DefaultOptions
	opts.ZTLS = true
	opts.Timeout = 5 * time.Second
	h, err := New(&opts)
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	t.Cleanup(h.Dialer.Close)

	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	got := h.ZTLSGrab(&http.Response{Request: req})
	if got == nil {
		t.Fatal("ZTLSGrab returned nil, want TLS metadata")
	}

	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("ZTLSGrab leaked TLS connection (peer never saw EOF/close)")
	}
}
