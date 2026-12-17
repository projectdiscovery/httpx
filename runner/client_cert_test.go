package runner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestValidateOptionsClientCert(t *testing.T) {
	require.Error(t, (&Options{ClientCertFile: "client.pem"}).ValidateOptions())
	require.Error(t, (&Options{ClientKeyFile: "client.key"}).ValidateOptions())
	require.NoError(t, (&Options{ClientCertFile: "client.pem", ClientKeyFile: "client.key"}).ValidateOptions())
}

// writeClientCert writes a self-signed client certificate and its key as PEM files.
func writeClientCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "httpx-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	dir := t.TempDir()
	certFile = filepath.Join(dir, "client.pem")
	keyFile = filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certFile, keyFile
}

func TestClientCertFlags(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	certFile, keyFile := writeClientCert(t)

	// failed probes never reach OnResult, so count the answered ones
	answered := func(certFile, keyFile string) int {
		var count int
		r, err := New(&Options{
			InputTargetHost: []string{server.URL},
			ClientCertFile:  certFile,
			ClientKeyFile:   keyFile,
			Timeout:         5,
			Threads:         1,
			DisableStdin:    true,
			OnResult: func(result Result) {
				if result.Err == nil && result.StatusCode == http.StatusOK {
					count++
				}
			},
		})
		require.NoError(t, err)
		defer r.Close()
		r.RunEnumeration()
		return count
	}

	require.Zero(t, answered("", ""), "the server should refuse a client without a certificate")
	require.Equal(t, 1, answered(certFile, keyFile))

	_, err := New(&Options{ClientCertFile: filepath.Join(t.TempDir(), "missing.pem"), ClientKeyFile: keyFile})
	require.ErrorContains(t, err, "could not load client certificate")
}
