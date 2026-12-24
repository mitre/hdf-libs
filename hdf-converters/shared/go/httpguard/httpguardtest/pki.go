// Package httpguardtest issues the throwaway certificates a mutual-TLS test
// needs, as net/http/httptest supplies a throwaway server.
package httpguardtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Validity is fixed rather than derived from the clock, so a certificate's
// verdict never depends on when the test runs.
var (
	notBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
)

// PKI is a certificate authority that issues one test's certificates.
type PKI struct {
	// Cert is the authority's self-signed certificate.
	Cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	serial int64
}

// NewPKI creates a certificate authority.
func NewPKI(t testing.TB) *PKI {
	t.Helper()
	key := newKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"Test CA"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating the CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the CA certificate: %v", err)
	}
	return &PKI{Cert: cert, key: key, serial: 1}
}

// Pool returns a pool holding only this authority, for a server to verify
// client certificates against.
func (p *PKI) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.Cert)
	return pool
}

// WriteCA writes the authority's certificate as PEM and returns its path.
func (p *PKI) WriteCA(t testing.TB) string {
	t.Helper()
	return writePEM(t, "ca.pem", "CERTIFICATE", p.Cert.Raw)
}

// ServerCertificate issues a certificate for a server listening on loopback.
func (p *PKI) ServerCertificate(t testing.TB) tls.Certificate {
	t.Helper()
	key := newKey(t)
	der, cert := p.issue(t, &x509.Certificate{
		Subject:     pkix.Name{Organization: []string{"Test Server"}},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}
}

// WriteClientPair issues a client certificate whose subject common name is
// commonName, writes it and its key as PEM, and returns both paths.
func (p *PKI) WriteClientPair(t testing.TB, commonName string) (certPath, keyPath string) {
	t.Helper()
	key := newKey(t)
	der, _ := p.issue(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: commonName, Organization: []string{"Test Client"}},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, key)
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("encoding the client key: %v", err)
	}
	return writePEM(t, "client.pem", "CERTIFICATE", der), writePEM(t, "client.key", "EC PRIVATE KEY", keyDER)
}

func (p *PKI) issue(t testing.TB, template *x509.Certificate, key *ecdsa.PrivateKey) ([]byte, *x509.Certificate) {
	t.Helper()
	p.serial++
	template.SerialNumber = big.NewInt(p.serial)
	template.NotBefore = notBefore
	template.NotAfter = notAfter
	der, err := x509.CreateCertificate(rand.Reader, template, p.Cert, &key.PublicKey, p.key)
	if err != nil {
		t.Fatalf("issuing a certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing an issued certificate: %v", err)
	}
	return der, cert
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	return key
}

func writePEM(t testing.TB, name, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("writing %s: %v", name, err)
	}
	return path
}
