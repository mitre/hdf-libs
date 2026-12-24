package httpguard

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/httpguard/httpguardtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewHTTPClient_Default(t *testing.T) {
	client, err := NewHTTPClient(TLSOptions{})
	require.NoError(t, err)
	require.NotNil(t, client)

	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok, "transport should be *http.Transport")
	assert.Equal(t, 10*time.Second, transport.TLSHandshakeTimeout)
	assert.Equal(t, 30*time.Second, transport.ResponseHeaderTimeout)
	assert.Nil(t, transport.TLSClientConfig.RootCAs, "default should use system CA pool")
	assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewHTTPClient_Insecure(t *testing.T) {
	// Capture stderr warning
	client, err := NewHTTPClient(TLSOptions{Insecure: true})
	require.NoError(t, err)
	require.NotNil(t, client)

	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	assert.True(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewHTTPClient_CACert(t *testing.T) {
	certPath := httpguardtest.NewPKI(t).WriteCA(t)

	client, err := NewHTTPClient(TLSOptions{CACertPath: certPath})
	require.NoError(t, err)
	require.NotNil(t, client)

	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, transport.TLSClientConfig.RootCAs, "should have custom CA pool")
	assert.False(t, transport.TLSClientConfig.InsecureSkipVerify)
}

func TestNewHTTPClient_CACertNotFound(t *testing.T) {
	_, err := NewHTTPClient(TLSOptions{CACertPath: "/nonexistent/ca.pem"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to read CA certificate file")
}

func TestNewHTTPClient_CACertInvalidPEM(t *testing.T) {
	tmpDir := t.TempDir()
	badCert := filepath.Join(tmpDir, "bad-ca.pem")
	require.NoError(t, os.WriteFile(badCert, []byte("not a PEM certificate"), 0o600))

	_, err := NewHTTPClient(TLSOptions{CACertPath: badCert})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no valid PEM certificates")
}

func TestNewHTTPClient_InsecureConnectsToSelfSigned(t *testing.T) {
	// Start a TLS server with a self-signed cert.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Default client should fail (self-signed cert).
	defaultClient, err := NewHTTPClient(TLSOptions{})
	require.NoError(t, err)
	req1, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	require.NoError(t, err)
	_, err = defaultClient.Do(req1) //nolint:bodyclose,gosec // error path; httptest URL is not user-tainted
	require.Error(t, err, "default client should reject self-signed cert")

	// Insecure client should succeed.
	insecureClient, err := NewHTTPClient(TLSOptions{Insecure: true})
	require.NoError(t, err)
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	require.NoError(t, err)
	resp, err := insecureClient.Do(req2) //nolint:gosec // httptest URL is not user-tainted
	require.NoError(t, err, "insecure client should accept self-signed cert")
	defer resp.Body.Close() //nolint:errcheck
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestNewHTTPClient_CACertConnectsToCustomCA(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	serverCert := pki.ServerCertificate(t)
	caCertPath := pki.WriteCA(t)

	// Start TLS server with the signed cert.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	// Default client should fail (unknown CA).
	defaultClient, err := NewHTTPClient(TLSOptions{})
	require.NoError(t, err)
	req1, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	require.NoError(t, err)
	_, err = defaultClient.Do(req1) //nolint:bodyclose,gosec // error path; httptest URL is not user-tainted
	require.Error(t, err, "default client should reject unknown CA")

	// Client with custom CA should succeed.
	caClient, err := NewHTTPClient(TLSOptions{CACertPath: caCertPath})
	require.NoError(t, err)
	req2, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	require.NoError(t, err)
	resp, err := caClient.Do(req2) //nolint:gosec // httptest URL is not user-tainted
	require.NoError(t, err, "client with custom CA should accept server cert")
	defer resp.Body.Close() //nolint:errcheck
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestNewHTTPClient_MinTLS12(t *testing.T) {
	client, err := NewHTTPClient(TLSOptions{})
	require.NoError(t, err)
	transport, ok := client.Transport.(*http.Transport)
	require.True(t, ok)
	assert.Equal(t, uint16(tls.VersionTLS12), transport.TLSClientConfig.MinVersion)
}

func TestValidateAndBuildAPIURL(t *testing.T) {
	tests := []struct {
		name    string
		rawURL  string
		path    string
		wantErr bool
	}{
		{"https valid", "https://example.com", "/api/v1", false},
		{"http valid", "http://example.com", "/api/v1", false},
		{"ftp invalid", "ftp://example.com", "/api/v1", true},
		{"no scheme", "example.com", "/api/v1", true},
		{"empty", "", "/api/v1", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ValidateAndBuildAPIURL(tt.rawURL, tt.path, "Test")
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.path, u.Path)
			}
		})
	}
}

// mTLS is what eMASS requires, and TLSOptions could not express it.
func TestNewHTTPClient_ClientCertificate(t *testing.T) {
	pki := httpguardtest.NewPKI(t)
	serverCert := pki.ServerCertificate(t)
	clientCertPath, clientKeyPath := pki.WriteClientPair(t, "test-client")

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.Pool(),
	}
	srv.StartTLS()
	defer srv.Close()

	caCertPath := pki.WriteCA(t)

	t.Run("without a client certificate the handshake is refused", func(t *testing.T) {
		client, err := NewHTTPClient(TLSOptions{CACertPath: caCertPath})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		require.NoError(t, err)
		_, err = client.Do(req) //nolint:bodyclose,gosec // error path; httptest URL is not user-tainted
		require.Error(t, err, "a server requiring client auth must reject a client that presents none")
	})

	t.Run("with a client certificate the handshake succeeds", func(t *testing.T) {
		client, err := NewHTTPClient(TLSOptions{
			CACertPath:     caCertPath,
			ClientCertPath: clientCertPath,
			ClientKeyPath:  clientKeyPath,
		})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		require.NoError(t, err)
		resp, err := client.Do(req) //nolint:gosec // httptest URL is not user-tainted
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	})
}

// A half-configured or unreadable pair must fail at construction, naming which
// part is wrong, rather than at the first request.
func TestNewHTTPClient_ClientCertificateErrors(t *testing.T) {
	certPath, keyPath := httpguardtest.NewPKI(t).WriteClientPair(t, "test-client")

	t.Run("cert without key", func(t *testing.T) {
		_, err := NewHTTPClient(TLSOptions{ClientCertPath: certPath})
		require.Error(t, err)
		require.Contains(t, err.Error(), "ClientKeyPath")
	})

	t.Run("key without cert", func(t *testing.T) {
		_, err := NewHTTPClient(TLSOptions{ClientKeyPath: keyPath})
		require.Error(t, err)
		require.Contains(t, err.Error(), "ClientCertPath")
	})

	t.Run("missing file", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent.pem")
		_, err := NewHTTPClient(TLSOptions{ClientCertPath: absent, ClientKeyPath: keyPath})
		require.Error(t, err)
		// The offending path must appear, not just the static prefix — otherwise
		// the assertion survives the message dropping the thing it names. Match the
		// quoted form the %q verb emits: on Windows a raw path's backslashes are
		// escaped in the message and never match literally.
		require.Contains(t, err.Error(), strconv.Quote(absent))
	})

	t.Run("missing key file", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent.key")
		_, err := NewHTTPClient(TLSOptions{ClientCertPath: certPath, ClientKeyPath: absent})
		require.Error(t, err)
		require.Contains(t, err.Error(), strconv.Quote(absent))
		require.NotContains(t, err.Error(), "encrypted", "an absent key is not an encrypted one")
	})

	t.Run("mismatched pair", func(t *testing.T) {
		otherPath := httpguardtest.NewPKI(t).WriteCA(t)
		_, err := NewHTTPClient(TLSOptions{ClientCertPath: otherPath, ClientKeyPath: keyPath})
		require.Error(t, err)
		require.Contains(t, err.Error(), strconv.Quote(otherPath), "the error must name which certificate failed")
		require.Contains(t, err.Error(), strconv.Quote(keyPath), "and which key it was paired against")
	})
}

// NewTLSConfig is NewHTTPClient's TLS half, for a caller that has to keep its
// own http.Client, such as one carrying a redirect policy.
func TestNewTLSConfig_CarriesTheClientCertificate(t *testing.T) {
	certPath, keyPath := httpguardtest.NewPKI(t).WriteClientPair(t, "tls-config-client")

	cfg, err := NewTLSConfig(TLSOptions{ClientCertPath: certPath, ClientKeyPath: keyPath})
	require.NoError(t, err)
	require.Len(t, cfg.Certificates, 1)
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	require.NoError(t, err)
	assert.Equal(t, "tls-config-client", leaf.Subject.CommonName)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
}

// tls.LoadX509KeyPair cannot decrypt a key, and reports one only as a key it
// failed to parse. The check reads just the PEM label and headers, so each body
// here is a placeholder no key parser accepts, standing in for ciphertext.
func TestNewTLSConfig_NamesAnEncryptedKeyAsEncrypted(t *testing.T) {
	certPath, _ := httpguardtest.NewPKI(t).WriteClientPair(t, "encrypted-key-client")
	placeholder := []byte("placeholder ciphertext")

	for name, block := range map[string]*pem.Block{
		"PKCS#8, as openssl genpkey writes it": {Type: "ENCRYPTED PRIVATE KEY", Bytes: placeholder},
		"legacy PEM, as openssl -traditional writes it": {
			Type:    "EC PRIVATE KEY",
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,9ABBD6D8BF85705FBED52EB04061B9E6"},
			Bytes:   placeholder,
		},
	} {
		t.Run(name, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), "encrypted.key")
			require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600))

			_, err := NewTLSConfig(TLSOptions{ClientCertPath: certPath, ClientKeyPath: keyPath})
			require.Error(t, err)
			assert.Contains(t, err.Error(), strconv.Quote(keyPath))
			assert.Contains(t, err.Error(), "is encrypted")
			assert.Contains(t, err.Error(), "openssl pkey")
			assert.ErrorIs(t, err, ErrEncryptedKey, "a caller must be able to tell this case apart without reading the message")
		})
	}

	t.Run("a corrupt key that is not encrypted is not called encrypted", func(t *testing.T) {
		keyPath := filepath.Join(t.TempDir(), "corrupt.key")
		require.NoError(t, os.WriteFile(keyPath,
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: placeholder}), 0o600))

		_, err := NewTLSConfig(TLSOptions{ClientCertPath: certPath, ClientKeyPath: keyPath})
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "encrypted")
	})
}

func TestReadLimitedBody(t *testing.T) {
	t.Run("reads body within limit", func(t *testing.T) {
		body, err := ReadLimitedBody(strings.NewReader("hello"), 100)
		require.NoError(t, err)
		assert.Equal(t, "hello", string(body))
	})

	t.Run("reads body at exact limit", func(t *testing.T) {
		data := strings.Repeat("x", 100)
		body, err := ReadLimitedBody(strings.NewReader(data), 100)
		require.NoError(t, err)
		assert.Len(t, body, 100)
	})

	t.Run("rejects body exceeding limit", func(t *testing.T) {
		data := strings.Repeat("x", 101)
		_, err := ReadLimitedBody(strings.NewReader(data), 100)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exceeded")
	})
}
