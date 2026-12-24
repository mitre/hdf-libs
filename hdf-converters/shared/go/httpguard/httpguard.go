// Package httpguard provides the guarded HTTP primitives shared by API clients
// in either direction: TLS configuration including mutual TLS, URL validation,
// and bounded response reading.
//
// It lives here rather than under fetchers/ so the inbound fetchers and the
// outbound push transports share one set of guards.
package httpguard

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// ErrEncryptedKey reports a passphrase-protected client key, which
// tls.LoadX509KeyPair cannot load. It is a sentinel so a caller can tell it from
// a missing or mismatched key without reading the message.
var ErrEncryptedKey = errors.New("client key is encrypted")

// TLSOptions configures TLS behavior for API clients in either direction,
// inbound fetchers and outbound pushers alike.
// Zero value means standard TLS with system CA pool.
type TLSOptions struct {
	// CACertPath is the path to a PEM-encoded CA certificate bundle.
	// When set, these CAs are appended to the system pool.
	CACertPath string

	// Insecure disables TLS certificate verification entirely.
	// This is intended for development/testing only and prints a warning to stderr.
	Insecure bool

	// ClientCertPath and ClientKeyPath are paths to a PEM-encoded client
	// certificate and its private key, presented for mutual TLS. Both must be
	// set together. Required by APIs that authenticate the client by
	// certificate rather than by a bearer credential alone.
	ClientCertPath string
	ClientKeyPath  string
}

// NewHTTPClient creates an *http.Client configured with TLS settings from opts.
// If opts is zero-valued, a plain client with reasonable timeouts is returned.
func NewHTTPClient(opts TLSOptions) (*http.Client, error) {
	tlsConfig, err := NewTLSConfig(opts)
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Minute, // Overall request timeout including body read
	}, nil
}

// NewTLSConfig builds the *tls.Config NewHTTPClient installs, for a caller that
// must keep an http.Client it did not build, such as one carrying a redirect
// policy that a replacement would drop.
func NewTLSConfig(opts TLSOptions) (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	// Loaded before the Insecure short-circuit: a half-configured pair is a
	// configuration error either way, and failing here beats failing at the
	// first request.
	clientCert, err := loadClientCertificate(opts)
	if err != nil {
		return nil, err
	}
	if clientCert != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCert}
	}

	if opts.Insecure {
		tlsConfig.InsecureSkipVerify = true //#nosec G402 -- user explicitly requested --insecure
		fmt.Fprintln(os.Stderr, "WARNING: TLS certificate verification is disabled. This is insecure.")
		return tlsConfig, nil
	}

	if opts.CACertPath != "" {
		pool, err := loadCACertPool(opts.CACertPath)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = pool
	}

	return tlsConfig, nil
}

// loadClientCertificate loads the client certificate and key when both are set,
// returning nil when neither is. Setting only one is rejected by name, because
// the likely cause is a half-filled configuration rather than a deliberate choice.
func loadClientCertificate(opts TLSOptions) (*tls.Certificate, error) {
	switch {
	case opts.ClientCertPath == "" && opts.ClientKeyPath == "":
		return nil, nil
	case opts.ClientKeyPath == "":
		return nil, fmt.Errorf("ClientCertPath is set but ClientKeyPath is empty: both are required for mutual TLS")
	case opts.ClientCertPath == "":
		return nil, fmt.Errorf("ClientKeyPath is set but ClientCertPath is empty: both are required for mutual TLS")
	}

	cert, err := tls.LoadX509KeyPair(opts.ClientCertPath, opts.ClientKeyPath)
	if err != nil {
		if keyIsEncrypted(opts.ClientKeyPath) {
			return nil, fmt.Errorf("%w: %q cannot be loaded, so decrypt it first, "+
				"for example with openssl pkey -in <key> -out <decrypted-key>", ErrEncryptedKey, opts.ClientKeyPath)
		}
		return nil, fmt.Errorf("failed to load client certificate %q and key %q: %w",
			opts.ClientCertPath, opts.ClientKeyPath, err)
	}
	return &cert, nil
}

// keyIsEncrypted reports whether the PEM file at path holds a passphrase-protected
// key, in the PKCS#8 form or the legacy one marked by a Proc-Type header. It runs
// only after a load has failed, to say why in terms an operator can act on.
func keyIsEncrypted(path string) bool {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return false
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return false
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			return true
		}
		data = rest
	}
}

// loadCACertPool reads a PEM-encoded CA bundle and returns a cert pool
// containing both the system CAs and the provided certificates.
func loadCACertPool(path string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(path) //#nosec G304 -- path is user-provided CA cert, intentional
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate file %q: %w", path, err)
	}

	pool, err := x509.SystemCertPool()
	if err != nil {
		// Fall back to an empty pool if the system pool is unavailable.
		pool = x509.NewCertPool()
	}

	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("CA certificate file %q contains no valid PEM certificates", path)
	}

	return pool, nil
}

// ValidateAndBuildAPIURL validates that rawURL uses http/https and returns a
// clean url.URL with the given path. This prevents SSRF via non-HTTP schemes
// and breaks the gosec G704 taint chain from user-provided URLs.
func ValidateAndBuildAPIURL(rawURL, path, toolName string) (*url.URL, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid %s URL: %w", toolName, err)
	}
	var scheme string
	switch parsed.Scheme {
	case schemeHTTPS:
		scheme = schemeHTTPS
	case schemeHTTP:
		scheme = schemeHTTP
	default:
		return nil, fmt.Errorf("invalid %s URL scheme %q: must use http or https", toolName, parsed.Scheme)
	}
	return &url.URL{
		Scheme: scheme,
		Host:   parsed.Host,
		Path:   path,
	}, nil
}

// ReadLimitedBody reads up to maxSize bytes from r. If the response body exceeds
// maxSize, it returns an error instead of silently truncating, which would cause
// confusing JSON parse errors downstream.
func ReadLimitedBody(r io.Reader, maxSize int64) ([]byte, error) {
	// Read one extra byte to detect truncation.
	body, err := io.ReadAll(io.LimitReader(r, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("response body exceeded %d byte limit", maxSize)
	}
	return body, nil
}
