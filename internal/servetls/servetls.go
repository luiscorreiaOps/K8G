// Package servetls lets every HTTP server in this project optionally
// terminate TLS or require mutual TLS through one shared helper. It is an
// alternative to a service mesh sidecar or explicit plaintext
// (--allow-nonloopback-bind) for endpoints reachable beyond loopback.
package servetls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Config configures TLS for one server. The zero value serves plain HTTP.
type Config struct {
	CertFile string
	KeyFile  string
	// ClientCAFile, if set, requires a client certificate signed by this
	// CA on every connection (mutual TLS).
	ClientCAFile string
	// CRLFile, if set, is a PEM or DER CRL checked against the verified
	// client certificate's serial on every handshake, so one certificate
	// can be revoked without distrusting the CA. It is reloaded when the
	// file changes and must be signed by a ClientCAFile CA. A CRL past its
	// NextUpdate refuses every connection (fail closed). Requires
	// ClientCAFile.
	CRLFile string
	// AllowedClientNames, if set, requires the verified client
	// certificate's Subject.CommonName to match one entry, for when the CA
	// signs more identities than this endpoint should accept. Empty
	// accepts every certificate the CA signs. Requires ClientCAFile.
	AllowedClientNames []string
}

// Enabled reports whether TLS was configured (CertFile or KeyFile set).
func (c Config) Enabled() bool { return c.CertFile != "" || c.KeyFile != "" }

func (c Config) validate() error {
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("both a certificate and key file are required to enable TLS")
	}
	if c.ClientCAFile == "" && (c.CRLFile != "" || len(c.AllowedClientNames) > 0) {
		return errors.New("CRLFile and AllowedClientNames require ClientCAFile (mutual TLS) to be set")
	}
	return nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("no certificates found in " + path)
	}
	return pool, nil
}

// loadCACerts returns each PEM certificate in path individually so a CRL
// signature can be checked against a specific CA.
func loadCACerts(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found in " + path)
	}
	return certs, nil
}

// fileCache reloads a parsed value when a file's modification time or
// size changes, so a server picks up a rotated certificate or CRL without
// a restart. The unchanged case costs only an os.Stat per file.
type fileCache[T any] struct {
	path string
	// also lists further files whose changes trigger a reload (the key
	// that goes with a certificate).
	also  []string
	parse func([]byte) (T, error)
	// keepLastGood keeps serving the last successfully parsed value while
	// a reload fails (a half-rotated certificate/key pair); the reload is
	// retried on the next call. Off, a failed reload is an error (fail
	// closed, as a revocation list requires).
	keepLastGood bool

	mu     sync.Mutex
	value  T
	stamp  string
	loaded bool
}

func (c *fileCache[T]) get() (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero T
	var stamp strings.Builder
	for _, path := range append([]string{c.path}, c.also...) {
		info, err := os.Stat(path)
		if err != nil {
			if c.keepLastGood && c.loaded {
				return c.value, nil
			}
			return zero, err
		}
		fmt.Fprintf(&stamp, "%d/%d;", info.ModTime().UnixNano(), info.Size())
	}
	if c.loaded && stamp.String() == c.stamp {
		return c.value, nil
	}
	raw, err := os.ReadFile(c.path)
	if err == nil {
		var value T
		if value, err = c.parse(raw); err == nil {
			c.value, c.stamp, c.loaded = value, stamp.String(), true
			return c.value, nil
		}
	}
	if c.keepLastGood && c.loaded {
		return c.value, nil
	}
	return zero, err
}

// newCertReloader builds a fileCache that reloads the server's own
// certificate/key pair whenever either file changes. While the pair is
// mid-rotation (one file updated, the other not yet), the previous pair
// keeps serving.
func newCertReloader(certFile, keyFile string) *fileCache[*tls.Certificate] {
	return &fileCache[*tls.Certificate]{path: certFile, also: []string{keyFile}, keepLastGood: true, parse: func([]byte) (*tls.Certificate, error) {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		return &cert, nil
	}}
}

func parseCRL(raw []byte) (*x509.RevocationList, error) {
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	return x509.ParseRevocationList(raw)
}

// verifyNotRevokedAndAllowed builds the callback enforcing CRLFile and
// AllowedClientNames on a chain that RequireAndVerifyClientCert has
// already verified against ClientCAFile.
func (c Config) verifyNotRevokedAndAllowed(caCerts []*x509.Certificate) (func([][]byte, [][]*x509.Certificate) error, error) {
	var crlCache *fileCache[*x509.RevocationList]
	if c.CRLFile != "" {
		crlCache = &fileCache[*x509.RevocationList]{path: c.CRLFile, parse: parseCRL}
		if _, err := crlCache.get(); err != nil {
			return nil, err
		}
	}
	return func(_ [][]byte, verifiedChains [][]*x509.Certificate) error {
		if len(verifiedChains) == 0 || len(verifiedChains[0]) == 0 {
			return errors.New("no verified client certificate chain")
		}
		leaf := verifiedChains[0][0]
		if crlCache != nil {
			list, err := crlCache.get()
			if err != nil {
				return err
			}
			if time.Now().After(list.NextUpdate) {
				return errors.New("client certificate revocation list is stale (past its NextUpdate)")
			}
			var signedByAKnownCA bool
			for _, ca := range caCerts {
				if list.CheckSignatureFrom(ca) == nil {
					signedByAKnownCA = true
					break
				}
			}
			if !signedByAKnownCA {
				return errors.New("client certificate revocation list is not signed by a trusted CA")
			}
			for _, revoked := range list.RevokedCertificateEntries {
				if revoked.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
					return errors.New("client certificate has been revoked")
				}
			}
		}
		if len(c.AllowedClientNames) > 0 {
			var allowed bool
			for _, name := range c.AllowedClientNames {
				if leaf.Subject.CommonName == name {
					allowed = true
					break
				}
			}
			if !allowed {
				return errors.New("client certificate common name is not in the configured allowlist")
			}
		}
		return nil
	}, nil
}

// Serve serves plain HTTP when TLS is not enabled, otherwise TLS (mutual
// TLS when ClientCAFile is set). The server certificate is reloaded when
// CertFile or KeyFile changes, so in-place rotation needs no restart.
func (c Config) Serve(server *http.Server, listener net.Listener) error {
	if !c.Enabled() {
		return server.Serve(listener)
	}
	if err := c.validate(); err != nil {
		return err
	}
	reloader := newCertReloader(c.CertFile, c.KeyFile)
	if _, err := reloader.get(); err != nil {
		return err
	}
	tlsConfig := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return reloader.get() }}
	if c.ClientCAFile != "" {
		pool, err := loadCertPool(c.ClientCAFile)
		if err != nil {
			return err
		}
		caCerts, err := loadCACerts(c.ClientCAFile)
		if err != nil {
			return err
		}
		tlsConfig.ClientCAs = pool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		verify, err := c.verifyNotRevokedAndAllowed(caCerts)
		if err != nil {
			return err
		}
		// VerifyConnection, unlike VerifyPeerCertificate, also runs when a
		// client resumes a TLS session, so a certificate revoked (or removed
		// from the allowlist) after its session was issued is refused too.
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			return verify(nil, cs.VerifiedChains)
		}
	}
	server.TLSConfig = tlsConfig
	return server.ServeTLS(listener, "", "")
}

// TrustConfig returns a client *tls.Config that trusts only the CA or
// certificate in trustFile, so health checks against a TLS-enabled
// loopback server verify it without InsecureSkipVerify.
func TrustConfig(trustFile string) (*tls.Config, error) {
	pool, err := loadCertPool(trustFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{RootCAs: pool}, nil
}
