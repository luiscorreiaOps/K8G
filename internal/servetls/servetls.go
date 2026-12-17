// Package servetls is the single place every HTTP server in this
// project optionally terminates TLS, and optionally requires mutual TLS
// -- so each server's own Serve function calls one shared helper
// instead of its own near-identical "load a cert, maybe load a client
// CA pool, ServeTLS vs Serve" implementation. This is a THIRD option
// for an operator who needs an endpoint reachable past loopback,
// alongside the two this project already supports: a service mesh
// sidecar providing mTLS transparently (already validated elsewhere in
// this project -- see charts/k8g/values.yaml's meshInjection and
// per-mode listenAddress comments), or accepting plaintext explicitly
// via --allow-nonloopback-bind. Neither of those is replaced; this
// exists for operators who have neither a working mesh nor an
// acceptable plaintext trust story.
package servetls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// Config is the zero value by default, which preserves plain HTTP
// exactly as every server in this project already behaves -- TLS is
// opt-in per server instance, never implied by any other flag.
type Config struct {
	CertFile string
	KeyFile  string
	// ClientCAFile, if set, requires and verifies a client certificate
	// signed by this CA on every connection (mutual TLS) -- for a
	// server-to-server endpoint (A2A, metrics scraping from a trusted
	// Prometheus) where the caller's identity should be established by
	// the TLS handshake itself, not only a bearer token layered on top.
	ClientCAFile string
	// CRLFile, if set, is a PEM- or DER-encoded Certificate Revocation
	// List checked, on every handshake, against the serial number of the
	// client certificate ClientCAFile's CA verified -- so a single
	// certificate issued by that CA (a compromised key, an offboarded
	// caller) can be revoked without reissuing or distrusting the whole
	// CA. Re-read from disk whenever its modification time changes, so
	// an operator updating the CRL file takes effect without restarting
	// the server. Checked only once ClientAuth has already verified the
	// certificate chains to ClientCAFile; ignored unless ClientCAFile is
	// also set. A CRL past its own NextUpdate is treated as stale
	// revocation information, not as "nothing is revoked" -- every mTLS
	// connection is refused until a current CRL is in place, since
	// silently trusting an expired revocation list would be exactly the
	// kind of guessed-at safety this project's design refuses to do.
	CRLFile string
	// AllowedClientNames, if set, additionally requires the verified
	// client certificate's Subject.CommonName to exactly match one
	// entry -- for when ClientCAFile's CA is shared by more identities
	// than this one endpoint should accept, the same granular-isolation
	// need this project already solved for the local model advisor's
	// non-loopback allowlist (see internal/llm/local.Advisor's
	// AllowedHosts/allowedModelHost). Empty means every certificate the
	// CA signs is accepted, exactly as before this field existed.
	AllowedClientNames []string
}

// Enabled reports whether TLS was configured at all (CertFile or
// KeyFile set) -- used to decide whether Validate/Serve's stricter
// checks even apply, so a caller that never touched TLS flags gets the
// exact same behavior as before this package existed.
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

// loadCACerts parses every PEM certificate block in path, returning them
// individually (in addition to loadCertPool's *x509.CertPool) so a CRL
// can be checked for a valid signature from the exact CA that issued
// it, rather than merely trusted as a bag of root certificates.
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

// fileCache reloads a parsed value from disk whenever the file's
// modification time changes, so a long-running server picks up a
// rotated certificate or an updated revocation list without a restart.
// Cheap to call on every handshake: the common case is just an
// os.Stat plus a modtime comparison, not a reparse.
type fileCache[T any] struct {
	path  string
	parse func([]byte) (T, error)

	mu      sync.Mutex
	value   T
	modTime time.Time
	loaded  bool
}

func (c *fileCache[T]) get() (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(c.path)
	if err != nil {
		var zero T
		return zero, err
	}
	if c.loaded && info.ModTime().Equal(c.modTime) {
		return c.value, nil
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		var zero T
		return zero, err
	}
	value, err := c.parse(raw)
	if err != nil {
		var zero T
		return zero, err
	}
	c.value = value
	c.modTime = info.ModTime()
	c.loaded = true
	return c.value, nil
}

// newCertReloader builds a fileCache that reloads the server's own
// certificate/key pair whenever certFile's modtime changes (an operator
// rotating both files together, the standard cert-manager/rotation
// shape); keyFile is re-read alongside it on every reload.
func newCertReloader(certFile, keyFile string) *fileCache[*tls.Certificate] {
	return &fileCache[*tls.Certificate]{path: certFile, parse: func([]byte) (*tls.Certificate, error) {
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

// verifyNotRevokedAndAllowed builds the VerifyPeerCertificate callback
// enforcing CRLFile/AllowedClientNames on top of the chain validation
// ClientAuth: RequireAndVerifyClientCert already performed -- this is
// never the only check, always layered on a connection whose
// certificate already verified against ClientCAFile.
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

// Serve wraps server.Serve(listener): plain HTTP when c is the zero
// value (Enabled() false), TLS -- mutual TLS when ClientCAFile is set,
// additionally checked against CRLFile/AllowedClientNames when those are
// set -- otherwise. Identical server.Shutdown/context-cancellation
// behavior either way; only the transport changes. The server's own
// certificate is reloaded from CertFile/KeyFile on every handshake if
// its modtime has changed, so rotating it in place takes effect without
// restarting the server.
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
		tlsConfig.VerifyPeerCertificate = verify
	}
	server.TLSConfig = tlsConfig
	return server.ServeTLS(listener, "", "")
}

// TrustConfig builds a *tls.Config an HTTPS client can use to verify a
// server certificate signed by trustFile's CA -- this project's own
// Health checks assert a literal loopback target (never a real public
// CA's concern), so they need to trust exactly the one CA/certificate a
// TLS-enabled server was actually configured with, never a weakened
// InsecureSkipVerify.
func TrustConfig(trustFile string) (*tls.Config, error) {
	pool, err := loadCertPool(trustFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{RootCAs: pool}, nil
}
