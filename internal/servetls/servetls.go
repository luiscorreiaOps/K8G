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
	"errors"
	"net"
	"net/http"
	"os"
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

// Serve wraps server.Serve(listener): plain HTTP when c is the zero
// value (Enabled() false), TLS -- mutual TLS when ClientCAFile is set
// -- otherwise. Identical server.Shutdown/context-cancellation behavior
// either way; only the transport changes.
func (c Config) Serve(server *http.Server, listener net.Listener) error {
	if !c.Enabled() {
		return server.Serve(listener)
	}
	if err := c.validate(); err != nil {
		return err
	}
	if c.ClientCAFile != "" {
		pool, err := loadCertPool(c.ClientCAFile)
		if err != nil {
			return err
		}
		server.TLSConfig = &tls.Config{ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	}
	return server.ServeTLS(listener, c.CertFile, c.KeyFile)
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
