package guardianwebhook

import (
	"crypto/tls"
	"os"
	"sync"
	"time"
)

// CertReloader serves this webhook's TLS certificate/key pair straight
// from disk, re-stat-ing both files on every TLS handshake (via
// GetCertificate, not a one-time ListenAndServeTLS load) and only
// re-parsing them when either file's mtime actually changed -- so a
// coordinated cert/CA rotation (a Helm upgrade that regenerates the
// Secret this webhook's cert/key are mounted from, see
// charts/k8g/templates/_helpers.tpl's k8g.guardianWebhookCert) takes
// effect on this Pod's very next connection, with no restart required, the
// same zero-restart discipline readMode/readPolicy already give the mode
// and policy sources.
//
// A reload failure (a half-written file mid-rotation, or the mount
// momentarily gone) never fails the handshake outright: it keeps serving
// the last successfully loaded certificate, mirroring readPolicy's sticky
// last-known-good fallback. Only the very first load, with nothing good
// cached yet, can return an error -- there is no better certificate to
// serve instead.
type CertReloader struct {
	CertFile, KeyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	certMod time.Time
	keyMod  time.Time
}

// GetCertificate implements tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	certInfo, certErr := os.Stat(r.CertFile)
	keyInfo, keyErr := os.Stat(r.KeyFile)
	if r.cert != nil && certErr == nil && keyErr == nil &&
		certInfo.ModTime().Equal(r.certMod) && keyInfo.ModTime().Equal(r.keyMod) {
		return r.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(r.CertFile, r.KeyFile)
	if err != nil {
		if r.cert != nil {
			return r.cert, nil
		}
		return nil, err
	}
	r.cert = &cert
	if certErr == nil {
		r.certMod = certInfo.ModTime()
	}
	if keyErr == nil {
		r.keyMod = keyInfo.ModTime()
	}
	return r.cert, nil
}
