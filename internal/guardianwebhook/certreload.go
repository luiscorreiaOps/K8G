package guardianwebhook

import (
	"crypto/tls"
	"os"
	"sync"
	"time"
)

// CertReloader serves the webhook's certificate/key pair from disk,
// stat-ing both files on every handshake and re-parsing when either mtime
// changes, so a rotated Secret (see the chart's k8g.guardianWebhookCert)
// takes effect without a restart.
//
// A failed reload (a half-written file, a missing mount) keeps serving the
// last good certificate; only the first load can return an error.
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
