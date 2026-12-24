package guardianwebhook

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
)

// ServerTLSConfig returns the webhook's TLS configuration: certificates
// come from reloader and, when clientCAFile is set, a client certificate
// is verified against it whenever one is presented
// (tls.VerifyClientCertIfGiven). Presenting none still completes the
// handshake, so kubelet probes of /readyz keep working; Handler then
// refuses AdmissionReviews and /status from such connections when
// RequireClientCert is set. The API server presents a client certificate
// to webhooks when its admission configuration (WebhookAdmission
// kubeConfigFile) names one for the webhook's Service.
func ServerTLSConfig(reloader *CertReloader, clientCAFile string) (*tls.Config, error) {
	cfg := &tls.Config{GetCertificate: reloader.GetCertificate, MinVersion: tls.VersionTLS12}
	if clientCAFile == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New("no PEM certificates in " + clientCAFile)
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.VerifyClientCertIfGiven
	return cfg, nil
}
