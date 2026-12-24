package remediation

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/notify"
)

// AuditCopy is what an external audit sink receives for each record: the exact
// bytes written to the local hash chain, their SHA-256 and the hash they chain
// to. A receiver can re-verify the chain on its own, so editing or deleting
// local records after they were shipped is detectable.
type AuditCopy struct {
	Cluster  string `json:"cluster"`
	StateID  string `json:"stateID"`
	Name     string `json:"name"`
	Sequence int    `json:"sequence"`
	SHA256   string `json:"sha256"`
	PrevHash string `json:"prevHash"`
	Record   string `json:"record"`
}

// AuditSink ships one audit record off the host. A failure makes Audit fail,
// so an execution whose intent cannot be recorded externally does not run.
type AuditSink func(ctx context.Context, record AuditCopy) error

// auditShipTimeout bounds one shipment, retries included.
const auditShipTimeout = 30 * time.Second

// NewAuditWebhook returns a sink that POSTs each record as a signed K8G
// webhook ("remediation-audit" event, X-K8G-Signature HMAC-SHA256). The URL
// must use https, or http to a loopback address; the secret is mandatory.
// The receiver is where records become immutable, for example by writing
// them to an S3 bucket with Object Lock in compliance mode.
func NewAuditWebhook(rawURL string, secret []byte) (AuditSink, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("audit sink URL must be an absolute http(s) URL without credentials")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopbackHost(u.Hostname()):
	default:
		return nil, errors.New("audit sink URL must use https (plain http only to loopback)")
	}
	if len(secret) < 16 {
		return nil, errors.New("audit sink secret must be at least 16 bytes")
	}
	hook := notify.Webhook{URL: rawURL, Secret: secret, MaxAttempts: 3}
	return func(ctx context.Context, record AuditCopy) error {
		return hook.Send(ctx, "remediation-audit", record)
	}, nil
}

// AuditSinkRequired reports whether an external audit sink must be
// configured. declaration is "on" (always), "off" (never: the operator
// declared the local log enough) or "" (only when remediation reaches a
// non-loopback API server, remote true). A local audit log is evidence
// only while its host is trusted; for a shared cluster the sink is the
// witness that survives a compromised host.
func AuditSinkRequired(declaration string, remote bool) (bool, error) {
	switch declaration {
	case "on":
		return true, nil
	case "off":
		return false, nil
	case "":
		return remote, nil
	}
	return false, errors.New(`the audit sink requirement must be "on" or "off"`)
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
