package notify

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// credentialSafeURL reports whether a request carrying credentials may be
// sent to raw: https always, plain http only to a loopback host.
func credentialSafeURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return u.Scheme == "http" && ip != nil && ip.IsLoopback()
}

// refuseRedirect stops at the first redirect, so credentials are never
// replayed to another URL, including an http downgrade on the same host.
func refuseRedirect(*http.Request, []*http.Request) error {
	return errors.New("redirect refused: requests carrying credentials do not follow redirects")
}
