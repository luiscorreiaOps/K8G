// Package transport decides whether a Git or Git-host URL may carry the
// token K8G sends with it. Every gitops path that sends one (the clone and
// push, and each pull request provider) checks its URL here, where the
// token leaves, so no caller can forget it.
package transport

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// CheckClone accepts the URL of a repository to clone and push with a
// token: https, http only to a loopback host, or a local path or file://
// URL, which carry no token over a network. Credentials in the URL are
// refused: they come from the credentials file.
func CheckClone(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return errors.New("invalid repository URL")
	}
	if u.User != nil {
		return errors.New("credentials must come from the credentials file, not the URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "", "file":
		return nil
	}
	return checkNetwork(u)
}

// CheckAPI accepts the base URL of a pull request API: https, or http only
// to a loopback host, with a host and no credentials, query or fragment.
func CheckAPI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the base URL must be a plain http or https URL with a host and no query or fragment")
	}
	if u.User != nil {
		return errors.New("credentials must come from the credentials file, not the URL")
	}
	return checkNetwork(u)
}

func checkNetwork(u *url.URL) error {
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("plain http would send the token in clear text; use https (http is accepted only for loopback hosts)")
	}
	return fmt.Errorf("unsupported scheme %q; use https", u.Scheme)
}
