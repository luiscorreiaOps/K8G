package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Destinations restricts where caller-supplied URLs (for example A2A push
// notification targets) may point. Hosts lists exact host names or literal IPs
// the operator trusts: they may use plain http and resolve to any address.
// Every other URL must use https and reach a public address only; this is
// enforced on the resolved IP at connect time, so DNS rebinding cannot reach
// loopback, private, link-local (cloud metadata) or other internal ranges.
type Destinations struct {
	Hosts []string
}

func (d Destinations) allowed(host string) bool {
	for _, h := range d.Hosts {
		if strings.EqualFold(strings.TrimSuffix(h, "."), strings.TrimSuffix(host, ".")) {
			return true
		}
	}
	return false
}

// Check validates raw before it is stored: absolute http(s), no userinfo,
// https unless the host is allowed, and no literal internal IP unless allowed.
func (d Destinations) Check(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid destination URL")
	}
	host := u.Hostname()
	if d.allowed(host) {
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("destination %q must use https unless its host is explicitly allowed", host)
	}
	if addr, err := netip.ParseAddr(host); err == nil && !publicAddr(addr) {
		return fmt.Errorf("destination %q is an internal address; allow the host explicitly to use it", host)
	}
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return errors.New(`destination "localhost" is internal; allow the host explicitly to use it`)
	}
	return nil
}

// Client returns an HTTP client for URLs that passed Check: no proxy, no
// redirects, and connections to allowed hosts only, or else to public
// addresses only.
func (d Destinations) Client(timeout time.Duration) *http.Client {
	guarded := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if !publicAddr(ap.Addr()) {
			return fmt.Errorf("connection to internal address %s refused", ap.Addr())
		}
		return nil
	}}
	open := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err == nil && d.allowed(host) {
				return open.DialContext(ctx, network, address)
			}
			return guarded.DialContext(ctx, network, address)
		},
	}
	return &http.Client{Timeout: timeout, Transport: transport, CheckRedirect: refuseRedirect}
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT, also used by some cluster networks
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible IPv6, embeds any IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64, operator-defined mapping to internal IPv4
	netip.MustParsePrefix("100::/64"),        // discard-only
	netip.MustParsePrefix("2001::/32"),       // Teredo, embeds an obfuscated IPv4
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fec0::/10"),       // deprecated site-local
}

// nat64WellKnown and sixToFour embed an IPv4 address that the gateway or
// relay connects to: the IPv6 address is as public as that IPv4 address.
var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour      = netip.MustParsePrefix("2002::/16")
)

// publicAddr reports whether a is a public unicast address, so a webhook
// destination cannot reach the host, the cluster network or the cloud
// metadata service, directly or through an IPv6 form of an internal
// IPv4 address (IPv4-mapped, NAT64, 6to4, Teredo, IPv4-compatible).
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	if a.Is6() {
		b := a.As16()
		switch {
		case nat64WellKnown.Contains(a):
			return publicAddr(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		case sixToFour.Contains(a):
			return publicAddr(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
