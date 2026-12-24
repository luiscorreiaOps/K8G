package notify

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDestinationsCheck(t *testing.T) {
	d := Destinations{Hosts: []string{"receiver.internal", "10.0.0.7"}}
	for _, ok := range []string{"https://hooks.example.com/x", "http://receiver.internal:8080/x", "https://10.0.0.7/x", "http://RECEIVER.internal./x"} {
		if err := d.Check(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://hooks.example.com/x", "https://127.0.0.1/x", "https://169.254.169.254/x", "https://[fd00::1]/x",
		"https://100.64.0.1/x", "https://localhost/x", "https://[::ffff:10.0.0.8]/x", "https://u:p@hooks.example.com/x", "file:///etc/passwd", "https:///x"} {
		if err := d.Check(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

func TestDestinationsClientRefusesInternalAddressesAtConnectTime(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer srv.Close()
	// Bypass Check and dial loopback directly, as a DNS-rebound name would;
	// the dialer must refuse it.
	_, err := Destinations{}.Client(5 * time.Second).Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "internal address") || hits != 0 {
		t.Fatalf("want a refused connection, got err=%v hits=%d", err, hits)
	}
	// The same server is reachable once its host is explicitly allowed.
	resp, err := Destinations{Hosts: []string{"127.0.0.1"}}.Client(5 * time.Second).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hits != 1 {
		t.Fatalf("allowed host: want 1 hit, got %d", hits)
	}
}

func TestDestinationsClientRefusesRedirects(t *testing.T) {
	var redirected bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := Destinations{Hosts: []string{"127.0.0.1"}}.Client(5*time.Second).Post(srv.URL, "application/json", strings.NewReader("{}"))
	if err == nil || redirected {
		t.Fatalf("redirect must be refused: err=%v redirected=%v", err, redirected)
	}
}

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1111": true, "127.0.0.1": false, "10.1.2.3": false, "172.16.0.1": false,
		"192.168.0.1": false, "169.254.169.254": false, "100.100.100.200": false, "0.0.0.0": false, "255.255.255.255": false, "::1": false,
		"fe80::1": false, "fd00:ec2::254": false, "::ffff:127.0.0.1": false, "64:ff9b::a00:1": false, "224.0.0.1": false,
		// Site-local, local-use NAT64, Teredo, IPv4-compatible and
		// documentation ranges are never public.
		"fec0::1": false, "feff::1": false, "64:ff9b:1::a00:1": false, "64:ff9b:1:ffff::808:808": false, "2001:0:4136:e378::1": false,
		"::a00:1": false, "::808:808": false, "2001:db8::1": false, "192.0.2.1": false, "100::1": false,
		// IPv4-mapped, NAT64 and 6to4 forms are as public as the IPv4
		// address they carry.
		"::ffff:10.0.0.8": false, "::ffff:169.254.169.254": false, "::ffff:8.8.8.8": true,
		"64:ff9b::a9fe:a9fe": false, "64:ff9b::7f00:1": false, "64:ff9b::c0a8:1": false, "64:ff9b::808:808": true,
		"2002:a00:1::1": false, "2002:a9fe:a9fe::1": false, "2002:7f00:1::": false, "2002:808:808::1": true} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestSlackAndTeamsRefusePlainHTTPToNonLoopbackHosts(t *testing.T) {
	ctx := t.Context()
	if err := (Slack{WebhookURL: "http://hooks.example.com/services/x"}).SendTest(ctx); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("slack over plain http must be refused, got %v", err)
	}
	if err := (Teams{WebhookURL: "http://outlook.example.com/webhook/x"}).SendTest(ctx); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("teams over plain http must be refused, got %v", err)
	}
}

func TestNotificationsDoNotFollowRedirects(t *testing.T) {
	var redirected int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected++ }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	ctx := t.Context()
	for name, send := range map[string]func() error{
		"webhook": func() error { return Webhook{URL: srv.URL, Secret: []byte("s"), MaxAttempts: 1}.SendTest(ctx) },
		"slack":   func() error { return Slack{WebhookURL: srv.URL}.SendTest(ctx) },
		"teams":   func() error { return Teams{WebhookURL: srv.URL}.SendTest(ctx) },
	} {
		if err := send(); err == nil {
			t.Errorf("%s: a redirect must fail the delivery", name)
		}
	}
	if redirected != 0 {
		t.Fatalf("payload replayed to the redirect target %d time(s)", redirected)
	}
}
