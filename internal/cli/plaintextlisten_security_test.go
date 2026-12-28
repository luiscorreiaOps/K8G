package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

func plaintextCheck(t *testing.T, args []string, cfg *config.Config, address string, allowNonLoopback, tlsEnabled bool) (string, error) {
	t.Helper()
	var p plaintextListen
	cmd := &cobra.Command{Use: "serve", RunE: func(*cobra.Command, []string) error { return nil }}
	p.register(cmd)
	if tlsEnabled {
		args = append(args, "--tls-cert-file", "tls.crt", "--tls-key-file", "tls.key")
	}
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := logx.New(&logs, logx.Options{Level: logx.Info})
	err := p.check(cmd, cfg, log, address, allowNonLoopback)
	return logs.String(), err
}

func TestPlaintextListenRefusesUndeclaredPlainHTTPOnANonLoopbackAddress(t *testing.T) {
	_, err := plaintextCheck(t, nil, nil, "0.0.0.0:8098", true, false)
	if err == nil || !strings.Contains(err.Error(), "--allow-plaintext-listen") || !strings.Contains(err.Error(), "--tls-cert-file") {
		t.Fatalf("expected a refusal naming both ways out, got %v", err)
	}
	if _, err := plaintextCheck(t, []string{"--allow-plaintext-listen=false"}, nil, "10.0.0.5:8098", true, false); err == nil {
		t.Fatal("an explicit off must refuse plain HTTP")
	}
	if _, err := plaintextCheck(t, nil, &config.Config{Serve: &config.Serve{PlaintextListen: "off"}, Source: "c.json"}, "0.0.0.0:8098", true, false); err == nil {
		t.Fatal(`serve.plaintextListen "off" must refuse plain HTTP`)
	}
}

func TestPlaintextListenAcceptsTLSLoopbackOrADeclaration(t *testing.T) {
	for _, tc := range []struct {
		name             string
		args             []string
		cfg              *config.Config
		address          string
		allowNonLoopback bool
		tls              bool
		warns            bool
	}{
		{"tls", nil, nil, "0.0.0.0:8098", true, true, false},
		{"loopback", nil, nil, "127.0.0.1:8098", true, false, false},
		{"refused by the server anyway", nil, nil, "0.0.0.0:8098", false, false, false},
		{"flag", []string{"--allow-plaintext-listen"}, nil, "0.0.0.0:8098", true, false, true},
		{"config", nil, &config.Config{Serve: &config.Serve{PlaintextListen: "allowed"}, Source: "c.json"}, "0.0.0.0:8098", true, false, true},
		{"flag and config agree", []string{"--allow-plaintext-listen"}, &config.Config{Serve: &config.Serve{PlaintextListen: "allowed"}, Source: "c.json"}, "0.0.0.0:8098", true, false, true},
	} {
		logs, err := plaintextCheck(t, tc.args, tc.cfg, tc.address, tc.allowNonLoopback, tc.tls)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := strings.Contains(logs, "plain HTTP"); got != tc.warns {
			t.Fatalf("%s: warning logged = %t, want %t (%q)", tc.name, got, tc.warns, logs)
		}
	}
}

func TestPlaintextListenConflictsAreErrors(t *testing.T) {
	allowed := &config.Config{Serve: &config.Serve{PlaintextListen: "allowed"}, Source: "c.json"}
	if _, err := plaintextCheck(t, []string{"--allow-plaintext-listen=false"}, allowed, "0.0.0.0:8098", true, false); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("flag off against config allowed must be an error, got %v", err)
	}
	off := &config.Config{Serve: &config.Serve{PlaintextListen: "off"}, Source: "c.json"}
	if _, err := plaintextCheck(t, []string{"--allow-plaintext-listen"}, off, "0.0.0.0:8098", true, false); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("flag on against config off must be an error, got %v", err)
	}
	if _, err := plaintextCheck(t, []string{"--allow-plaintext-listen"}, nil, "0.0.0.0:8098", true, true); err == nil || !strings.Contains(err.Error(), "drop one") {
		t.Fatalf("plain HTTP declared next to TLS must be an error, got %v", err)
	}
}

func TestMetricsServeRefusesPlainHTTPOnNonLoopbackBeforeListening(t *testing.T) {
	token := filepath.Join(t.TempDir(), "metrics.token")
	if _, stderr, code := runCLI(t, "metrics-token", "--file", token); code != 0 {
		t.Fatalf("metrics-token: %s", stderr)
	}
	_, stderr, code := runCLI(t, "metrics-serve", "--token-file", token, "--listen", "0.0.0.0:19731", "--allow-nonloopback-bind")
	if code != 2 || !strings.Contains(stderr, "refusing plain HTTP") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}
