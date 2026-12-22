package remediation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test binary doubles as the external signer: with K8G_TEST_SIGNER set
// it behaves as the mode says and exits before any test runs.
func TestMain(m *testing.M) {
	if mode := os.Getenv("K8G_TEST_SIGNER"); mode != "" {
		os.Exit(fakeSigner(mode))
	}
	os.Exit(m.Run())
}

func fakeSigner(mode string) int {
	message, _ := io.ReadAll(os.Stdin)
	seed, _ := base64.StdEncoding.DecodeString(os.Getenv("K8G_TEST_SIGNER_SEED"))
	if len(seed) != ed25519.SeedSize {
		return 3
	}
	key := ed25519.NewKeyFromSeed(seed)
	switch mode {
	case "ok":
		fmt.Fprintln(os.Stderr, "diagnostic noise on stderr")
		fmt.Println(base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)))
	case "sleep":
		time.Sleep(10 * time.Second)
	case "fail":
		fmt.Fprintln(os.Stderr, "permission denied for "+os.Getenv("K8G_TEST_SIGNER_SEED"))
		return 1
	case "garbage":
		fmt.Println("vault:v1:not-a-signature")
	case "bad-signature":
		sig := ed25519.Sign(key, message)
		sig[0] ^= 0xff
		fmt.Println(base64.StdEncoding.EncodeToString(sig))
	case "wrong-key":
		_, other, _ := ed25519.GenerateKey(nil)
		fmt.Println(base64.StdEncoding.EncodeToString(ed25519.Sign(other, message)))
	case "oversized":
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, message))
		fmt.Println(sig + strings.Repeat(" ", 1<<20))
	}
	return 0
}

func commandSigner(t *testing.T, mode string) (*CommandSigner, SigningKey) {
	t.Helper()
	key, public, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("K8G_TEST_SIGNER", mode)
	t.Setenv("K8G_TEST_SIGNER_SEED", key.Seed)
	s, err := SignerConfig{Version: SignerConfigVersion, Command: []string{exe}, PublicKey: public, TimeoutSeconds: 5}.Signer()
	if err != nil {
		t.Fatal(err)
	}
	return s, key
}

func TestCommandSignerSuccess(t *testing.T) {
	s, _ := commandSigner(t, "ok")
	var stderr bytes.Buffer
	s.Stderr = &stderr
	message := []byte(`{"planID":"x"}`)
	sig, err := s.Sign(context.Background(), message)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := base64.StdEncoding.DecodeString(s.PublicKey())
	if !ed25519.Verify(public, message, sig) {
		t.Fatal("signature does not verify")
	}
	if !strings.Contains(stderr.String(), "diagnostic noise") {
		t.Fatal("the command's stderr should reach the configured writer")
	}
}

func TestCommandSignerFailures(t *testing.T) {
	for mode, want := range map[string]string{
		"fail":          "exit status 1",
		"garbage":       "did not return a base64 64-byte Ed25519 signature",
		"bad-signature": "does not verify against the configured public key",
		"wrong-key":     "does not verify against the configured public key",
		"oversized":     "output exceeds 1024 bytes",
	} {
		t.Run(mode, func(t *testing.T) {
			s, key := commandSigner(t, mode)
			_, err := s.Sign(context.Background(), []byte("payload"))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected %q, got %v", want, err)
			}
			if strings.Contains(err.Error(), key.Seed) || strings.Contains(err.Error(), "permission denied") {
				t.Fatal("errors must never carry the command's output or key material")
			}
		})
	}
}

func TestCommandSignerTimeout(t *testing.T) {
	s, _ := commandSigner(t, "sleep")
	s.timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := s.Sign(context.Background(), []byte("payload"))
	if err == nil || !strings.Contains(err.Error(), "timed out after 200ms") {
		t.Fatalf("expected a timeout, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("a timed-out signer must be killed promptly")
	}
}

func TestCommandSignerRejectsOversizedPayload(t *testing.T) {
	s, _ := commandSigner(t, "ok")
	if _, err := s.Sign(context.Background(), make([]byte, MaxSignedPayload+1)); err == nil {
		t.Fatal("payload above the backend limit accepted")
	}
}

func TestSignerConfigValidation(t *testing.T) {
	_, public, _ := GenerateSigningKey()
	valid := SignerConfig{Version: SignerConfigVersion, Command: []string{"/usr/local/bin/k8g-sign", "--key", "approver"}, PublicKey: public}
	if s, err := valid.Signer(); err != nil || s.timeout != defaultSignerTimeout {
		t.Fatal(err)
	}
	cases := map[string]func(*SignerConfig){
		"version":       func(c *SignerConfig) { c.Version = "v0" },
		"empty command": func(c *SignerConfig) { c.Command = nil },
		"relative path": func(c *SignerConfig) { c.Command = []string{"k8g-sign"} },
		"shell string":  func(c *SignerConfig) { c.Command = []string{"sh -c 'vault write'"} },
		"NUL argument":  func(c *SignerConfig) { c.Command = []string{"/bin/x", "a\x00b"} },
		"public key":    func(c *SignerConfig) { c.PublicKey = "AA==" },
		"timeout low":   func(c *SignerConfig) { c.TimeoutSeconds = -1 },
		"timeout high":  func(c *SignerConfig) { c.TimeoutSeconds = 121 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := valid
			mutate(&c)
			if _, err := c.Signer(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestLoadSigner(t *testing.T) {
	dir := t.TempDir()
	key, public, _ := GenerateSigningKey()
	keyPath := filepath.Join(dir, "key.json")
	if err := WritePrivate(keyPath, key); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "signer.json")
	if err := WritePrivate(configPath, SignerConfig{Version: SignerConfigVersion, Command: []string{"/bin/true"}, PublicKey: public}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ key, config string }{{keyPath, ""}, {"", configPath}} {
		s, err := LoadSigner(c.key, c.config, nil)
		if err != nil || s.PublicKey() != public {
			t.Fatal(err)
		}
	}
	if _, err := LoadSigner(keyPath, configPath, nil); err == nil {
		t.Fatal("both a key and a signer config accepted")
	}
	if _, err := LoadSigner("", "", nil); err == nil {
		t.Fatal("no signer accepted")
	}
	if err := os.Chmod(configPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner("", configPath, nil); err == nil {
		t.Fatal("a group/world-readable signer config accepted")
	}
}

// An external signer drives the full approve/co-sign/verify flow, and a
// signer whose key the policy does not trust is refused before it runs.
func TestExternalSignerApprovalAndQuorum(t *testing.T) {
	p, a, _, _, _, _ := quorumAuthority(t, 2, false, false)
	external, key := commandSigner(t, "ok")
	plan := draft(t, p)
	now := time.Now().UTC()
	if _, err := SignWith(context.Background(), plan, p, external, plan.ID, now, false); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("an external key absent from the policy must be refused, got %v", err)
	}
	p.ApproverPublicKeys = append(p.ApproverPublicKeys[:1:1], external.PublicKey())
	approval, err := SignWith(context.Background(), plan, p, external, plan.ID, now, true)
	if err != nil {
		t.Fatal(err)
	}
	local, err := key.Signer()
	if err != nil {
		t.Fatal(err)
	}
	if local.PublicKey() != external.PublicKey() {
		t.Fatal("fixture: the external signer should hold the generated key")
	}
	if VerifyApproval(plan, p, approval, now) == nil {
		t.Fatal("one signature accepted under a quorum of two")
	}
	if approval, err = Cosign(context.Background(), plan, p, approval, a, plan.ID, now); err != nil {
		t.Fatal(err)
	}
	if err = VerifyApproval(plan, p, approval, now); err != nil {
		t.Fatal(err)
	}
}

// A wrapper script's own children must not keep the signer alive past its
// timeout.
func TestCommandSignerTimeoutKillsWrapperChildren(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	_, public, _ := GenerateSigningKey()
	s, err := SignerConfig{Version: SignerConfigVersion, Command: []string{"/bin/sh", "-c", "sleep 30; echo done"}, PublicKey: public}.Signer()
	if err != nil {
		t.Fatal(err)
	}
	s.timeout = 200 * time.Millisecond
	start := time.Now()
	if _, err = s.Sign(context.Background(), []byte("payload")); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected a timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("the signer's process group should be killed at the timeout, took %s", elapsed)
	}
}
