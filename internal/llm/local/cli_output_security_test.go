// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

//go:build unix

package local

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestReadCappedRefusesLinksAndFIFOs reads only a regular answer file: a
// link the CLI left to another file, a FIFO and an oversized file are
// refused without blocking.
func TestReadCappedRefusesLinksAndFIFOs(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	_ = os.WriteFile(secret, []byte("FAKE-SECRET"), 0o600)
	link := filepath.Join(dir, "link")
	_ = os.Symlink(secret, link)
	if b, err := readCapped(link, 100); err == nil {
		t.Errorf("a link was read: %q", b)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		done := make(chan error, 1)
		go func() { _, err := readCapped(fifo, 100); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("a FIFO was read")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("reading a FIFO blocked")
		}
	}
	if _, err := readCapped(secret, 4); err == nil {
		t.Error("an oversized answer was read")
	}
	if b, err := readCapped(secret, 100); err != nil || string(b) != "FAKE-SECRET" {
		t.Errorf("a regular answer: %q %v", b, err)
	}
}

// TestSanitizeCLITextStripsBidiAndSecrets removes every bidirectional
// control, device control strings and escapes, and redacts tokens.
func TestSanitizeCLITextStripsBidiAndSecrets(t *testing.T) {
	in := "\x1b]8;;http://evil\x07link\x1b]8;;\x07 \x1b[2J\x1bP1;2|payload\x1b\\ \u202aX\u200f\u200e\u061c\u202b\u202c\u2066Y\u2069 " +
		"token sk-ant-oat01-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefghij Bearer sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789 " +
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U refresh_token=1//0gAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	got := SanitizeCLIText(in, 400)
	for _, bad := range []string{"\x1b", "\x07", "\u202a", "\u202b", "\u202c", "\u200f", "\u200e", "\u061c", "\u2066", "\u2069", "payload", "AbCdEfGhIj", "eyJzdWIi", "0gAbCd"} {
		if strings.Contains(got, bad) {
			t.Errorf("%q kept in %q", bad, got)
		}
	}
	if !strings.Contains(got, "link") || !strings.Contains(got, "X") || !strings.Contains(got, "Y") {
		t.Errorf("text lost: %q", got)
	}
}
