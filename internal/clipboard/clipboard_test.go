package clipboard

import (
	"context"
	"strings"
	"testing"
)

func TestValidRefusesEscapesAndLines(t *testing.T) {
	for _, bad := range []string{"", "a\nb", "a\rb", "a\x1b]52;c;x\x07", "a\u200bb", strings.Repeat("x", MaxBytes+1)} {
		if Valid(bad) {
			t.Errorf("%q accepted", bad)
		}
		if _, err := Copy(context.Background(), bad); err == nil {
			t.Errorf("%q copied", bad)
		}
	}
	if !Valid("k8g cases metrics --db '/srv/my files/k8g.db'") {
		t.Fatal("a command was refused")
	}
}

func TestToolBySession(t *testing.T) {
	if n, _ := tool(true, true); n != "wl-copy" {
		t.Fatalf("wayland: %q", n)
	}
	if n, a := tool(false, true); n != "xsel" || strings.Join(a, " ") != "--clipboard --input" {
		t.Fatalf("x11: %q %v", n, a)
	}
	if n, _ := tool(false, false); n != "" {
		t.Fatalf("no display: %q", n)
	}
}

func TestNoDisplayHasNoTool(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("DISPLAY", "")
	if _, err := Copy(context.Background(), "k8g version"); err != ErrNoTool {
		t.Fatalf("%v", err)
	}
}
