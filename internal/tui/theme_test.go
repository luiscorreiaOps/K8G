package tui

import (
	"strings"
	"testing"
)

func TestLoadingIsItalicAndLighter(t *testing.T) {
	rich := Caps{Color: true, Rich: true}.Paint(Loading, "x")
	if !strings.Contains(rich, "\x1b[3m") || !strings.Contains(rich, "38;5;248") || strings.Contains(rich, "\x1b[2m") {
		t.Fatalf("rich %q", rich)
	}
	if basic := (Caps{Color: true}).Paint(Loading, "x"); basic != "\x1b[3mx\x1b[0m" {
		t.Fatalf("16 colors %q", basic)
	}
	if off := (Caps{}).Paint(Loading, "x"); off != "x" {
		t.Fatalf("no color %q", off)
	}
}
