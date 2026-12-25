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

// A command is blue: light sky blue on 256 colors, bright blue on 16,
// unlike any key (yellow) or state.
func TestCommandIsBlue(t *testing.T) {
	rich := Caps{Color: true, Rich: true}
	if got := rich.Paint(Command, "k8g"); got != "\x1b[38;5;117mk8g\x1b[0m" {
		t.Fatalf("256 colors: %q", got)
	}
	if got := (Caps{Color: true}).Paint(Command, "k8g"); got != "\x1b[94mk8g\x1b[0m" {
		t.Fatalf("16 colors: %q", got)
	}
	for r, s := range sgr {
		if r != Command && s == sgr[Command] {
			t.Fatalf("role %d shares the command's color", r)
		}
	}
	if (Caps{}).Paint(Command, "k8g") != "k8g" {
		t.Fatal("no color: plain text")
	}
}
