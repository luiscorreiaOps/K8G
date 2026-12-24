package console

import (
	"context"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

func TestParserKeysOfCommonTerminals(t *testing.T) {
	cases := map[string][]any{
		"\x1b[A\x1b[B\x1b[C\x1b[D":             {keyMsg{key: "up"}, keyMsg{key: "down"}, keyMsg{key: "right"}, keyMsg{key: "left"}},
		"\x1bOA\x1bOB":                         {keyMsg{key: "up"}, keyMsg{key: "down"}}, // application cursor mode
		"\x1b[H\x1b[F\x1b[1~\x1b[4~":           {keyMsg{key: "home"}, keyMsg{key: "end"}, keyMsg{key: "home"}, keyMsg{key: "end"}},
		"\x1b[7~\x1b[8~\x1bOH\x1bOF":           {keyMsg{key: "home"}, keyMsg{key: "end"}, keyMsg{key: "home"}, keyMsg{key: "end"}}, // rxvt, xterm SS3
		"\x1b[5~\x1b[6~\x1b[Z":                 {keyMsg{key: "pgup"}, keyMsg{key: "pgdown"}, keyMsg{key: "shift+tab"}},
		"\x1b[1;5A":                            {keyMsg{key: "up"}}, // ctrl+up
		"\x1b[1;2A\x1b[1;2B\x1b[1;2C\x1b[1;2D": {keyMsg{key: "shift+up"}, keyMsg{key: "shift+down"}, keyMsg{key: "shift+right"}, keyMsg{key: "shift+left"}},
		"\r\n\t\x7f\x08\x03":                   {keyMsg{key: "enter"}, keyMsg{key: "enter"}, keyMsg{key: "tab"}, keyMsg{key: "backspace"}, keyMsg{key: "backspace"}, keyMsg{key: "ctrl+c"}},
		"q":                                    {keyMsg{key: "q", runes: []rune("q")}},
		":map x":                               {keyMsg{runes: []rune(":map x")}},
		"ação":                                 {keyMsg{runes: []rune("ação")}},
		"\x1b[<0;10;5M\x1b[<0;10;5m":           {mouseMsg{x: 9, y: 4, button: mouseLeft, press: true}, mouseMsg{x: 9, y: 4, button: mouseLeft}},
		"\x1b[<64;1;1M\x1b[<65;1;1M":           {mouseMsg{button: mouseWheelUp, press: true}, mouseMsg{button: mouseWheelDown, press: true}},
		"\x1b[<32;3;3M":                        nil,                                                    // motion
		"\x1b[M #!":                            {mouseMsg{x: 2, y: 0, button: mouseLeft, press: true}}, // X10
		"\x1b[200~:quit\r\x1b[201~":            {keyMsg{runes: []rune(":quit\r"), paste: true}},
		"\x1b[?1;2c\x1b]11;rgb:0/0/0\x07":      nil,                     // replies the console never asked for
		"\x1b[15~\x1b[3~":                      {keyMsg{key: "delete"}}, // F5 dropped
	}
	for in, want := range cases {
		var p parser
		got := p.feed([]byte(in))
		got = append(got, p.flush()...)
		// The OSC reply is not a CSI: its bytes after ESC ] are dropped
		// as an Esc plus text; only what matters is that no command ran.
		if strings.HasPrefix(in, "\x1b[?1;2c") {
			for _, m := range got {
				if k, ok := m.(keyMsg); ok && (k.key == "enter" || k.key == ":") {
					t.Fatalf("a terminal reply produced %#v", m)
				}
			}
			continue
		}
		if !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
			t.Errorf("%q: got %#v, want %#v", in, got, want)
		}
	}
}

func TestParserSplitsAcrossReadsAndLoneEsc(t *testing.T) {
	var p parser
	var got []any
	for _, b := range [][]byte{[]byte("\x1b"), []byte("["), []byte("<0;2"), []byte(";3M"), []byte("\xc3"), []byte("\xa7")} {
		got = append(got, p.feed(b)...)
	}
	want := []any{mouseMsg{x: 1, y: 2, button: mouseLeft, press: true}, keyMsg{key: "ç", runes: []rune("ç")}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("split input: got %#v", got)
	}
	if got := p.feed([]byte("\x1b")); len(got) != 0 {
		t.Fatal("a lone ESC must wait for more input")
	}
	if got := p.flush(); !reflect.DeepEqual(got, []any{keyMsg{key: "esc"}}) {
		t.Fatalf("a lone ESC after the wait is Esc, got %#v", got)
	}
}

func TestParserBoundsGarbageAndPaste(t *testing.T) {
	var p parser
	p.feed([]byte("\x1b[" + strings.Repeat("9", 10000)))
	if len(p.buf) > maxSequence+1 {
		t.Fatalf("an endless sequence kept %d bytes", len(p.buf))
	}
	p = parser{}
	p.feed([]byte("\x1b[200~"))
	for range 100 {
		p.feed([]byte(strings.Repeat("A", 4096)))
	}
	got := p.feed([]byte("\x1b[201~"))
	if len(got) != 1 || len(got[0].(keyMsg).runes) > maxPaste {
		t.Fatalf("paste not bounded: %d", len(got[0].(keyMsg).runes))
	}
	// Random bytes never panic and never leave unbounded state.
	rng := rand.New(rand.NewSource(7))
	p = parser{}
	for range 20000 {
		b := make([]byte, rng.Intn(16))
		rng.Read(b)
		p.feed(b)
		if len(p.buf) > maxSequence+16 || len(p.paste) > maxPaste {
			t.Fatalf("parser state grew: buf %d paste %d", len(p.buf), len(p.paste))
		}
	}
}

// TestLoopEndToEnd runs the real event loop with bytes in and frames out.
func TestLoopEndToEnd(t *testing.T) {
	src := fixture(t)
	input := make(chan []byte, 16)
	resized := make(chan struct{}, 1)
	w, h := 100, 30
	var out strings.Builder
	m := newModel(context.Background(), newState(src, tui.Caps{Color: true, Unicode: true}))
	done := make(chan error, 1)
	go func() {
		done <- loop(context.Background(), m, input, resized, func() (int, int) { return w, h }, &out)
	}()
	send := func(s string) {
		input <- []byte(s)
		time.Sleep(60 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	send("f")
	send("2")
	send("\r")
	send("\x1b") // Esc after the wait
	time.Sleep(80 * time.Millisecond)
	send("\x1b[<0;10;2M") // click a tab
	send(":explain pod.crash-loop\r")
	w, h = 60, 20
	resized <- struct{}{}
	time.Sleep(60 * time.Millisecond)
	send("q")
	send("q")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the loop did not quit")
	}
	frames := out.String()
	for _, want := range []string{"OBSERVATION", "MEANING", "\x1b[?2026h"} {
		if !strings.Contains(frames, want) {
			t.Fatalf("frames miss %q", want)
		}
	}
	if m.w != 60 || m.h != 20 {
		t.Fatalf("resize not applied: %dx%d", m.w, m.h)
	}
	// Closing input ends the loop too.
	in2 := make(chan []byte)
	close(in2)
	if err := loop(context.Background(), newModel(context.Background(), newState(src, tui.Caps{})), in2, nil, func() (int, int) { return 80, 24 }, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
}
