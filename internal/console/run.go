package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/luiscorreiaOps/K8G/internal/termsize"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// Terminal modes the console turns on, and their reverse. Mouse: button
// events (1000, 1002) in SGR encoding (1006); bracketed paste (2004).
// mouseOff and mouseOn hand the mouse to the terminal and take it back, so
// text mode ("t") can use the terminal's own selection and copy.
const (
	enterModes = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?2004h"
	leaveModes = "\x1b[?2004l\x1b[?1006l\x1b[?1002l\x1b[?1000l\x1b[0m\x1b[?25h\x1b[?1049l"
	mouseOff   = "\x1b[?1006l\x1b[?1002l\x1b[?1000l"
	mouseOn    = "\x1b[?1000h\x1b[?1002h\x1b[?1006h"
	// eraseScreen clears the screen; the next frame redraws all of it.
	eraseScreen = "\x1b[2J"
)

// escWait is how long a lone ESC waits for the rest of a sequence before
// it counts as the Esc key.
const escWait = 40 * time.Millisecond

// tickEvery paces the activity spinner, the input cursor's blink and
// notice expiry; it only ticks while one of them is on screen. Slow
// enough that a spinner reads as "working", not as flicker.
const tickEvery = 200 * time.Millisecond

// Run starts the full-screen console on a terminal. It puts in into raw
// mode, draws on the alternate screen of out and restores both on return,
// on context cancellation and on a panic. A panic in background work
// (collection, investigation) is shown as an error instead of ending the
// process. It asks the terminal nothing.
func Run(ctx context.Context, src Source, caps tui.Caps, in, out *os.File) (err error) {
	if !term.IsTerminal(int(in.Fd())) || !term.IsTerminal(int(out.Fd())) {
		return errors.New("the full-screen console needs a terminal; use --plain")
	}
	restoreVT, err := enableVT(out)
	if err != nil {
		return errors.New("this terminal does not process escape sequences; use --plain")
	}
	old, err := term.MakeRaw(int(in.Fd()))
	if err != nil {
		restoreVT()
		return err
	}
	restore := func() {
		_, _ = io.WriteString(out, leaveModes)
		_ = term.Restore(int(in.Fd()), old)
		restoreVT()
	}
	defer func() {
		if p := recover(); p != nil {
			restore()
			panic(p)
		}
		restore()
	}()
	if _, err := io.WriteString(out, enterModes); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	input := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				b := append([]byte(nil), buf[:n]...)
				select {
				case input <- b:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				close(input)
				return
			}
		}
	}()
	m := newModel(ctx, newState(src, caps))
	err = loop(ctx, m, input, termsize.Watch(ctx, out), func() (int, int) { return termsize.Size(out) }, out)
	// Leaving stops what still runs: cancelling kills a k8g command the
	// console started, and waiting lets that kill land before this process
	// exits, so no run keeps reading the cluster after the console is gone.
	cancel()
	m.stopInflight(quitWait)
	return err
}

// quitWait bounds how long leaving waits for background work to stop: a
// cancelled command is killed at once and its output closed within
// selfrun's WaitDelay.
const quitWait = 3 * time.Second

// stopInflight waits, at most limit, for the work loop started to return.
func (m *model) stopInflight(limit time.Duration) {
	done := make(chan struct{})
	go func() {
		m.inflight.Wait()
		close(done)
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

// loop is the event loop: input, resizes, results of background work and
// timers in; frames out. It returns when the model quits, input closes or
// ctx ends.
func loop(ctx context.Context, m *model, input <-chan []byte, resized <-chan struct{}, size func() (int, int), out io.Writer) error {
	results := make(chan any, 8)
	run := func(cmds []cmd) {
		for _, c := range cmds {
			m.inflight.Add(1)
			go func() {
				defer m.inflight.Done()
				msg := perform(c)
				select {
				case results <- msg:
				case <-ctx.Done():
				}
			}()
		}
	}
	var p parser
	if w, h := size(); w > 0 {
		m.update(sizeMsg{w, h})
	}
	run(m.start())
	last := ""
	var tick, esc <-chan time.Time
	for {
		if m.quit {
			return nil
		}
		if m.termModes != "" {
			if _, err := io.WriteString(out, m.termModes); err != nil {
				return err
			}
			m.termModes = ""
		}
		frame := m.view()
		if frame != last {
			if err := draw(out, frame); err != nil {
				return err
			}
			last = frame
		}
		if m.ticking() && tick == nil {
			tick = time.After(m.tickPace())
		}
		select {
		case <-ctx.Done():
			return nil
		case b, ok := <-input:
			if !ok {
				return nil
			}
			esc = nil
			for _, msg := range p.feed(b) {
				run(m.update(msg))
				if m.quit {
					return nil
				}
			}
			if len(p.buf) > 0 && !p.inPaste {
				esc = time.After(escWait)
			}
		case <-esc:
			esc = nil
			for _, msg := range p.flush() {
				run(m.update(msg))
			}
		case <-resized:
			if w, h := size(); w > 0 {
				m.update(sizeMsg{w, h})
				last = ""
			}
		case msg := <-results:
			run(m.update(msg))
		case <-tick:
			tick = nil
			m.update(tickMsg{})
		}
	}
}

// draw writes a frame over the previous one: home, each line followed by
// clear-to-end-of-line, then clear below. Synchronized output (2026) keeps
// terminals that support it from showing half a frame; others ignore it.
func draw(out io.Writer, frame string) error {
	var b strings.Builder
	b.WriteString("\x1b[?2026h\x1b[H")
	lines := strings.Split(frame, "\n")
	for i, l := range lines {
		b.WriteString(l)
		b.WriteString("\x1b[0m\x1b[K")
		if i < len(lines)-1 {
			b.WriteString("\r\n")
		}
	}
	b.WriteString("\x1b[J\x1b[?2026l")
	_, err := io.WriteString(out, b.String())
	return err
}

// crashMsg reports background work that panicked.
type crashMsg struct{ err error }

// perform runs one piece of background work. A panic there would end the
// process from a goroutine Run's recover cannot see, leaving the terminal
// in raw mode on the alternate screen; it becomes a crashMsg instead.
func perform(c cmd) (msg any) {
	defer func() {
		if p := recover(); p != nil {
			msg = crashMsg{fmt.Errorf("internal error: %v", p)}
		}
	}()
	return c()
}
