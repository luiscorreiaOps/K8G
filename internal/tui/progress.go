package tui

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

// spinnerFrames animate a Progress line; ASCII terminals get a plain
// rotating bar.
var (
	unicodeFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	asciiFrames   = []string{"|", "/", "-", "\\"}
)

// progressInterval is how often a Progress redraws its line.
const progressInterval = 100 * time.Millisecond

// Progress is a one-line animated status for a terminal: a spinner, how
// many of total steps finished and the names of those still running. It
// redraws in place on out, so it must only be used when out is an
// interactive terminal; the caller decides that. Text written through
// Write (log lines) appears above the line, which is redrawn after it.
// A nil *Progress does nothing, so callers need no checks.
type Progress struct {
	mu      sync.Mutex
	out     io.Writer
	caps    Caps
	label   string
	total   int
	done    int
	running []string
	frame   int
	drawn   bool
	stop    chan struct{}
	stopped chan struct{}
}

// NewProgress starts a Progress of total steps on out and returns it.
func NewProgress(out io.Writer, c Caps, label string, total int) *Progress {
	p := &Progress{out: out, caps: c, label: label, total: total, stop: make(chan struct{}), stopped: make(chan struct{})}
	go p.loop()
	return p
}

func (p *Progress) loop() {
	defer close(p.stopped)
	t := time.NewTicker(progressInterval)
	defer t.Stop()
	p.mu.Lock()
	p.draw()
	p.mu.Unlock()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.mu.Lock()
			p.frame++
			p.draw()
			p.mu.Unlock()
		}
	}
}

// Begin marks name as running.
func (p *Progress) Begin(name string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = append(p.running, name)
	p.draw()
}

// End marks name as finished.
func (p *Progress) End(name string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if i := slices.Index(p.running, name); i >= 0 {
		p.running = slices.Delete(p.running, i, i+1)
	}
	p.done++
	p.draw()
}

// Write prints b above the progress line: it clears the line, writes b
// and draws the line again. Log output routed here never mixes with it.
func (p *Progress) Write(b []byte) (int, error) {
	if p == nil {
		return len(b), nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	n, err := p.out.Write(b)
	p.draw()
	return n, err
}

// Stop ends the animation and erases the line. It is safe to call more
// than once.
func (p *Progress) Stop() {
	if p == nil {
		return
	}
	p.mu.Lock()
	select {
	case <-p.stop:
		p.mu.Unlock()
		return
	default:
		close(p.stop)
	}
	p.mu.Unlock()
	<-p.stopped
	p.mu.Lock()
	p.clear()
	p.mu.Unlock()
}

// clear erases a drawn line; p.mu is held.
func (p *Progress) clear() {
	if p.drawn {
		_, _ = io.WriteString(p.out, "\r\x1b[2K")
		p.drawn = false
	}
}

// draw writes the line in place; p.mu is held. It does nothing once
// stopped.
func (p *Progress) draw() {
	select {
	case <-p.stop:
		return
	default:
	}
	frames := asciiFrames
	if p.caps.Unicode {
		frames = unicodeFrames
	}
	spin := p.caps.Paint(Info, frames[p.frame%len(frames)])
	count := p.caps.Paint(Strong, fmt.Sprintf("%d/%d", p.done, p.total))
	line := fmt.Sprintf("%s %s %s", spin, p.label, count)
	if len(p.running) > 0 {
		names := p.running
		more := ""
		if len(names) > 3 {
			more = fmt.Sprintf(" +%d", len(names)-3)
			names = names[:3]
		}
		list := strings.Join(names, ", ")
		if r := []rune(list); len(r) > 48 {
			list = string(r[:47]) + p.caps.G().Ellipsis
		}
		line += p.caps.Paint(Meta, "  "+list+more)
	}
	_, _ = io.WriteString(p.out, "\r\x1b[2K"+line)
	p.drawn = true
}
