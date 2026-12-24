package tui

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The progress line counts finished steps, names running ones, keeps log
// lines above itself and erases itself on Stop.
func TestProgress(t *testing.T) {
	var out syncBuffer
	p := NewProgress(&out, Caps{Unicode: true}, "k8g doctor", 2)
	p.Begin("loki")
	if !strings.Contains(out.String(), "0/2") || !strings.Contains(out.String(), "loki") {
		t.Fatalf("running step not shown: %q", out.String())
	}
	if _, err := p.Write([]byte("a log line\n")); err != nil {
		t.Fatal(err)
	}
	p.End("loki")
	p.Begin("tempo")
	p.End("tempo")
	p.Stop()
	p.Stop()
	text := out.String()
	if !strings.Contains(text, "\r\x1b[2Ka log line\n") {
		t.Fatalf("log line not written on a cleared line: %q", text)
	}
	if !strings.Contains(text, "2/2") || !strings.HasSuffix(text, "\r\x1b[2K") {
		t.Fatalf("final state or erase missing: %q", text)
	}
	if strings.Contains(text, "\x1b[3") {
		t.Fatalf("colors without color caps: %q", text)
	}
	after := len(out.String())
	p.Begin("late")
	if len(out.String()) != after {
		t.Fatal("a stopped progress line was drawn again")
	}
	var nilProgress *Progress
	nilProgress.Begin("x")
	nilProgress.End("x")
	nilProgress.Stop()
}
