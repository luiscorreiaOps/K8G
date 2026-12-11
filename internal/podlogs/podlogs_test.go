package podlogs

import (
	"context"
	"strings"
	"testing"

	"k8s.io/client-go/rest"
)

func TestBuildPodLogOptionsBoundsTailLines(t *testing.T) {
	for _, tail := range []int64{0, -1, MaxTailLines + 1, MaxTailLines * 100} {
		opts := buildPodLogOptions(Options{TailLines: tail})
		if opts.TailLines == nil || *opts.TailLines != MaxTailLines {
			t.Fatalf("TailLines=%d: expected fallback to MaxTailLines, got %v", tail, opts.TailLines)
		}
	}
	opts := buildPodLogOptions(Options{TailLines: 50})
	if opts.TailLines == nil || *opts.TailLines != 50 {
		t.Fatalf("expected a valid explicit TailLines to be kept, got %v", opts.TailLines)
	}
}

func TestBuildPodLogOptionsAlwaysSetsAHardByteLimit(t *testing.T) {
	opts := buildPodLogOptions(Options{})
	if opts.LimitBytes == nil || *opts.LimitBytes != int64(MaxBytes) {
		t.Fatalf("expected LimitBytes always set to MaxBytes, got %v", opts.LimitBytes)
	}
}

func TestBuildPodLogOptionsBoundsSinceSeconds(t *testing.T) {
	opts := buildPodLogOptions(Options{SinceSeconds: MaxSinceSeconds * 10})
	if opts.SinceSeconds == nil || *opts.SinceSeconds != MaxSinceSeconds {
		t.Fatalf("expected SinceSeconds capped at MaxSinceSeconds, got %v", opts.SinceSeconds)
	}
	opts = buildPodLogOptions(Options{})
	if opts.SinceSeconds != nil {
		t.Fatalf("expected no time floor when SinceSeconds is unset, got %v", opts.SinceSeconds)
	}
	opts = buildPodLogOptions(Options{SinceSeconds: 60})
	if opts.SinceSeconds == nil || *opts.SinceSeconds != 60 {
		t.Fatalf("expected a valid explicit SinceSeconds to be kept, got %v", opts.SinceSeconds)
	}
}

func TestBuildPodLogOptionsPassesThroughContainerAndPrevious(t *testing.T) {
	opts := buildPodLogOptions(Options{Container: "app", Previous: true})
	if opts.Container != "app" || !opts.Previous {
		t.Fatalf("expected Container/Previous passed through, got %+v", opts)
	}
}

func TestFetchRejectsMissingNamespaceOrPod(t *testing.T) {
	cfg := &rest.Config{Host: "http://127.0.0.1:0"}
	if _, err := Fetch(context.Background(), cfg, Options{Pod: "p"}); err == nil {
		t.Fatal("expected a missing namespace to be rejected before any network call")
	}
	if _, err := Fetch(context.Background(), cfg, Options{Namespace: "ns"}); err == nil {
		t.Fatal("expected a missing pod name to be rejected before any network call")
	}
}

func TestSanitizeStripsControlCharactersButKeepsNewlinesAndTabs(t *testing.T) {
	// \x1b is ESC, the start of a terminal escape sequence -- a
	// malicious workload logging one must never reach whatever later
	// renders this text.
	in := "line one\n\tindented\x1b[31mred text\x07bell"
	out := sanitize(in)
	if strings.Contains(out, "\x1b") || strings.Contains(out, "\x07") {
		t.Fatalf("expected control characters stripped, got %q", out)
	}
	if !strings.Contains(out, "\n") || !strings.Contains(out, "\t") {
		t.Fatalf("expected newline and tab preserved, got %q", out)
	}
	if !strings.Contains(out, "line one") || !strings.Contains(out, "red text") {
		t.Fatalf("expected ordinary text content preserved, got %q", out)
	}
}

func TestSanitizeDoesNotTruncateLongText(t *testing.T) {
	// Unlike evidence.Safe (a short-field sanitizer that truncates at
	// 256 runes), sanitize must never truncate -- Fetch's own MaxBytes
	// is the only size bound, applied separately at a scale appropriate
	// for multi-line log bodies.
	long := strings.Repeat("x", 10000)
	if got := sanitize(long); len(got) != len(long) {
		t.Fatalf("expected no truncation, got length %d, want %d", len(got), len(long))
	}
}
