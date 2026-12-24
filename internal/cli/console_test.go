package cli

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/pflag"
)

// within fails the test when f does not return in time: the console's
// header and :ns run on the UI loop and must never wait for a collection.
func within(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s blocked while a collection was running", what)
	}
}

func testLiveSource(cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *liveSource {
	return newLiveSource(cfg, all, collect, consoleCluster{})
}

func TestConsoleScopeDoesNotWaitForCollection(t *testing.T) {
	cfg := config.Default()
	all := false
	started, release := make(chan struct{}), make(chan struct{})
	var seen []string
	var seenMu sync.Mutex
	src := testLiveSource(&cfg, &all, func(ctx context.Context) (domain.Bundle, error) {
		seenMu.Lock()
		scope := cfg.Namespace
		if all {
			scope = "*"
		}
		seen = append(seen, scope)
		first := len(seen) == 1
		seenMu.Unlock()
		if first {
			close(started)
			<-release
		}
		return domain.Bundle{Namespace: cfg.Namespace}, nil
	})
	done := make(chan error, 1)
	go func() {
		_, err := src.Snapshot(context.Background())
		done <- err
	}()
	<-started
	within(t, "Scope", func() {
		if got := src.Scope(); got != "default" {
			t.Errorf("Scope() = %q, want default", got)
		}
	})
	within(t, "SetScope", func() {
		if err := src.SetScope("kube-system"); err != nil {
			t.Errorf("SetScope: %v", err)
		}
		if err := src.SetScope("bad name;rm"); err == nil {
			t.Error("an invalid scope must be refused")
		}
	})
	within(t, "Scope", func() {
		if got := src.Scope(); got != "kube-system" {
			t.Errorf("Scope() after SetScope = %q, want kube-system", got)
		}
	})
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := src.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := src.SetScope("all"); err != nil {
		t.Fatal(err)
	}
	if got := src.Scope(); got != "*" {
		t.Fatalf("Scope() after all = %q", got)
	}
	if _, err := src.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	if strings.Join(seen, " ") != "default kube-system *" {
		t.Fatalf("collections used scopes %q; a new scope applies to the next collection", seen)
	}
}

func TestConsoleCollectionsNeverOverlap(t *testing.T) {
	cfg := config.Default()
	all := false
	var running, most atomic.Int32
	src := testLiveSource(&cfg, &all, func(ctx context.Context) (domain.Bundle, error) {
		n := running.Add(1)
		defer running.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
		_ = cfg.Namespace
		return domain.Bundle{}, nil
	})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = src.Snapshot(context.Background())
		}()
		go func() {
			defer wg.Done()
			_ = src.SetScope([]string{"a", "b", "all"}[i%3])
			_ = src.Scope()
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d collections ran at once; they must run one at a time", most.Load())
	}
}

func TestConsoleQuitCancelsCollection(t *testing.T) {
	cfg := config.Default()
	all := false
	started := make(chan struct{})
	src := testLiveSource(&cfg, &all, func(ctx context.Context) (domain.Bundle, error) {
		close(started)
		<-ctx.Done()
		return domain.Bundle{}, ctx.Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := src.Snapshot(ctx)
		done <- err
	}()
	<-started
	// A second request waits for the slot, and gives up with its context.
	waiting, stop := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer stop()
	within(t, "a queued Snapshot", func() {
		if _, err := src.Snapshot(waiting); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("queued Snapshot = %v, want its context's error", err)
		}
	})
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled collection returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelling the context must end the collection")
	}
}

// TestConsoleNotesFromRealLogs feeds the Coverage notes with what the real
// collection logger writes, not a hand-made line.
func TestConsoleNotesFromRealLogs(t *testing.T) {
	cfg := config.Default()
	all := false
	src := testLiveSource(&cfg, &all, func(ctx context.Context) (domain.Bundle, error) {
		log := logx.From(ctx).Named("collect")
		b := domain.Bundle{Coverage: []domain.Coverage{
			{Resource: "events", Status: "partial", Reason: "collection-budget-exhausted"},
			{Resource: "pods", Status: "partial", Reason: "access-denied", IncompleteNamespaces: []string{"team-a"}},
		}}
		logCollection(log, b, time.Second, time.Minute)
		log.Warnf("two\nlines \x1b[31mred")
		log.Log(logx.Warn, "structured", logx.F("resource", "pods"), logx.F("why", "a b"))
		log.Infof("info is not a note")
		return b, nil
	})
	snap, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Notes) != 4 {
		t.Fatalf("want 4 notes, got %d: %q", len(snap.Notes), snap.Notes)
	}
	for _, n := range snap.Notes {
		for _, bad := range []string{"WARN", "[collect]", "!!", "::", "\x1b", "\n", `"msg"`, "2026-", "Z "} {
			if strings.Contains(n, bad) {
				t.Errorf("note %q keeps log decoration %q", n, bad)
			}
		}
	}
	if !strings.HasPrefix(snap.Notes[0], "collection budget reached, 1 resource list(s) incomplete: events (collection-budget-exhausted)") {
		t.Errorf("note 0 = %q", snap.Notes[0])
	}
	if !strings.HasPrefix(snap.Notes[1], "access denied listing 1 resource(s): pods in team-a") {
		t.Errorf("note 1 = %q", snap.Notes[1])
	}
	if !strings.HasPrefix(snap.Notes[2], "two") || !strings.Contains(snap.Notes[2], "lines") {
		t.Errorf("note 2 = %q", snap.Notes[2])
	}
	if snap.Notes[3] != `structured  resource=pods  why="a b"` {
		t.Errorf("note 3 = %q", snap.Notes[3])
	}
}

func TestConsoleOpensOnEveryNamespaceUnlessAScopeIsDeclared(t *testing.T) {
	for _, tc := range []struct {
		args []string
		all  bool
		want bool
	}{
		{nil, false, true},
		{[]string{"-n", "demo"}, false, false},
		{[]string{"--config", "k8g.json"}, false, false},
		{[]string{"-A"}, true, true},
	} {
		f := pflag.NewFlagSet("t", pflag.ContinueOnError)
		f.StringP("namespace", "n", "default", "")
		f.String("config", "", "")
		f.BoolP("all-namespaces", "A", false, "")
		if err := f.Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		if got := consoleAllNamespaces(f, tc.all); got != tc.want {
			t.Fatalf("%v: all namespaces %v, want %v", tc.args, got, tc.want)
		}
	}
}
