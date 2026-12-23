package local

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

type counting struct {
	calls int32
	value string
	err   error
	delay time.Duration
}

func (c *counting) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	atomic.AddInt32(&c.calls, 1)
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return c.value, c.err
}

func TestGuardedCachesIdenticalPromptsWithinTTL(t *testing.T) {
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", time.Minute, 0, 0, 0)
	for i := 0; i < 3; i++ {
		choice, err := g.Choose(context.Background(), "same prompt", []string{"A", "B"})
		if err != nil || choice != "A" {
			t.Fatalf("call %d: got %q %v", i, choice, err)
		}
	}
	if atomic.LoadInt32(&inner.calls) != 1 {
		t.Fatalf("expected the underlying advisor to be called exactly once (cache hits for the rest), got %d calls", inner.calls)
	}
	if _, err := g.Choose(context.Background(), "a different prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&inner.calls) != 2 {
		t.Fatalf("expected a different prompt to miss the cache, got %d calls", inner.calls)
	}
}

func TestGuardedCacheHitNeverTouchesAGenAIUsageSink(t *testing.T) {
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", time.Minute, 0, 0, 0)
	if _, err := g.Choose(context.Background(), "same prompt", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	usage := &telemetry.GenAIUsage{}
	ctx := telemetry.WithGenAIUsage(context.Background(), usage)
	if choice, err := g.Choose(ctx, "same prompt", []string{"A", "B"}); err != nil || choice != "A" {
		t.Fatal(choice, err)
	}
	if atomic.LoadInt32(&inner.calls) != 1 {
		t.Fatalf("expected the second call to be a cache hit (no underlying call), got %d calls", inner.calls)
	}
	if usage.Reported {
		t.Fatal("expected a cache hit to never report usage -- no real call happened to report")
	}
}

func TestGuardedCacheExpiresAfterTTL(t *testing.T) {
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", 10*time.Millisecond, 0, 0, 0)
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&inner.calls) != 2 {
		t.Fatalf("expected the expired cache entry to be refreshed with a real call, got %d calls", inner.calls)
	}
}

// TestGuardedCacheRemovesExpiredEntryOnLookup checks that an expired entry
// is deleted at lookup, not merely skipped.
func TestGuardedCacheRemovesExpiredEntryOnLookup(t *testing.T) {
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", 10*time.Millisecond, 0, 0, 0)
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	sizeBeforeExpiry := len(g.cache)
	g.mu.Unlock()
	if sizeBeforeExpiry != 1 {
		t.Fatalf("expected exactly 1 cached entry, got %d", sizeBeforeExpiry)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	sizeAfterRefresh := len(g.cache)
	g.mu.Unlock()
	if sizeAfterRefresh != 1 {
		t.Fatalf("expected the expired entry to be replaced, not kept alongside a new one, got %d entries", sizeAfterRefresh)
	}
}

// TestGuardedCacheNeverGrowsPastItsBound uses only distinct prompts, each
// looked up once, which would grow an unbounded cache forever.
func TestGuardedCacheNeverGrowsPastItsBound(t *testing.T) {
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", time.Hour, 0, 0, 0)
	for i := 0; i < maxCacheEntries*3; i++ {
		prompt := "distinct-prompt-" + string(rune('a'+(i%26))) + string(rune('A'+((i/26)%26))) + string(rune('0'+(i/(26*26))%10))
		if _, err := g.Choose(context.Background(), prompt, []string{"A", "B"}); err != nil {
			t.Fatal(err)
		}
	}
	g.mu.Lock()
	size := len(g.cache)
	g.mu.Unlock()
	if size > maxCacheEntries {
		t.Fatalf("expected the cache to stay bounded at %d entries, got %d", maxCacheEntries, size)
	}
}

func TestGuardedCircuitBreakerOpensAfterConsecutiveFailuresAndResetsAfterCooldown(t *testing.T) {
	inner := &counting{err: errors.New("endpoint down")}
	g := NewGuarded(inner, "test-model", 0, 2, 20*time.Millisecond, 0)
	for i := 0; i < 2; i++ {
		if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
			t.Fatal("expected the underlying failure to propagate")
		}
	}
	if atomic.LoadInt32(&inner.calls) != 2 {
		t.Fatalf("expected exactly 2 real calls before the breaker opens, got %d", inner.calls)
	}
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected the breaker to be open (no further real call), got %v", err)
	}
	if atomic.LoadInt32(&inner.calls) != 2 {
		t.Fatalf("expected no additional real call while the breaker is open, got %d", inner.calls)
	}
	time.Sleep(30 * time.Millisecond)
	inner.err = nil
	inner.value = "A"
	choice, err := g.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatalf("expected the breaker to close after its cooldown and allow a real call through, got %q %v", choice, err)
	}
	if atomic.LoadInt32(&inner.calls) != 3 {
		t.Fatalf("expected exactly one real call after the cooldown, got %d", inner.calls)
	}
}

func TestGuardedSuccessResetsTheFailureCounter(t *testing.T) {
	inner := &counting{err: errors.New("flaky")}
	g := NewGuarded(inner, "test-model", 0, 2, time.Hour, 0)
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected a failure")
	}
	inner.err = nil
	inner.value = "A"
	if _, err := g.Choose(context.Background(), "p2", []string{"A", "B"}); err != nil {
		t.Fatal(err)
	}
	inner.err = errors.New("flaky again")
	if _, err := g.Choose(context.Background(), "p3", []string{"A", "B"}); err == nil {
		t.Fatal("expected a failure")
	}
	// A success reset the count between the two failures, so the breaker
	// (threshold 2) stays closed.
	inner.err = nil
	inner.value = "B"
	if choice, err := g.Choose(context.Background(), "p4", []string{"A", "B"}); err != nil || choice != "B" {
		t.Fatalf("expected the breaker to still be closed after a non-consecutive pair of failures, got %q %v", choice, err)
	}
}

func TestGuardedBoundsConcurrency(t *testing.T) {
	inner := &counting{value: "A", delay: 50 * time.Millisecond}
	g := NewGuarded(inner, "test-model", 0, 0, 0, 1)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	wg.Add(2)
	for i := 0; i < 2; i++ {
		i := i
		go func() {
			defer wg.Done()
			_, err := g.Choose(context.Background(), "distinct-prompt-"+string(rune('a'+i)), []string{"A", "B"})
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	sawBudgetExhausted := false
	for err := range results {
		if errors.Is(err, ErrConcurrencyBudgetExhausted) {
			sawBudgetExhausted = true
		}
	}
	if !sawBudgetExhausted {
		t.Fatal("expected the second concurrent call to be rejected by the concurrency budget")
	}
}

func TestGuardedRejectsImmediatelyWhenConcurrencyBudgetIsFull(t *testing.T) {
	// A full budget is rejected immediately rather than queued, so callers
	// cannot pile up on a stuck advisor.
	inner := &counting{value: "A"}
	g := NewGuarded(inner, "test-model", 0, 0, 0, 1)
	g.sem <- struct{}{} // occupy the one slot directly
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); !errors.Is(err, ErrConcurrencyBudgetExhausted) {
		t.Fatalf("expected an immediate concurrency-budget rejection, got %v", err)
	}
}

type explaining struct {
	counting
	answers []string
}

func (e *explaining) Explain(ctx context.Context, prompt string) (string, error) {
	n := atomic.AddInt32(&e.calls, 1)
	return e.answers[int(n)-1], nil
}

// TestGuardedNeverCachesAnEmptyAnswer: an empty or whitespace answer means
// no explanation, so the next identical call asks the model again rather
// than serving "nothing" from the cache for the whole TTL.
func TestGuardedNeverCachesAnEmptyAnswer(t *testing.T) {
	inner := &explaining{answers: []string{"", "  ", "a real note", "unused"}}
	g := NewGuarded(inner, "test-model", time.Minute, 0, 0, 0)
	var got []string
	for i := 0; i < 4; i++ {
		v, err := g.Explain(context.Background(), "same prompt")
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, v)
	}
	if atomic.LoadInt32(&inner.calls) != 3 || got[3] != "a real note" {
		t.Fatalf("expected the two empty answers to miss the cache and the real one to be cached, got %d calls and %q", inner.calls, got)
	}
}
