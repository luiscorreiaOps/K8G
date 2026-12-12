package local

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeChooser struct {
	calls int
	value string
	err   error
}

func (f *fakeChooser) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	f.calls++
	return f.value, f.err
}

type unavailableChooser struct{ fakeChooser }

func (u *unavailableChooser) Available() bool { return false }

func TestAvailableDefaultsTrueWithoutAvailabler(t *testing.T) {
	if !available(&fakeChooser{value: "A"}) {
		t.Fatal("expected a Chooser with no Available method to be treated as available")
	}
}

func TestGuardedAvailableReflectsCircuitBreaker(t *testing.T) {
	inner := &counting{err: errors.New("down")}
	g := NewGuarded(inner, "test-model", 0, 1, 20*time.Millisecond, 0)
	if !g.Available() {
		t.Fatal("expected a fresh breaker to be available")
	}
	if _, err := g.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected the underlying failure to propagate")
	}
	if g.Available() {
		t.Fatal("expected the breaker to be unavailable immediately after it opens")
	}
	time.Sleep(30 * time.Millisecond)
	if !g.Available() {
		t.Fatal("expected the breaker to report available again after its cooldown")
	}
}

// TestRouterPicksLowestTierThatSatisfiesComplexity reproduces the real
// gap this closes: before the Router existed, a genuinely configured
// bigger/more-capable model had no way to be preferred for a harder
// (3-way+) decision -- every call always went to whatever single
// endpoint was configured, regardless of how many candidates it was
// being asked to arbitrate.
func TestRouterPicksLowestTierThatSatisfiesComplexity(t *testing.T) {
	small := &fakeChooser{value: "A"}
	big := &fakeChooser{value: "C"}
	r := NewRouter([]Profile{{Name: "small", Tier: 0, Chooser: small}, {Name: "big", Tier: 1, Chooser: big}}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatalf("expected the tier-0 profile to handle a plain A/B choice, got %q %v", choice, err)
	}
	if small.calls != 1 || big.calls != 0 {
		t.Fatalf("expected only the small profile to be called for A/B, got small=%d big=%d", small.calls, big.calls)
	}

	choice, err = r.Choose(context.Background(), "p", []string{"A", "B", "C"})
	if err != nil || choice != "C" {
		t.Fatalf("expected the tier-1 profile to handle an A/B/C choice, got %q %v", choice, err)
	}
	if big.calls != 1 {
		t.Fatalf("expected the big profile to be called exactly once for A/B/C, got %d", big.calls)
	}
}

func TestRouterRequiresHigherTierForFourWayChoice(t *testing.T) {
	t0 := &fakeChooser{value: "A"}
	t1 := &fakeChooser{value: "B"}
	t2 := &fakeChooser{value: "D"}
	r := NewRouter([]Profile{{Name: "t0", Tier: 0, Chooser: t0}, {Name: "t1", Tier: 1, Chooser: t1}, {Name: "t2", Tier: 2, Chooser: t2}}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B", "C", "D"})
	if err != nil || choice != "D" {
		t.Fatalf("expected only the tier-2 profile to handle an A/B/C/D choice, got %q %v", choice, err)
	}
	if t0.calls != 0 || t1.calls != 0 || t2.calls != 1 {
		t.Fatalf("expected exactly the tier-2 profile to be called, got t0=%d t1=%d t2=%d", t0.calls, t1.calls, t2.calls)
	}
}

func TestRouterSkipsUnavailableProfileAndFallsBackToNextTier(t *testing.T) {
	down := &unavailableChooser{fakeChooser{value: "A"}}
	up := &fakeChooser{value: "B"}
	r := NewRouter([]Profile{{Name: "down", Tier: 0, Chooser: down}, {Name: "up", Tier: 1, Chooser: up}}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "B" {
		t.Fatalf("expected the available higher-tier profile to answer a plain A/B choice when tier 0 is down, got %q %v", choice, err)
	}
	if down.calls != 0 {
		t.Fatal("expected the unavailable profile never to be called at all")
	}
}

func TestRouterReturnsErrorWhenNoProfileIsAvailable(t *testing.T) {
	down := &unavailableChooser{fakeChooser{value: "A"}}
	r := NewRouter([]Profile{{Name: "down", Tier: 0, Chooser: down}}, false)
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected an error when every configured profile is unavailable")
	}
}

func TestRouterFallsBackToTheNextEligibleProfileOnHardError(t *testing.T) {
	broken := &fakeChooser{err: errors.New("endpoint unreachable")}
	healthy := &fakeChooser{value: "A"}
	r := NewRouter([]Profile{{Name: "broken", Tier: 0, Chooser: broken}, {Name: "healthy", Tier: 1, Chooser: healthy}}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatalf("expected the healthy profile to answer after the first one errors, got %q %v", choice, err)
	}
	if broken.calls != 1 || healthy.calls != 1 {
		t.Fatalf("expected exactly one call to each profile, got broken=%d healthy=%d", broken.calls, healthy.calls)
	}
}

// TestRouterEscalatesOnAbstainWhenEnabled proves FALTA.md's optional
// small-to-large escalation: a genuine ABSTAIN from the smallest
// eligible profile gets one retry against a strictly more capable one.
func TestRouterEscalatesOnAbstainWhenEnabled(t *testing.T) {
	small := &fakeChooser{value: "ABSTAIN"}
	big := &fakeChooser{value: "A"}
	r := NewRouter([]Profile{{Name: "small", Tier: 0, Chooser: small}, {Name: "big", Tier: 1, Chooser: big}}, true)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatalf("expected escalation to the bigger profile to produce a decisive answer, got %q %v", choice, err)
	}
	if small.calls != 1 || big.calls != 1 {
		t.Fatalf("expected exactly one call to each profile, got small=%d big=%d", small.calls, big.calls)
	}
}

// TestRouterNeverEscalatesWhenDisabled proves escalation is strictly
// optional and, disabled, preserves today's ABSTAIN semantics verbatim
// -- the bigger profile is never even consulted.
func TestRouterNeverEscalatesWhenDisabled(t *testing.T) {
	small := &fakeChooser{value: "ABSTAIN"}
	big := &fakeChooser{value: "A"}
	r := NewRouter([]Profile{{Name: "small", Tier: 0, Chooser: small}, {Name: "big", Tier: 1, Chooser: big}}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "ABSTAIN" {
		t.Fatalf("expected the original ABSTAIN to be preserved, got %q %v", choice, err)
	}
	if big.calls != 0 {
		t.Fatal("expected the bigger profile never to be consulted with escalation disabled")
	}
}

// TestRouterEscalationNeverFabricatesADecision proves that when the
// bigger profile also fails to help, the original ABSTAIN still comes
// back rather than an error or an invented choice.
func TestRouterEscalationNeverFabricatesADecision(t *testing.T) {
	small := &fakeChooser{value: "ABSTAIN"}
	big := &fakeChooser{value: "ABSTAIN"}
	r := NewRouter([]Profile{{Name: "small", Tier: 0, Chooser: small}, {Name: "big", Tier: 1, Chooser: big}}, true)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "ABSTAIN" {
		t.Fatalf("expected the original ABSTAIN to still be reported, got %q %v", choice, err)
	}
}

func TestRouterPrefersTheLowerObservedLatencyAmongTiedTiers(t *testing.T) {
	a := &fakeChooser{value: "A"}
	b := &fakeChooser{value: "B"}
	r := NewRouter([]Profile{{Name: "a", Tier: 0, Chooser: a}, {Name: "b", Tier: 0, Chooser: b}}, false)
	r.record(0, 100*time.Millisecond)
	r.record(1, 1*time.Millisecond)

	idxs := r.eligible(0)
	if len(idxs) != 2 || idxs[0] != 1 {
		t.Fatalf("expected the lower-latency profile first, got order %v", idxs)
	}
}

// TestRouterSkipsAProfileOverItsOwnRateLimit reproduces FALTA.md's
// remaining gap on "rate limiting dedicated to the router": a profile
// with a configured RateLimit must stop receiving calls once that
// limit is hit within the current window, falling back to the next
// eligible profile exactly like an unavailable one.
func TestRouterSkipsAProfileOverItsOwnRateLimit(t *testing.T) {
	limited := &fakeChooser{value: "A"}
	fallback := &fakeChooser{value: "B"}
	r := NewRouter([]Profile{
		{Name: "limited", Tier: 0, Chooser: limited, RateLimit: 1, RateWindow: time.Hour},
		{Name: "fallback", Tier: 0, Chooser: fallback},
	}, false)

	choice, err := r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "A" {
		t.Fatalf("expected the first call to use the rate-limited profile, got %q %v", choice, err)
	}
	choice, err = r.Choose(context.Background(), "p", []string{"A", "B"})
	if err != nil || choice != "B" {
		t.Fatalf("expected the second call to skip the now-rate-limited profile, got %q %v", choice, err)
	}
	if limited.calls != 1 || fallback.calls != 1 {
		t.Fatalf("expected exactly one call to each profile, got limited=%d fallback=%d", limited.calls, fallback.calls)
	}
}

func TestRouterRateLimitResetsAfterItsWindowElapses(t *testing.T) {
	limited := &fakeChooser{value: "A"}
	r := NewRouter([]Profile{{Name: "limited", Tier: 0, Chooser: limited, RateLimit: 1, RateWindow: 10 * time.Millisecond}}, false)

	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatalf("unexpected error on first call: %v", err)
	}
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err == nil {
		t.Fatal("expected the second call within the same window to be rejected (no other profile configured)")
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := r.Choose(context.Background(), "p", []string{"A", "B"}); err != nil {
		t.Fatalf("expected the rate limit to have reset after its window elapsed, got %v", err)
	}
	if limited.calls != 2 {
		t.Fatalf("expected exactly 2 real calls (the rejected one made no call), got %d", limited.calls)
	}
}

func TestRouterHealthCheckReportsEveryProfileIndependentlyOfEligibility(t *testing.T) {
	healthy := &fakeChooser{value: "A"}
	broken := &fakeChooser{err: errors.New("endpoint unreachable")}
	down := &unavailableChooser{fakeChooser{value: "A"}}
	r := NewRouter([]Profile{
		{Name: "healthy", Tier: 0, Chooser: healthy},
		{Name: "broken", Tier: 1, Chooser: broken},
		{Name: "down", Tier: 2, Chooser: down},
	}, false)

	results := r.HealthCheck(context.Background())
	if len(results) != 3 {
		t.Fatalf("expected a result for every configured profile, got %+v", results)
	}
	if results["healthy"] != nil {
		t.Fatalf("expected the healthy profile to report no error, got %v", results["healthy"])
	}
	if results["broken"] == nil {
		t.Fatal("expected the broken profile's error to be reported")
	}
	// "down" is unavailable (its breaker would make it ineligible for
	// a real request), but HealthCheck still calls it directly to find
	// out whether it has in fact recovered.
	if results["down"] != nil {
		t.Fatalf("expected the fake's Choose to still succeed when called directly, got %v", results["down"])
	}
}

func TestNewRouterSortsProfilesByTierRegardlessOfConfigOrder(t *testing.T) {
	r := NewRouter([]Profile{{Name: "big", Tier: 2}, {Name: "small", Tier: 0}, {Name: "mid", Tier: 1}}, false)
	idxs := r.eligible(0)
	if len(idxs) != 3 || r.profiles[idxs[0]].Name != "small" {
		t.Fatalf("expected tier order small,mid,big, got %+v", r.profiles)
	}
}
