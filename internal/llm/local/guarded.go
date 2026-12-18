package local

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

// Chooser is the one method this package's decorators need from an
// underlying advisor -- deliberately the exact shape of
// internal/planner.Advisor, satisfied structurally with no import of
// that package needed here (same pattern already used by this project's
// observability-client Probe adapters).
type Chooser interface {
	Choose(ctx context.Context, prompt string, labels []string) (string, error)
}

// Explainer is the optional second capability an underlying advisor may
// offer alongside Chooser -- a short free-text note about an
// already-confirmed statistical anomaly (see Advisor.Explain), never a
// decision. Checked by type assertion wherever it matters (Guarded,
// Router), the same pattern already used for availabler: a bare Chooser
// or test fake with no Explain support simply never receives an explain
// request.
type Explainer interface {
	Explain(ctx context.Context, prompt string) (string, error)
}

// ErrCircuitOpen is returned by Guarded.Choose while its circuit breaker
// is open -- the underlying advisor is not called at all, so a dead or
// misbehaving endpoint is never hammered with repeated requests during a
// long-running `watch`/monitor loop or a busy `serve` process.
var ErrCircuitOpen = errors.New("local model circuit breaker is open")

// ErrConcurrencyBudgetExhausted is returned by Guarded.Choose when its
// configured concurrent-call budget is already fully in use.
var ErrConcurrencyBudgetExhausted = errors.New("local model concurrency budget exhausted")

type cacheEntry struct {
	value     string
	expiresAt time.Time
}

// maxCacheEntries bounds Guarded.cache the same way this project bounds
// every other long-lived in-memory map (e.g. monitor's
// maxTrackedResources, a2a's taskStore maxTasks): an entry was only ever
// skipped-over at lookup time once past its own expiresAt, never
// actually removed, so a long-running watch/serve process accumulated
// one map entry per distinct (model, prompt) pair forever, bounded only
// by how many distinct prompts it ever happened to see -- never by
// anything this package itself enforced.
const maxCacheEntries = 256

// Guarded wraps any Chooser with three real resilience behaviors this
// project's own local model integration otherwise lacked entirely: a
// circuit breaker (stop calling an endpoint that just failed
// MaxConsecutiveFailures times in a row, for Cooldown), a bounded
// response cache (identical prompts to the identical model, within
// CacheTTL, skip the network call entirely -- today's prompt format
// encodes only the analyzer class and the two candidate step questions,
// never anything evidence-specific, so this is exactly the right cache
// key: a different prompt always means a genuinely different question),
// and a bounded concurrency limit (MaxConcurrent, 0 means unbounded).
// All three are local-only, in-memory and process-lifetime: nothing here
// persists across restarts, matches this package's own loopback-only,
// no-credentials-ever posture.
type Guarded struct {
	advisor                Chooser
	model                  string
	cacheTTL               time.Duration
	maxConsecutiveFailures int
	cooldown               time.Duration
	sem                    chan struct{}
	mu                     sync.Mutex
	consecutiveFailures    int
	circuitOpenUntil       time.Time
	cache                  map[string]cacheEntry
}

// NewGuarded wraps advisor. model is used only to scope the cache key
// (so two different models never share a cached answer for the same
// prompt text); it need not match any field advisor itself holds.
// cacheTTL <= 0 disables caching. maxConsecutiveFailures <= 0 disables
// the circuit breaker. cooldown <= 0 falls back to 30s whenever the
// breaker is otherwise enabled. maxConcurrent <= 0 leaves concurrency
// unbounded (the caller's own context/timeout still applies).
func NewGuarded(advisor Chooser, model string, cacheTTL time.Duration, maxConsecutiveFailures int, cooldown time.Duration, maxConcurrent int) *Guarded {
	g := &Guarded{
		advisor:                advisor,
		model:                  model,
		cacheTTL:               cacheTTL,
		maxConsecutiveFailures: maxConsecutiveFailures,
		cooldown:               cooldown,
		cache:                  map[string]cacheEntry{},
	}
	if g.maxConsecutiveFailures > 0 && g.cooldown <= 0 {
		g.cooldown = 30 * time.Second
	}
	if maxConcurrent > 0 {
		g.sem = make(chan struct{}, maxConcurrent)
	}
	return g
}

// cacheKey folds kind (so a "choose" answer and an "explain" answer for
// otherwise-identical text never collide) and labels (today's planner
// always sends the same label count for a given prompt shape, so this
// never changes an existing cache hit in practice, but it keeps a cached
// A-or-B answer from ever being replayed for what is actually an
// A-or-B-or-C question, or vice versa) in alongside model/prompt.
func (g *Guarded) cacheKey(kind, prompt string, labels []string) string {
	sum := sha256.Sum256([]byte(g.model + "\x00" + kind + "\x00" + strings.Join(labels, ",") + "\x00" + prompt))
	return hex.EncodeToString(sum[:])
}

func (g *Guarded) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	return g.do(ctx, g.cacheKey("choose", prompt, labels), func() (string, error) {
		return g.advisor.Choose(ctx, prompt, labels)
	})
}

// Explain implements Explainer, when the underlying advisor this Guarded
// wraps also does -- resolved once, here, by type assertion (the same
// pattern as availabler) rather than requiring every Chooser this
// package ever wraps to also implement Explain. Shares the exact same
// cache/circuit-breaker/concurrency machinery as Choose (see do), under
// its own "explain" cache-key namespace.
func (g *Guarded) Explain(ctx context.Context, prompt string) (string, error) {
	explainer, ok := g.advisor.(Explainer)
	if !ok {
		return "", errors.New("underlying advisor does not support explanations")
	}
	return g.do(ctx, g.cacheKey("explain", prompt, nil), func() (string, error) {
		return explainer.Explain(ctx, prompt)
	})
}

// do is Choose and Explain's shared resilience machinery: circuit-breaker
// check, cache lookup, concurrency-budget acquisition, the real call
// (whichever call closure the caller provides), then cache/failure-
// counter bookkeeping on the result -- pulled out once Explain needed
// the exact same behavior Choose already had, rather than a second,
// drifting copy of it.
func (g *Guarded) do(ctx context.Context, key string, call func() (string, error)) (string, error) {
	now := time.Now()

	g.mu.Lock()
	if g.maxConsecutiveFailures > 0 && now.Before(g.circuitOpenUntil) {
		g.mu.Unlock()
		return "", ErrCircuitOpen
	}
	if g.cacheTTL > 0 {
		if entry, ok := g.cache[key]; ok {
			if now.Before(entry.expiresAt) {
				g.mu.Unlock()
				return entry.value, nil
			}
			// Expired: remove it now rather than leaving it to linger
			// forever as dead weight the next write-side eviction scan
			// would otherwise have to rediscover.
			delete(g.cache, key)
		}
	}
	g.mu.Unlock()

	if g.sem != nil {
		select {
		case g.sem <- struct{}{}:
			defer func() { <-g.sem }()
		case <-ctx.Done():
			return "", ctx.Err()
		default:
			return "", ErrConcurrencyBudgetExhausted
		}
	}

	value, err := call()

	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		if g.maxConsecutiveFailures > 0 {
			g.consecutiveFailures++
			if g.consecutiveFailures >= g.maxConsecutiveFailures {
				g.circuitOpenUntil = time.Now().Add(g.cooldown)
			}
		}
		return "", err
	}
	g.consecutiveFailures = 0
	if g.cacheTTL > 0 {
		g.setCache(key, value, time.Now().Add(g.cacheTTL))
	}
	return value, nil
}

// setCache inserts, first making room if the map is already at its
// bound: every already-expired entry is swept out (cheap and often
// enough on its own), and if that still is not enough, the single
// entry closest to expiring is evicted -- a real, bounded map size
// regardless of how many distinct (model, prompt) pairs this process
// ever sees over its lifetime. Caller must hold g.mu.
func (g *Guarded) setCache(key, value string, expiresAt time.Time) {
	if len(g.cache) >= maxCacheEntries {
		now := time.Now()
		for k, e := range g.cache {
			if !now.Before(e.expiresAt) {
				delete(g.cache, k)
			}
		}
	}
	if len(g.cache) >= maxCacheEntries {
		var oldestKey string
		var oldestAt time.Time
		for k, e := range g.cache {
			if oldestKey == "" || e.expiresAt.Before(oldestAt) {
				oldestKey, oldestAt = k, e.expiresAt
			}
		}
		delete(g.cache, oldestKey)
	}
	g.cache[key] = cacheEntry{value: value, expiresAt: expiresAt}
}
