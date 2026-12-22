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

// Chooser is the advisor method this package's decorators wrap. It matches
// internal/planner.Advisor structurally, avoiding an import.
type Chooser interface {
	Choose(ctx context.Context, prompt string, labels []string) (string, error)
}

// Explainer is an optional advisor capability (see Advisor.Explain),
// detected by type assertion in Guarded and Router.
type Explainer interface {
	Explain(ctx context.Context, prompt string) (string, error)
}

// ErrCircuitOpen is returned while the circuit breaker is open; the
// underlying advisor is not called, so a failing endpoint is not hammered
// by long-running watch or serve processes.
var ErrCircuitOpen = errors.New("local model circuit breaker is open")

// ErrConcurrencyBudgetExhausted is returned by Guarded.Choose when its
// configured concurrent-call budget is already fully in use.
var ErrConcurrencyBudgetExhausted = errors.New("local model concurrency budget exhausted")

type cacheEntry struct {
	value     string
	expiresAt time.Time
}

// maxCacheEntries bounds Guarded.cache so a long-running process cannot
// grow it without limit.
const maxCacheEntries = 256

// Guarded wraps a Chooser with a circuit breaker (stop calling after
// maxConsecutiveFailures failures, for cooldown), a bounded response cache
// keyed by model, kind, labels and prompt, and an optional concurrency
// limit. All state is in memory for the life of the process.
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

// NewGuarded wraps advisor. model only scopes the cache key. cacheTTL <= 0
// disables caching; maxConsecutiveFailures <= 0 disables the circuit
// breaker; cooldown <= 0 defaults to 30s when the breaker is enabled;
// maxConcurrent <= 0 leaves concurrency unbounded.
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

// cacheKey includes kind and labels so a "choose" and an "explain" answer,
// or an A/B and an A/B/C answer, for the same prompt never collide.
func (g *Guarded) cacheKey(kind, prompt string, labels []string) string {
	sum := sha256.Sum256([]byte(g.model + "\x00" + kind + "\x00" + strings.Join(labels, ",") + "\x00" + prompt))
	return hex.EncodeToString(sum[:])
}

func (g *Guarded) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	return g.do(ctx, g.cacheKey("choose", prompt, labels), func() (string, error) {
		return g.advisor.Choose(ctx, prompt, labels)
	})
}

// Explain implements Explainer when the wrapped advisor does, with the same
// cache, circuit breaker and concurrency limit as Choose.
func (g *Guarded) Explain(ctx context.Context, prompt string) (string, error) {
	explainer, ok := g.advisor.(Explainer)
	if !ok {
		return "", errors.New("underlying advisor does not support explanations")
	}
	return g.do(ctx, g.cacheKey("explain", prompt, nil), func() (string, error) {
		return explainer.Explain(ctx, prompt)
	})
}

// do applies the circuit breaker, cache and concurrency limit around call.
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

// setCache inserts an entry. At the size bound it first sweeps expired
// entries, then evicts the entry closest to expiry. Caller must hold g.mu.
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
