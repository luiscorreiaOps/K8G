// Package reviewbudget bounds the token verifications a server hands to an
// external reviewer (a Kubernetes TokenReview, an OIDC issuer) for callers
// that are not authenticated yet. Every server checks its static token
// first, a constant-time compare; only a token that is not it reaches the
// reviewer, and it reaches it through a Budget, so a flood of made-up
// tokens costs the server and the reviewer a bounded rate whatever the
// reviewer does on its own.
package reviewbudget

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Reviewer verifies a bearer token and returns the caller's identity.
type Reviewer func(ctx context.Context, token string) (string, error)

// ErrExhausted is returned instead of a review when the budget is spent;
// the server answers it like any other failed authentication.
var ErrExhausted = errors.New("token review budget exhausted")

// Reviews per second, burst and reviews in flight one server allows. A
// legitimate client's reviewer caches its answer (k8sauth) or verifies
// locally (oidc), so these bound floods, not normal traffic.
const (
	reviewsPerSecond = 20
	reviewBurst      = 40
	reviewsInFlight  = 8
)

// Budget is ready to use at its zero value and safe for concurrent use;
// it must not be copied after first use.
type Budget struct {
	once  sync.Once
	limit *rate.Limiter
	slots chan struct{}
}

func (b *Budget) init() {
	b.once.Do(func() {
		b.limit = rate.NewLimiter(rate.Every(time.Second/reviewsPerSecond), reviewBurst)
		b.slots = make(chan struct{}, reviewsInFlight)
	})
}

// Review runs review on token within the budget.
func (b *Budget) Review(ctx context.Context, review Reviewer, token string) (string, error) {
	if review == nil {
		return "", errors.New("no token reviewer")
	}
	b.init()
	if !b.limit.Allow() {
		return "", ErrExhausted
	}
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		return "", ErrExhausted
	}
	return review(ctx, token)
}
