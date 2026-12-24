package local

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// availabler is implemented by *Guarded. A Chooser that does not implement
// it is always treated as available.
type availabler interface{ Available() bool }

func available(c Chooser) bool {
	if a, ok := c.(availabler); ok {
		return a.Available()
	}
	return true
}

// Available reports whether the circuit breaker is closed, i.e. whether
// Choose would attempt a real call now.
func (g *Guarded) Available() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxConsecutiveFailures <= 0 || !time.Now().Before(g.circuitOpenUntil)
}

// Profile is one model the Router can route to. Tier is its capability
// tier, 0 being the smallest. Each label beyond two raises the required
// tier by one, and only profiles with Tier >= required are offered the
// request.
type Profile struct {
	Name    string
	Chooser Chooser
	Tier    int

	// RateLimit caps calls per RateWindow (0 means unlimited). Reaching
	// it makes the profile ineligible until the window resets; callers
	// are never blocked or queued. The same applies to the token and time
	// budgets below.
	RateLimit  int
	RateWindow time.Duration

	// TokenLimit caps estimated prompt tokens (see estimateTokens) per
	// TokenWindow (0 means unlimited).
	TokenLimit  int
	TokenWindow time.Duration

	// TimeLimit caps cumulative call duration per TimeWindow (0 means
	// unlimited). It is a shared budget, not a per-call deadline, and
	// never cancels an in-flight call.
	TimeLimit  time.Duration
	TimeWindow time.Duration
}

// estimateTokens approximates a prompt's token count as chars/4. No
// tokenizer is loaded, and backend-reported usage is not available through
// the Chooser interface.
func estimateTokens(prompt string) int {
	return len(prompt)/4 + 1
}

// Router is a Chooser that routes each call to one of several Profiles by
// required tier, availability, budgets and observed latency (an
// exponential moving average used as the tie-breaker within a tier). A
// failing profile falls through to the next eligible one. With escalate
// enabled, an ABSTAIN is retried on higher-tier profiles; if none gives a
// decisive answer, the original ABSTAIN is returned.
type Router struct {
	mu         sync.Mutex
	profiles   []Profile
	latency    []time.Duration
	escalate   bool
	rateStart  []time.Time
	rateCount  []int
	tokenStart []time.Time
	tokenCount []int
	timeStart  []time.Time
	timeSpent  []time.Duration
}

// NewRouter builds a Router over profiles; their order does not matter.
// escalate enables the retry on ABSTAIN described on Router.
func NewRouter(profiles []Profile, escalate bool) *Router {
	cp := make([]Profile, len(profiles))
	copy(cp, profiles)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Tier < cp[j].Tier })
	return &Router{profiles: cp, latency: make([]time.Duration, len(cp)), escalate: escalate, rateStart: make([]time.Time, len(cp)), rateCount: make([]int, len(cp)), tokenStart: make([]time.Time, len(cp)), tokenCount: make([]int, len(cp)), timeStart: make([]time.Time, len(cp)), timeSpent: make([]time.Duration, len(cp))}
}

// Profiles returns a copy of the configured profiles, smallest tier first.
func (r *Router) Profiles() []Profile {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]Profile, len(r.profiles))
	copy(cp, r.profiles)
	return cp
}

// withinRateLimit reports whether idx is under its RateLimit. Checks never
// consume capacity; only takeRateSlot does, when a call is attempted. The
// same holds for the token and time budget checks. Caller must hold r.mu.
func (r *Router) withinRateLimit(idx int) bool {
	p := r.profiles[idx]
	if p.RateLimit <= 0 {
		return true
	}
	if time.Since(r.rateStart[idx]) >= p.RateWindow {
		return true
	}
	return r.rateCount[idx] < p.RateLimit
}

func (r *Router) takeRateSlot(idx int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.profiles[idx]
	if p.RateLimit <= 0 {
		return
	}
	if time.Since(r.rateStart[idx]) >= p.RateWindow {
		r.rateStart[idx] = time.Now()
		r.rateCount[idx] = 0
	}
	r.rateCount[idx]++
}

// withinTokenBudget reports whether idx has room for tokens more in its
// TokenWindow. Caller must hold r.mu.
func (r *Router) withinTokenBudget(idx, tokens int) bool {
	p := r.profiles[idx]
	if p.TokenLimit <= 0 {
		return true
	}
	if time.Since(r.tokenStart[idx]) >= p.TokenWindow {
		return true
	}
	return r.tokenCount[idx]+tokens <= p.TokenLimit
}

func (r *Router) takeTokenSlot(idx, tokens int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.profiles[idx]
	if p.TokenLimit <= 0 {
		return
	}
	if time.Since(r.tokenStart[idx]) >= p.TokenWindow {
		r.tokenStart[idx] = time.Now()
		r.tokenCount[idx] = 0
	}
	r.tokenCount[idx] += tokens
}

// withinTimeBudget reports whether idx is under its TimeLimit. Caller must
// hold r.mu.
func (r *Router) withinTimeBudget(idx int) bool {
	p := r.profiles[idx]
	if p.TimeLimit <= 0 {
		return true
	}
	if time.Since(r.timeStart[idx]) >= p.TimeWindow {
		return true
	}
	return r.timeSpent[idx] < p.TimeLimit
}

// spendTime charges d to idx's time budget after a call completes,
// whether it succeeded or failed.
func (r *Router) spendTime(idx int, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.profiles[idx]
	if p.TimeLimit <= 0 {
		return
	}
	if time.Since(r.timeStart[idx]) >= p.TimeWindow {
		r.timeStart[idx] = time.Now()
		r.timeSpent[idx] = 0
	}
	r.timeSpent[idx] += d
}

// eligible returns available, within-budget profiles with Tier >= minTier,
// ordered by tier and then by observed latency, so the smallest capable
// model is tried first.
func (r *Router) eligible(minTier, tokens int) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var idxs []int
	for i, p := range r.profiles {
		if p.Tier >= minTier && available(p.Chooser) && r.withinRateLimit(i) && r.withinTokenBudget(i, tokens) && r.withinTimeBudget(i) {
			idxs = append(idxs, i)
		}
	}
	sort.SliceStable(idxs, func(a, b int) bool {
		if r.profiles[idxs[a]].Tier != r.profiles[idxs[b]].Tier {
			return r.profiles[idxs[a]].Tier < r.profiles[idxs[b]].Tier
		}
		return r.latency[idxs[a]] < r.latency[idxs[b]]
	})
	return idxs
}

// noneAvailable is the error for a request no profile is eligible for,
// with each profile's reason (see eligible).
func (r *Router) noneAvailable(minTier, tokens int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reasons := make([]string, 0, len(r.profiles))
	allOpen := len(r.profiles) > 0
	for i, p := range r.profiles {
		var why string
		switch {
		case p.Tier < minTier:
			why = fmt.Sprintf("tier %d, below the required %d", p.Tier, minTier)
		case !available(p.Chooser):
			why = "circuit breaker open"
		case !r.withinRateLimit(i):
			why = fmt.Sprintf("rate limit of %d call(s) per %s reached", p.RateLimit, p.RateWindow)
		case !r.withinTokenBudget(i, tokens):
			why = fmt.Sprintf("token budget of %d per %s would be exceeded", p.TokenLimit, p.TokenWindow)
		case !r.withinTimeBudget(i):
			why = fmt.Sprintf("time budget of %s per %s spent", p.TimeLimit, p.TimeWindow)
		default:
			continue
		}
		allOpen = allOpen && why == "circuit breaker open"
		reasons = append(reasons, p.Name+": "+why)
	}
	if allOpen {
		// Every profile is resting after failures: callers count it as
		// an open circuit (errors.Is ErrCircuitOpen), not a new failure.
		return fmt.Errorf("router: no configured model profile is available for this request (%s): %w", strings.Join(reasons, "; "), ErrCircuitOpen)
	}
	return fmt.Errorf("router: no configured model profile is available for this request (%s)", strings.Join(reasons, "; "))
}

func (r *Router) record(idx int, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.latency[idx] == 0 {
		r.latency[idx] = d
		return
	}
	// Exponential moving average: discounts cold-start latency without
	// letting a single outlier dominate.
	r.latency[idx] = r.latency[idx] + (d-r.latency[idx])/3
}

func (r *Router) call(ctx context.Context, idx int, prompt string, labels []string) (string, error) {
	r.mu.Lock()
	chooser, name := r.profiles[idx].Chooser, r.profiles[idx].Name
	r.mu.Unlock()
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.Profile = name
	}
	r.takeRateSlot(idx)
	r.takeTokenSlot(idx, estimateTokens(prompt))
	start := time.Now()
	choice, err := chooser.Choose(ctx, prompt, labels)
	elapsed := time.Since(start)
	r.record(idx, elapsed)
	r.spendTime(idx, elapsed)
	return choice, err
}

// HealthCheck sends one trivial Choose call to every profile, bypassing
// availability, budgets and latency tracking, and returns each result by
// profile name.
func (r *Router) HealthCheck(ctx context.Context) map[string]error {
	r.mu.Lock()
	profiles := make([]Profile, len(r.profiles))
	copy(profiles, r.profiles)
	r.mu.Unlock()
	results := make(map[string]error, len(profiles))
	for _, p := range profiles {
		_, err := p.Chooser.Choose(ctx, "Connectivity health check: this is not a real investigation decision. Reply with either letter.", []string{"A", "B"})
		results[p.Name] = err
	}
	return results
}

// Choose implements Chooser. The required tier depends only on the number
// of labels, never on prompt content.
func (r *Router) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	required := len(labels) - 2
	if required < 0 {
		required = 0
	}
	tokens := estimateTokens(prompt)
	candidates := r.eligible(required, tokens)
	if len(candidates) == 0 {
		return "", r.noneAvailable(required, tokens)
	}
	var lastErr error
	for _, idx := range candidates {
		choice, err := r.call(ctx, idx, prompt, labels)
		if err != nil {
			lastErr = err
			continue
		}
		if choice == "ABSTAIN" && r.escalate {
			r.mu.Lock()
			fromTier := r.profiles[idx].Tier
			r.mu.Unlock()
			if better, ok := r.escalateOnce(ctx, fromTier, prompt, labels); ok {
				return better, nil
			}
		}
		return choice, nil
	}
	return "", lastErr
}

// escalateOnce tries eligible profiles above fromTier in order and returns
// the first decisive answer.
func (r *Router) escalateOnce(ctx context.Context, fromTier int, prompt string, labels []string) (string, bool) {
	for _, idx := range r.eligible(fromTier+1, estimateTokens(prompt)) {
		choice, err := r.call(ctx, idx, prompt, labels)
		if err == nil && choice != "ABSTAIN" {
			return choice, true
		}
	}
	return "", false
}

// explainCall is call for Explain. It fails for a profile whose Chooser
// does not implement Explainer.
func (r *Router) explainCall(ctx context.Context, idx int, prompt string) (string, error) {
	explainer, ok := r.chooser(idx).(Explainer)
	if !ok {
		return "", errors.New("router: profile does not support explanations")
	}
	return r.noteCall(ctx, idx, prompt, func() (string, error) { return explainer.Explain(ctx, prompt) })
}

// chooser is profile idx's Chooser.
func (r *Router) chooser(idx int) Chooser {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.profiles[idx].Chooser
}

// noteCall runs one free-text call on profile idx with the profile's rate,
// token and time budgets; prompt is what the budgets count.
func (r *Router) noteCall(ctx context.Context, idx int, prompt string, call func() (string, error)) (string, error) {
	r.mu.Lock()
	name := r.profiles[idx].Name
	r.mu.Unlock()
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.Profile = name
	}
	r.takeRateSlot(idx)
	r.takeTokenSlot(idx, estimateTokens(prompt))
	start := time.Now()
	text, err := call()
	elapsed := time.Since(start)
	r.record(idx, elapsed)
	r.spendTime(idx, elapsed)
	return text, err
}

// Explain implements Explainer. It tries every eligible profile with no
// minimum tier, in the usual order, skipping profiles that do not support
// Explain.
func (r *Router) Explain(ctx context.Context, prompt string) (string, error) {
	return r.firstNote(ctx, prompt, r.explainCall)
}

// Answer implements Answerer like Explain: every eligible profile in the
// usual order, skipping profiles that cannot answer.
func (r *Router) Answer(ctx context.Context, task, system, prompt string, maxTokens int) (string, error) {
	return r.firstNote(ctx, system+prompt, func(ctx context.Context, idx int, _ string) (string, error) {
		answerer, ok := r.chooser(idx).(Answerer)
		if !ok {
			return "", errors.New("router: profile does not support answers")
		}
		return r.noteCall(ctx, idx, system+prompt, func() (string, error) { return answerer.Answer(ctx, task, system, prompt, maxTokens) })
	})
}

// firstNote returns the first answer of call over the eligible profiles.
func (r *Router) firstNote(ctx context.Context, prompt string, call func(context.Context, int, string) (string, error)) (string, error) {
	candidates := r.eligible(0, estimateTokens(prompt))
	if len(candidates) == 0 {
		return "", r.noneAvailable(0, estimateTokens(prompt))
	}
	var lastErr error
	for _, idx := range candidates {
		text, err := call(ctx, idx, prompt)
		if err != nil {
			lastErr = err
			continue
		}
		return text, nil
	}
	return "", lastErr
}
