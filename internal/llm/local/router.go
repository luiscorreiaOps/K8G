package local

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// availabler is implemented by *Guarded (its circuit breaker state) --
// checked by type assertion rather than added to the Chooser interface
// itself, so a bare Advisor or a test fake with no notion of
// availability is simply always treated as available, with zero change
// required to either of those.
type availabler interface{ Available() bool }

func available(c Chooser) bool {
	if a, ok := c.(availabler); ok {
		return a.Available()
	}
	return true
}

// Available reports whether Choose would attempt a real call right now
// (the circuit breaker is not open) -- used by Router to skip a
// currently-unavailable profile without having to call it just to learn
// that, and exported so a caller outside this package (e.g. an
// operator-facing health/status command) can ask the same question.
func (g *Guarded) Available() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxConsecutiveFailures <= 0 || !time.Now().Before(g.circuitOpenUntil)
}

// Profile is one configured local model the Router can send a Choose
// call to. Tier is the model's own capability tier: 0 is the smallest/
// fastest configured model, and every candidate step count beyond a
// plain A/B choice (3-way, 4-way) raises the tier a request requires by
// one -- so a profile is only ever offered a request at least that
// demanding (Tier >= required), never asked to arbitrate more
// candidates than its own configured capability.
type Profile struct {
	Name    string
	Chooser Chooser
	Tier    int

	// RateLimit caps how many calls this profile may receive within
	// RateWindow; 0 (the default) leaves it unlimited. Exceeding it
	// makes the profile temporarily ineligible, exactly like an open
	// circuit breaker, rather than blocking or queuing the caller.
	RateLimit  int
	RateWindow time.Duration

	// TokenLimit caps the estimated number of prompt tokens (see
	// estimateTokens: len(prompt)/4, a deterministic, documented
	// approximation -- no real tokenizer is loaded locally, and a local
	// server's own reported usage, when any, is never assumed present
	// across every backend) this profile may be asked to spend within
	// TokenWindow; 0 (the default) leaves it unlimited. Exceeding it
	// makes the profile temporarily ineligible, exactly like RateLimit,
	// rather than blocking, queuing, or truncating the caller's prompt.
	TokenLimit  int
	TokenWindow time.Duration

	// TimeLimit caps the cumulative wall-clock time this profile may
	// spend inside real Choose calls within TimeWindow; 0 (the default)
	// leaves it unlimited. This is independent of any single call's own
	// fixed timeout (e.g. Advisor.Timeout) -- it is a shared budget
	// across however many calls land on this profile, not a per-call
	// deadline. Exceeding it makes the profile temporarily ineligible,
	// exactly like RateLimit/TokenLimit, rather than cancelling an
	// in-flight call.
	TimeLimit  time.Duration
	TimeWindow time.Duration
}

// estimateTokens is this package's one, consistently-applied, explicitly
// approximate token count for a prompt: no real tokenizer is loaded
// locally (a local server's own reported usage varies by backend and
// Chooser is too narrow an interface to carry it without reshaping every
// existing caller), so a plain chars/4 estimate stands in, the same
// category of deterministic resource accounting this project already
// applies to byte-bounded request/response budgets elsewhere (e.g.
// Advisor.Choose's own 4096-char prompt cap) rather than a causal claim
// about the model itself.
func estimateTokens(prompt string) int {
	return len(prompt)/4 + 1
}

// Router is itself a Chooser -- a drop-in replacement anywhere a plain
// Advisor/Guarded is used today -- that picks which of several
// configured local model Profiles answers a given Choose call, by case
// complexity (len(labels)-2, see Profile.Tier), availability (the
// circuit breaker each Profile's own Guarded already tracks) and
// observed latency (an exponential moving average per profile, the
// tie-breaker among multiple equally-eligible available profiles).
// With Escalate enabled, a genuine ABSTAIN from the smallest eligible
// profile gets one retry against a strictly more capable available
// profile -- optional, and never fabricates a decision: if that retry
// also abstains or fails, the original ABSTAIN is returned unchanged,
// so disabling Escalate (or configuring only one Profile) preserves
// exactly today's ABSTAIN/fallback behavior.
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

// NewRouter builds a Router over profiles (order does not matter --
// selection is always by tier/availability/latency, never configuration
// order). escalate enables the optional small-to-large retry on ABSTAIN
// described above.
func NewRouter(profiles []Profile, escalate bool) *Router {
	cp := make([]Profile, len(profiles))
	copy(cp, profiles)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Tier < cp[j].Tier })
	return &Router{profiles: cp, latency: make([]time.Duration, len(cp)), escalate: escalate, rateStart: make([]time.Time, len(cp)), rateCount: make([]int, len(cp)), tokenStart: make([]time.Time, len(cp)), tokenCount: make([]int, len(cp)), timeStart: make([]time.Time, len(cp)), timeSpent: make([]time.Duration, len(cp))}
}

// Profiles returns a copy of the Router's own configured profiles,
// sorted smallest-tier-first (as NewRouter leaves them) -- for
// introspection (e.g. an operator-facing status command) and tests,
// never consulted by Choose itself.
func (r *Router) Profiles() []Profile {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]Profile, len(r.profiles))
	copy(cp, r.profiles)
	return cp
}

// withinRateLimit reports whether idx has not yet exceeded its own
// Profile.RateLimit for the current RateWindow. It never advances the
// window itself -- only takeRateSlot (called once a call is actually
// attempted) does that -- so a repeated eligibility check never
// consumes capacity on its own. Callers must already hold r.mu (it is
// only ever called from inside eligible, which does).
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

// withinTokenBudget reports whether idx has room for one more call
// estimated to cost tokens more within its own TokenWindow, mirroring
// withinRateLimit exactly (same "check never advances the window itself"
// rule -- only takeTokenSlot does, once a call is actually attempted).
// Callers must already hold r.mu.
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

// withinTimeBudget reports whether idx has not yet exceeded its own
// Profile.TimeLimit of cumulative call duration for the current
// TimeWindow. Mirrors withinRateLimit/withinTokenBudget exactly: this
// check never advances the window itself (only spendTime, called once a
// call actually completes, does that). Callers must already hold r.mu.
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

// spendTime records that idx's most recent call actually took d, against
// its own TimeWindow -- called once per completed call (success or
// failure alike both spent real wall-clock time), unlike the prospective,
// estimated accounting withinTokenBudget/takeTokenSlot do before a call
// even starts.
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

// eligible returns the indices of every available profile whose Tier is
// at least minTier and that has room for one more call estimated to cost
// tokens (see estimateTokens) within its own rate/token/time budgets,
// ordered smallest-tier-first (never reach for the biggest configured
// model just because it is capable of everything) and, within a tier,
// lowest-observed-latency-first.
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

func (r *Router) record(idx int, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.latency[idx] == 0 {
		r.latency[idx] = d
		return
	}
	// A plain exponential moving average: recent calls matter more than
	// an endpoint's first (often cold-start-skewed) response, but one
	// slow or fast outlier never swings the estimate on its own.
	r.latency[idx] = r.latency[idx] + (d-r.latency[idx])/3
}

func (r *Router) call(ctx context.Context, idx int, prompt string, labels []string) (string, error) {
	r.mu.Lock()
	chooser := r.profiles[idx].Chooser
	r.mu.Unlock()
	r.takeRateSlot(idx)
	r.takeTokenSlot(idx, estimateTokens(prompt))
	start := time.Now()
	choice, err := chooser.Choose(ctx, prompt, labels)
	elapsed := time.Since(start)
	r.record(idx, elapsed)
	r.spendTime(idx, elapsed)
	return choice, err
}

// HealthCheck actively pings every configured profile with one real,
// trivial Choose call -- unlike eligible, it never consults or affects
// availability, rate limits or latency tracking; it exists purely for
// an operator to learn which profiles are currently reachable (e.g.
// `k8g models test --model-profile ...`) independent of whether a real
// investigation has tripped any profile's circuit breaker yet.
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

// Choose implements Chooser. required is derived purely from how many
// candidates the caller is actually choosing among (see Profile.Tier),
// never from anything about prompt content.
func (r *Router) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	required := len(labels) - 2
	if required < 0 {
		required = 0
	}
	tokens := estimateTokens(prompt)
	candidates := r.eligible(required, tokens)
	if len(candidates) == 0 {
		return "", errors.New("router: no configured model profile is available for this request")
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

// escalateOnce gives one strictly-more-capable, available profile a
// chance to produce a decisive answer after a smaller one genuinely
// abstained.
func (r *Router) escalateOnce(ctx context.Context, fromTier int, prompt string, labels []string) (string, bool) {
	for _, idx := range r.eligible(fromTier+1, estimateTokens(prompt)) {
		choice, err := r.call(ctx, idx, prompt, labels)
		if err == nil && choice != "ABSTAIN" {
			return choice, true
		}
	}
	return "", false
}

// explainCall mirrors call exactly (rate/token/time accounting, observed-
// latency recording) for Explain instead of Choose: there is no tier/
// labels concept for a free-text explanation request, so unlike call it
// also resolves whether the profile actually supports Explain at all.
func (r *Router) explainCall(ctx context.Context, idx int, prompt string) (string, error) {
	r.mu.Lock()
	chooser := r.profiles[idx].Chooser
	r.mu.Unlock()
	explainer, ok := chooser.(Explainer)
	if !ok {
		return "", errors.New("router: profile does not support explanations")
	}
	r.takeRateSlot(idx)
	r.takeTokenSlot(idx, estimateTokens(prompt))
	start := time.Now()
	text, err := explainer.Explain(ctx, prompt)
	elapsed := time.Since(start)
	r.record(idx, elapsed)
	r.spendTime(idx, elapsed)
	return text, err
}

// Explain implements Explainer: tries every available, budget-eligible
// profile (no minimum tier -- there is no multi-candidate complexity to
// size for, unlike Choose), in the Router's usual
// smallest-tier/lowest-latency order, skipping (not failing outright) any
// profile whose own Chooser does not also implement Explainer.
func (r *Router) Explain(ctx context.Context, prompt string) (string, error) {
	candidates := r.eligible(0, estimateTokens(prompt))
	if len(candidates) == 0 {
		return "", errors.New("router: no configured model profile is available for this request")
	}
	var lastErr error
	for _, idx := range candidates {
		text, err := r.explainCall(ctx, idx, prompt)
		if err != nil {
			lastErr = err
			continue
		}
		return text, nil
	}
	return "", lastErr
}
