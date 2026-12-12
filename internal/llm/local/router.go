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
	mu       sync.Mutex
	profiles []Profile
	latency  []time.Duration
	escalate bool
}

// NewRouter builds a Router over profiles (order does not matter --
// selection is always by tier/availability/latency, never configuration
// order). escalate enables the optional small-to-large retry on ABSTAIN
// described above.
func NewRouter(profiles []Profile, escalate bool) *Router {
	cp := make([]Profile, len(profiles))
	copy(cp, profiles)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Tier < cp[j].Tier })
	return &Router{profiles: cp, latency: make([]time.Duration, len(cp)), escalate: escalate}
}

// eligible returns the indices of every available profile whose Tier is
// at least minTier, ordered smallest-tier-first (never reach for the
// biggest configured model just because it is capable of everything)
// and, within a tier, lowest-observed-latency-first.
func (r *Router) eligible(minTier int) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var idxs []int
	for i, p := range r.profiles {
		if p.Tier >= minTier && available(p.Chooser) {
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
	start := time.Now()
	r.mu.Lock()
	chooser := r.profiles[idx].Chooser
	r.mu.Unlock()
	choice, err := chooser.Choose(ctx, prompt, labels)
	r.record(idx, time.Since(start))
	return choice, err
}

// Choose implements Chooser. required is derived purely from how many
// candidates the caller is actually choosing among (see Profile.Tier),
// never from anything about prompt content.
func (r *Router) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	required := len(labels) - 2
	if required < 0 {
		required = 0
	}
	candidates := r.eligible(required)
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
	for _, idx := range r.eligible(fromTier + 1) {
		choice, err := r.call(ctx, idx, prompt, labels)
		if err == nil && choice != "ABSTAIN" {
			return choice, true
		}
	}
	return "", false
}
