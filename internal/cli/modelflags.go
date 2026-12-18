package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/spf13/cobra"
)

// modelFlags is the one place 'investigate' (root.go) and 'serve'
// (serve.go) each register the full set of local-model flags and build
// the resulting Advisor from them -- previously duplicated between the
// two call sites, and now also the home of the optional multi-profile
// router across local models: the original --model-endpoint/--model
// stay the one required, tier-0
// profile; any --model-profile entries are additional profiles a
// local.Router selects between by case complexity, availability and
// observed latency. Configuring none keeps investigate/serve advisor-
// free exactly as before; configuring exactly one with no rate/token/
// time budget keeps today's single Guarded-wrapped Advisor with no
// Router involved at all -- the Router exists once a second profile is
// configured, or the lone profile itself carries a real --model-rate-
// limit/--model-token-limit/--model-time-limit (see build, which is the
// only place those are enforced).
type modelFlags struct {
	endpoint, model                       string
	profiles                              []string
	escalate                              bool
	cacheTTL, circuitCooldown             time.Duration
	maxConsecutiveFailures, maxConcurrent int
	allowNonLoopback                      bool
	allowedHosts                          []string
	tlsTrustFile                          string
	rateLimit                             int
	rateWindow                            time.Duration
	tokenLimit                            int
	tokenWindow                           time.Duration
	timeLimit                             time.Duration
	timeWindow                            time.Duration
}

// register adds every model-related flag to cmd's own flag set.
// endpointHelp/modelHelp let each command phrase the primary two flags
// in its own words (investigate vs. serve already did, before this
// refactor) while every other flag's wording is shared verbatim.
func (m *modelFlags) register(cmd *cobra.Command, endpointHelp, modelHelp string) {
	cmd.Flags().StringVar(&m.endpoint, "model-endpoint", "", endpointHelp)
	cmd.Flags().StringVar(&m.model, "model", "", modelHelp)
	cmd.Flags().StringArrayVar(&m.profiles, "model-profile", nil, `Repeatable: an additional local model Router.Choose can pick instead of --model-endpoint/--model, as "name=...,endpoint=...,model=...,tier=N,rate=N,ratewindow=1m,tokenlimit=N,tokenwindow=1m,timelimit=5m,timewindow=1h" (name, rate/ratewindow, tokenlimit/tokenwindow and timelimit/timewindow all optional; they are this profile's own call-rate, estimated-token and cumulative-call-duration caps, independent of --model-rate-limit/--model-rate-window/--model-token-limit/--model-token-window/--model-time-limit/--model-time-window which apply only to the primary profile). Configuring at least one turns on the Router: it picks the smallest-tier available profile that can handle the case (plain A/B needs tier 0; a 3-way or 4-way choice needs tier 1 or 2), breaking ties by lowest observed latency -- see --model-escalate for optionally retrying a bigger profile on ABSTAIN`)
	cmd.Flags().BoolVar(&m.escalate, "model-escalate", false, "With --model-profile configured, retry a genuine ABSTAIN from the chosen profile against one strictly more capable available profile before giving up -- optional, and never fabricates a decision: a second ABSTAIN or failure still reports the original ABSTAIN")
	cmd.Flags().DurationVar(&m.cacheTTL, "model-cache-ttl", 0, "Cache each configured profile's own A/B/ABSTAIN answer for this long per (model, exact prompt text, label set); 0 disables caching")
	cmd.Flags().IntVar(&m.maxConsecutiveFailures, "model-max-consecutive-failures", 0, "Open a circuit breaker for a profile (stop calling it, and let the Router skip it as unavailable) after this many consecutive failures; 0 disables the breaker")
	cmd.Flags().DurationVar(&m.circuitCooldown, "model-circuit-cooldown", 30*time.Second, "How long a profile's circuit breaker stays open before allowing another real call through")
	cmd.Flags().IntVar(&m.maxConcurrent, "model-max-concurrent", 0, "Reject (not queue) a call to any one profile past this many concurrent in-flight calls to it; 0 leaves concurrency unbounded")
	cmd.Flags().BoolVar(&m.allowNonLoopback, "model-allow-nonloopback", false, "Allow any configured model endpoint to be an on-premises HTTPS origin instead of a literal loopback one -- requires --model-allowed-host naming it explicitly; an operator-time choice, never satisfied by any endpoint a caller supplies")
	cmd.Flags().StringArrayVar(&m.allowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port a configured model endpoint is permitted to be when --model-allow-nonloopback is set; no wildcards")
	cmd.Flags().StringVar(&m.tlsTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for a non-loopback model endpoint instead of the OS trust store; requires --model-allow-nonloopback")
	cmd.Flags().IntVar(&m.rateLimit, "model-rate-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this many calls per --model-rate-window; 0 disables rate limiting. A --model-profile entry sets its own independently via its own \"rate=N,ratewindow=1m\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like an open circuit breaker, rather than blocking or queuing the caller")
	cmd.Flags().DurationVar(&m.rateWindow, "model-rate-window", time.Minute, "Window --model-rate-limit counts calls over")
	cmd.Flags().IntVar(&m.tokenLimit, "model-token-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this many estimated prompt tokens (len(prompt)/4 -- no local tokenizer is loaded) per --model-token-window; 0 disables the token budget. A --model-profile entry sets its own independently via its own \"tokenlimit=N,tokenwindow=1m\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like --model-rate-limit")
	cmd.Flags().DurationVar(&m.tokenWindow, "model-token-window", time.Minute, "Window --model-token-limit counts estimated tokens over")
	cmd.Flags().DurationVar(&m.timeLimit, "model-time-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this much cumulative wall-clock time spent inside real calls per --model-time-window; 0 disables the time budget. This is a shared budget across however many calls land on the profile, independent of any single call's own fixed timeout. A --model-profile entry sets its own independently via its own \"timelimit=5m,timewindow=1h\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like --model-rate-limit/--model-token-limit")
	cmd.Flags().DurationVar(&m.timeWindow, "model-time-window", time.Hour, "Window --model-time-limit counts cumulative call duration over")
}

// Model returns the primary --model value, for CLI code that wants to
// label AI-generated output (e.g. Finding.AIExplanation.Model) with which
// model produced it; empty when only --model-profile entries were
// configured (a request may then be served by any of several different
// models, so no single name is accurate).
func (m *modelFlags) Model() string { return m.model }

// parsedProfile is one --model-profile value's parsed fields. name
// defaults to "profile-N" (N is the profile's position among
// --model-profile values, 1-based) when omitted; rate/rateWindow
// default to unlimited (0, 0) unless both the "rate" and "ratewindow"
// keys are present -- a profile's own rate limit is always independent
// of --model-rate-limit/--model-rate-window, which only ever apply to
// the primary --model-endpoint/--model profile.
type parsedProfile struct {
	name, endpoint, model string
	tier, rate            int
	rateWindow            time.Duration
	tokenLimit            int
	tokenWindow           time.Duration
	timeLimit             time.Duration
	timeWindow            time.Duration
}

func parseProfile(raw string, n int) (parsedProfile, error) {
	p := parsedProfile{name: fmt.Sprintf("profile-%d", n)}
	var err error
	for _, part := range strings.Split(raw, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return parsedProfile{}, fmt.Errorf("--model-profile %q: expected key=value, got %q", raw, part)
		}
		key, value := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
		switch key {
		case "name":
			p.name = value
		case "endpoint":
			p.endpoint = value
		case "model":
			p.model = value
		case "tier":
			p.tier, err = strconv.Atoi(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: tier must be an integer: %w", raw, err)
			}
		case "rate":
			p.rate, err = strconv.Atoi(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: rate must be an integer: %w", raw, err)
			}
		case "ratewindow":
			p.rateWindow, err = time.ParseDuration(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: ratewindow must be a duration (e.g. 1m): %w", raw, err)
			}
		case "tokenlimit":
			p.tokenLimit, err = strconv.Atoi(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: tokenlimit must be an integer: %w", raw, err)
			}
		case "tokenwindow":
			p.tokenWindow, err = time.ParseDuration(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: tokenwindow must be a duration (e.g. 1m): %w", raw, err)
			}
		case "timelimit":
			p.timeLimit, err = time.ParseDuration(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: timelimit must be a duration (e.g. 5m): %w", raw, err)
			}
		case "timewindow":
			p.timeWindow, err = time.ParseDuration(value)
			if err != nil {
				return parsedProfile{}, fmt.Errorf("--model-profile %q: timewindow must be a duration (e.g. 1h): %w", raw, err)
			}
		default:
			return parsedProfile{}, fmt.Errorf("--model-profile %q: unknown key %q", raw, key)
		}
	}
	if p.endpoint == "" || p.model == "" {
		return parsedProfile{}, fmt.Errorf("--model-profile %q: requires both endpoint and model", raw)
	}
	return p, nil
}

// build returns nil (no error) when no model endpoint/profile was
// configured at all -- the caller keeps running with no advisor, same
// as today. It returns an error only for a genuinely invalid
// configuration (a lone --model without --model-endpoint or vice versa,
// or a malformed --model-profile), never for an endpoint simply being
// unreachable right now -- that is Choose's own, per-call concern.
func (m *modelFlags) build() (planner.Advisor, error) {
	if m.endpoint == "" && m.model == "" && len(m.profiles) == 0 {
		return nil, nil
	}
	if (m.endpoint == "") != (m.model == "") {
		return nil, errors.New("requires both --model-endpoint and --model, or neither")
	}
	guard := func(endpoint, model string) local.Chooser {
		return local.NewGuarded(local.Advisor{Endpoint: endpoint, Model: model, Timeout: 15 * time.Second, AllowNonLoopback: m.allowNonLoopback, AllowedHosts: m.allowedHosts, TLSTrustFile: m.tlsTrustFile}, model, m.cacheTTL, m.maxConsecutiveFailures, m.circuitCooldown, m.maxConcurrent)
	}
	var profiles []local.Profile
	if m.endpoint != "" {
		profiles = append(profiles, local.Profile{Name: "primary", Tier: 0, Chooser: guard(m.endpoint, m.model), RateLimit: m.rateLimit, RateWindow: m.rateWindow, TokenLimit: m.tokenLimit, TokenWindow: m.tokenWindow, TimeLimit: m.timeLimit, TimeWindow: m.timeWindow})
	}
	for i, raw := range m.profiles {
		p, err := parseProfile(raw, i+1)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, local.Profile{Name: p.name, Tier: p.tier, Chooser: guard(p.endpoint, p.model), RateLimit: p.rate, RateWindow: p.rateWindow, TokenLimit: p.tokenLimit, TokenWindow: p.tokenWindow, TimeLimit: p.timeLimit, TimeWindow: p.timeWindow})
	}
	// A lone profile with no rate/token/time budget configured skips the
	// Router entirely -- today's single-Guarded-Chooser behavior,
	// verbatim. The moment that one profile carries a real budget, it
	// MUST go through the Router: Router is the only place RateLimit/
	// TokenLimit/TimeLimit are ever enforced, so returning the bare
	// Chooser here would silently make --model-rate-limit/--model-token-
	// limit/--model-time-limit do nothing at all whenever no --model-
	// profile was also configured.
	if len(profiles) == 1 && profiles[0].RateLimit <= 0 && profiles[0].TokenLimit <= 0 && profiles[0].TimeLimit <= 0 {
		return profiles[0].Chooser, nil
	}
	return local.NewRouter(profiles, m.escalate), nil
}
