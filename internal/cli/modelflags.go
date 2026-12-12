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
// router (FALTA.md P0 "Router para múltiplos modelos locais"): the
// original --model-endpoint/--model stay the one required, tier-0
// profile; any --model-profile entries are additional profiles a
// local.Router selects between by case complexity, availability and
// observed latency. Configuring none keeps investigate/serve advisor-
// free exactly as before; configuring exactly one keeps today's single
// Guarded-wrapped Advisor with no Router involved at all; the Router
// only exists once a second profile is actually configured.
type modelFlags struct {
	endpoint, model                       string
	profiles                              []string
	escalate                              bool
	cacheTTL, circuitCooldown             time.Duration
	maxConsecutiveFailures, maxConcurrent int
	allowNonLoopback                      bool
	allowedHosts                          []string
	tlsTrustFile                          string
}

// register adds every model-related flag to cmd's own flag set.
// endpointHelp/modelHelp let each command phrase the primary two flags
// in its own words (investigate vs. serve already did, before this
// refactor) while every other flag's wording is shared verbatim.
func (m *modelFlags) register(cmd *cobra.Command, endpointHelp, modelHelp string) {
	cmd.Flags().StringVar(&m.endpoint, "model-endpoint", "", endpointHelp)
	cmd.Flags().StringVar(&m.model, "model", "", modelHelp)
	cmd.Flags().StringArrayVar(&m.profiles, "model-profile", nil, `Repeatable: an additional local model Router.Choose can pick instead of --model-endpoint/--model, as "name=...,endpoint=...,model=...,tier=N" (name optional). Configuring at least one turns on the Router: it picks the smallest-tier available profile that can handle the case (plain A/B needs tier 0; a 3-way or 4-way choice needs tier 1 or 2), breaking ties by lowest observed latency -- see --model-escalate for optionally retrying a bigger profile on ABSTAIN`)
	cmd.Flags().BoolVar(&m.escalate, "model-escalate", false, "With --model-profile configured, retry a genuine ABSTAIN from the chosen profile against one strictly more capable available profile before giving up -- optional, and never fabricates a decision: a second ABSTAIN or failure still reports the original ABSTAIN")
	cmd.Flags().DurationVar(&m.cacheTTL, "model-cache-ttl", 0, "Cache each configured profile's own A/B/ABSTAIN answer for this long per (model, exact prompt text, label set); 0 disables caching")
	cmd.Flags().IntVar(&m.maxConsecutiveFailures, "model-max-consecutive-failures", 0, "Open a circuit breaker for a profile (stop calling it, and let the Router skip it as unavailable) after this many consecutive failures; 0 disables the breaker")
	cmd.Flags().DurationVar(&m.circuitCooldown, "model-circuit-cooldown", 30*time.Second, "How long a profile's circuit breaker stays open before allowing another real call through")
	cmd.Flags().IntVar(&m.maxConcurrent, "model-max-concurrent", 0, "Reject (not queue) a call to any one profile past this many concurrent in-flight calls to it; 0 leaves concurrency unbounded")
	cmd.Flags().BoolVar(&m.allowNonLoopback, "model-allow-nonloopback", false, "Allow any configured model endpoint to be an on-premises HTTPS origin instead of a literal loopback one -- requires --model-allowed-host naming it explicitly; an operator-time choice, never satisfied by any endpoint a caller supplies")
	cmd.Flags().StringArrayVar(&m.allowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port a configured model endpoint is permitted to be when --model-allow-nonloopback is set; no wildcards")
	cmd.Flags().StringVar(&m.tlsTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for a non-loopback model endpoint instead of the OS trust store; requires --model-allow-nonloopback")
}

// parseProfile parses one --model-profile value. name defaults to
// "profile-N" (N is the profile's position among --model-profile
// values, 1-based) when omitted.
func parseProfile(raw string, n int) (name, endpoint, model string, tier int, err error) {
	name = fmt.Sprintf("profile-%d", n)
	for _, part := range strings.Split(raw, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return "", "", "", 0, fmt.Errorf("--model-profile %q: expected key=value, got %q", raw, part)
		}
		key, value := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
		switch key {
		case "name":
			name = value
		case "endpoint":
			endpoint = value
		case "model":
			model = value
		case "tier":
			tier, err = strconv.Atoi(value)
			if err != nil {
				return "", "", "", 0, fmt.Errorf("--model-profile %q: tier must be an integer: %w", raw, err)
			}
		default:
			return "", "", "", 0, fmt.Errorf("--model-profile %q: unknown key %q", raw, key)
		}
	}
	if endpoint == "" || model == "" {
		return "", "", "", 0, fmt.Errorf("--model-profile %q: requires both endpoint and model", raw)
	}
	return name, endpoint, model, tier, nil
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
		profiles = append(profiles, local.Profile{Name: "primary", Tier: 0, Chooser: guard(m.endpoint, m.model)})
	}
	for i, raw := range m.profiles {
		name, endpoint, model, tier, err := parseProfile(raw, i+1)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, local.Profile{Name: name, Tier: tier, Chooser: guard(endpoint, model)})
	}
	if len(profiles) == 1 {
		return profiles[0].Chooser, nil
	}
	return local.NewRouter(profiles, m.escalate), nil
}
