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

// modelFlags registers the local-model flags shared by investigate and
// serve and builds the resulting Advisor. --model-endpoint/--model form
// the tier-0 profile; each --model-profile adds a profile that a
// local.Router selects by case complexity, availability and latency.
type modelFlags struct {
	conn                                  connFlags
	setup                                 *modelSetup
	cmd                                   *cobra.Command
	resolvedModel                         string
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
	timeout                               time.Duration
	// maxBuiltTimeout is the longest per-request timeout of the profiles
	// build returned, for investigate's check against --timeout.
	maxBuiltTimeout time.Duration
}

// register adds every model flag to cmd. endpointHelp and modelHelp phrase
// the two primary flags per command; the other descriptions are shared.
func (m *modelFlags) register(cmd *cobra.Command, endpointHelp, modelHelp string) {
	m.registerConnection(cmd, endpointHelp, modelHelp)
	cmd.Flags().StringArrayVar(&m.profiles, "model-profile", nil, `Repeatable: an additional local model Router.Choose can pick instead of --model-endpoint/--model, as "name=...,endpoint=...,model=...,tier=N,rate=N,ratewindow=1m,tokenlimit=N,tokenwindow=1m,timelimit=5m,timewindow=1h" (name, rate/ratewindow, tokenlimit/tokenwindow and timelimit/timewindow all optional; they are this profile's own call-rate, estimated-token and cumulative-call-duration caps, independent of --model-rate-limit/--model-rate-window/--model-token-limit/--model-token-window/--model-time-limit/--model-time-window which apply only to the primary profile). Configuring at least one turns on the Router: it picks the smallest-tier available profile that can handle the case (plain A/B needs tier 0; a 3-way or 4-way choice needs tier 1 or 2), breaking ties by lowest observed latency -- see --model-escalate for optionally retrying a bigger profile on ABSTAIN`)
	cmd.Flags().BoolVar(&m.escalate, "model-escalate", false, "With --model-profile configured, retry a genuine ABSTAIN from the chosen profile against one strictly more capable available profile before giving up -- optional, and never fabricates a decision: a second ABSTAIN or failure still reports the original ABSTAIN")
	cmd.Flags().DurationVar(&m.cacheTTL, "model-cache-ttl", 0, "Cache each configured profile's own A/B/ABSTAIN answer for this long per (model, exact prompt text, label set); 0 disables caching")
	cmd.Flags().IntVar(&m.maxConsecutiveFailures, "model-max-consecutive-failures", 0, "Open a circuit breaker for a profile (stop calling it, and let the Router skip it as unavailable) after this many consecutive failures; 0 disables the breaker")
	cmd.Flags().DurationVar(&m.circuitCooldown, "model-circuit-cooldown", 30*time.Second, "How long a profile's circuit breaker stays open before allowing another real call through")
	cmd.Flags().IntVar(&m.maxConcurrent, "model-max-concurrent", 0, "Reject (not queue) a call to any one profile past this many concurrent in-flight calls to it; 0 leaves concurrency unbounded")
	cmd.Flags().IntVar(&m.rateLimit, "model-rate-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this many calls per --model-rate-window; 0 disables rate limiting. A --model-profile entry sets its own independently via its own \"rate=N,ratewindow=1m\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like an open circuit breaker, rather than blocking or queuing the caller")
	cmd.Flags().DurationVar(&m.rateWindow, "model-rate-window", time.Minute, "Window --model-rate-limit counts calls over")
	cmd.Flags().IntVar(&m.tokenLimit, "model-token-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this many estimated prompt tokens (len(prompt)/4 -- no local tokenizer is loaded) per --model-token-window; 0 disables the token budget. A --model-profile entry sets its own independently via its own \"tokenlimit=N,tokenwindow=1m\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like --model-rate-limit")
	cmd.Flags().DurationVar(&m.tokenWindow, "model-token-window", time.Minute, "Window --model-token-limit counts estimated tokens over")
	cmd.Flags().DurationVar(&m.timeLimit, "model-time-limit", 0, "Cap --model-endpoint/--model (the primary profile) to this much cumulative wall-clock time spent inside real calls per --model-time-window; 0 disables the time budget. This is a shared budget across however many calls land on the profile, independent of any single call's own fixed timeout. A --model-profile entry sets its own independently via its own \"timelimit=5m,timewindow=1h\" keys. Exceeding it makes the Router skip that profile for the rest of the window, exactly like --model-rate-limit/--model-token-limit")
	cmd.Flags().DurationVar(&m.timeWindow, "model-time-window", time.Hour, "Window --model-time-limit counts cumulative call duration over")
	cmd.Flags().DurationVar(&m.timeout, "model-timeout", local.DefaultRequestTimeout, "Timeout of one model request (1s to 2m). A local server loads a model on its first request, which can take longer than the default for 7B+ models; a timed-out call falls back to the runbook order. With --model-config, a profile's own timeout applies unless this flag is set")
}

// registerConnection adds the flags that name one model connection: the
// shared profile and egress flags, the provider flags, endpoint, model and
// the on-premises options.
func (m *modelFlags) registerConnection(cmd *cobra.Command, endpointHelp, modelHelp string) {
	m.cmd = cmd
	if m.setup == nil {
		m.setup = &modelSetup{}
	}
	m.setup.register(cmd)
	m.conn.register(cmd, "model", true)
	cmd.Flags().StringVar(&m.endpoint, "model-endpoint", "", endpointHelp)
	cmd.Flags().StringVar(&m.model, "model", "", modelHelp)
	cmd.Flags().BoolVar(&m.allowNonLoopback, "model-allow-nonloopback", false, "Allow any configured model endpoint to be an on-premises HTTPS origin instead of a literal loopback one -- requires --model-allowed-host naming it explicitly; an operator-time choice, never satisfied by any endpoint a caller supplies. Its requests still pass the egress guard (pseudonymization, DLP, egress policy, dry run, audit). Hosted providers need --model-allow-external instead")
	cmd.Flags().StringArrayVar(&m.allowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port a configured model endpoint is permitted to be when --model-allow-nonloopback or --model-allow-external is set; no wildcards (provider presets add their own host)")
	cmd.Flags().StringVar(&m.tlsTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for a non-loopback model endpoint instead of the OS trust store")
}

// testTargets returns one unguarded profile per configured connection for
// 'models test', and whether it is the single-connection case.
func (m *modelFlags) testTargets(timeout time.Duration, timeoutFlag string) ([]local.Profile, bool, error) {
	policy, err := m.setup.egressPolicy()
	if err != nil {
		return nil, false, err
	}
	var out []local.Profile
	add := func(name string, spec connectionSpec, model string, t time.Duration, setting string) error {
		conn, err := resolveConnection(spec, "model", policy)
		if err != nil {
			return err
		}
		g, err := m.setup.guardFor(conn)
		if err != nil {
			return err
		}
		a := conn.advisor(model, t, g)
		a.TimeoutSetting = setting
		if err := a.Validate(); err != nil && conn.allowExternal {
			return err
		}
		out = append(out, local.Profile{Name: name, Chooser: a})
		return nil
	}
	if m.setup.configFile != "" {
		if m.endpoint != "" || m.model != "" || len(m.profiles) > 0 || m.conn.set() {
			return nil, false, errors.New("--model-config cannot be combined with --model-endpoint, --model, --model-profile or --model-provider flags")
		}
		selected, err := m.setup.selected()
		if err != nil {
			return nil, false, err
		}
		for _, p := range selected {
			if p.Model == "" {
				continue
			}
			t, setting := profileTimeout(p, timeout, timeoutFlag, m.changed(strings.TrimPrefix(timeoutFlag, "--")))
			if err := add(p.Name, p.connectionSpec, p.Model, t, setting); err != nil {
				return nil, false, fmt.Errorf("model profile %s: %w", p.Name, err)
			}
		}
		if len(out) == 0 {
			return nil, false, errors.New("the selected model profiles have no chat model")
		}
		return out, len(out) == 1 && len(m.setup.profileNames) <= 1, nil
	}
	if (m.endpoint != "" || m.conn.provider != "") != (m.model != "") || (m.endpoint == "" && m.conn.provider == "" && m.model != "") {
		return nil, false, errors.New("requires both --model-endpoint (or --model-provider) and --model, or neither")
	}
	if m.model != "" {
		if err := add("primary", m.conn.spec(m.endpoint, m.allowNonLoopback, m.allowedHosts, m.tlsTrustFile), m.model, timeout, timeoutFlag); err != nil {
			return nil, false, err
		}
	}
	for i, raw := range m.profiles {
		p, err := parseProfile(raw, i+1)
		if err != nil {
			return nil, false, err
		}
		if err := add(p.name, connectionSpec{Endpoint: p.endpoint, AllowNonLoopback: m.allowNonLoopback, AllowedHosts: m.allowedHosts, TLSTrustFile: m.tlsTrustFile}, p.model, timeout, timeoutFlag); err != nil {
			return nil, false, err
		}
	}
	return out, len(m.profiles) == 0, nil
}

// Model returns the primary --model value, used to label AI output (e.g.
// Finding.AIExplanation.Model). It is empty when only --model-profile
// entries are configured, since any of several models may answer.
func (m *modelFlags) Model() string {
	if m.resolvedModel != "" {
		return m.resolvedModel
	}
	return m.model
}

// configured reports whether any model source is set, before validation.
func (m *modelFlags) configured() bool {
	return m.endpoint != "" || m.model != "" || len(m.profiles) > 0 || m.conn.provider != "" || (m.setup != nil && m.setup.configFile != "")
}

// parsedProfile holds one parsed --model-profile value. name defaults to
// "profile-N" (1-based position). The rate limit applies only when both
// "rate" and "ratewindow" are set, and is independent of
// --model-rate-limit/--model-rate-window, which apply to the primary
// profile only.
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

// changed reports whether the named flag was set explicitly.
func (m *modelFlags) changed(name string) bool {
	return m.cmd != nil && m.cmd.Flags().Changed(name)
}

// build returns a nil Advisor and no error when no model is configured.
// It fails only on invalid configuration (--model without --model-endpoint
// or vice versa, or a malformed --model-profile); unreachable endpoints are
// handled per call.
func (m *modelFlags) build() (planner.Advisor, error) {
	if err := checkRequestTimeout("--model-timeout", m.requestTimeout()); err != nil {
		return nil, err
	}
	if m.setup != nil && m.setup.configFile != "" {
		if m.endpoint != "" || m.model != "" || len(m.profiles) > 0 || m.conn.set() {
			return nil, errors.New("--model-config cannot be combined with --model-endpoint, --model, --model-profile or --model-provider flags")
		}
		return m.buildFromConfig()
	}
	if m.endpoint == "" && m.model == "" && len(m.profiles) == 0 && m.conn.provider == "" {
		if m.conn.set() {
			return nil, errors.New("model provider options require --model-provider or --model-endpoint and --model")
		}
		return nil, nil
	}
	// A provider preset supplies the endpoint.
	if (m.model == "" && m.endpoint != "") || (m.model != "" && m.endpoint == "" && m.conn.provider == "") {
		return nil, errors.New("requires both --model-endpoint and --model, or neither")
	}
	if m.conn.provider != "" && m.model == "" {
		return nil, errors.New("--model-provider requires --model")
	}
	policy, err := m.setup.egressPolicy()
	if err != nil {
		return nil, err
	}
	guard := func(conn modelConnection, model, profile string) (local.Chooser, error) {
		g, err := m.setup.guardFor(conn)
		if err != nil {
			return nil, err
		}
		a := conn.advisor(model, m.requestTimeout(), g)
		a.TimeoutSetting = "--model-timeout"
		m.maxBuiltTimeout = max(m.maxBuiltTimeout, a.Timeout)
		if err := a.Validate(); err != nil && conn.allowExternal {
			return nil, err
		}
		return local.NewGuarded(a, a.CacheScope(), m.cacheTTL, m.maxConsecutiveFailures, m.circuitCooldown, m.maxConcurrent).WithProfile(profile), nil
	}
	var profiles []local.Profile
	if m.model != "" {
		conn, err := resolveConnection(m.conn.spec(m.endpoint, m.allowNonLoopback, m.allowedHosts, m.tlsTrustFile), "model", policy)
		if err != nil {
			return nil, err
		}
		chooser, err := guard(conn, m.model, "primary")
		if err != nil {
			return nil, err
		}
		p := local.Profile{Name: "primary", Tier: 0, Chooser: chooser, RateLimit: m.rateLimit, RateWindow: m.rateWindow, TokenLimit: m.tokenLimit, TokenWindow: m.tokenWindow, TimeLimit: m.timeLimit, TimeWindow: m.timeWindow}
		if conn.allowExternal {
			// The default budgets route even a lone hosted profile through
			// the Router, whose tiers would otherwise refuse 3- and 4-way
			// choices; hosted models handle every choice size.
			p.Tier = hostedTier
			applyHostedDefaults(&p, !m.changed("model-rate-limit"), !m.changed("model-token-limit"), !m.changed("model-time-limit"))
		}
		profiles = append(profiles, p)
	}
	for i, raw := range m.profiles {
		p, err := parseProfile(raw, i+1)
		if err != nil {
			return nil, err
		}
		conn, err := resolveConnection(connectionSpec{Endpoint: p.endpoint, AllowNonLoopback: m.allowNonLoopback, AllowedHosts: m.allowedHosts, TLSTrustFile: m.tlsTrustFile}, "model", policy)
		if err != nil {
			return nil, err
		}
		chooser, err := guard(conn, p.model, p.name)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, local.Profile{Name: p.name, Tier: p.tier, Chooser: chooser, RateLimit: p.rate, RateWindow: p.rateWindow, TokenLimit: p.tokenLimit, TokenWindow: p.tokenWindow, TimeLimit: p.timeLimit, TimeWindow: p.timeWindow})
	}
	return m.route(profiles), nil
}

// hostedTier is the default Router tier of a hosted profile.
const hostedTier = 2

// applyHostedDefaults sets the hosted-provider caps for every budget the
// user did not set.
func applyHostedDefaults(p *local.Profile, rate, tokens, time bool) {
	if rate && p.RateLimit <= 0 {
		p.RateLimit, p.RateWindow = hostedRateLimit, hostedRateWindow
	}
	if tokens && p.TokenLimit <= 0 {
		p.TokenLimit, p.TokenWindow = hostedTokenLimit, hostedTokenWindow
	}
	if time && p.TimeLimit <= 0 {
		p.TimeLimit, p.TimeWindow = hostedTimeLimit, hostedTimeWindow
	}
}

// route returns a lone unbudgeted profile unwrapped; with a budget it must
// go through the Router, the only place those limits are enforced.
func (m *modelFlags) route(profiles []local.Profile) planner.Advisor {
	if len(profiles) == 1 && profiles[0].RateLimit <= 0 && profiles[0].TokenLimit <= 0 && profiles[0].TimeLimit <= 0 {
		return profiles[0].Chooser
	}
	return local.NewRouter(profiles, m.escalate)
}

// buildFromConfig builds the advisor from the selected --model-config
// profiles that have a chat model.
func (m *modelFlags) buildFromConfig() (planner.Advisor, error) {
	selected, err := m.setup.selected()
	if err != nil {
		return nil, err
	}
	policy, err := m.setup.egressPolicy()
	if err != nil {
		return nil, err
	}
	var profiles []local.Profile
	for _, sp := range selected {
		if sp.Model == "" {
			continue
		}
		conn, err := resolveConnection(sp.connectionSpec, "model", policy)
		if err != nil {
			return nil, fmt.Errorf("model profile %s: %w", sp.Name, err)
		}
		g, err := m.setup.guardFor(conn)
		if err != nil {
			return nil, err
		}
		timeout, setting := profileTimeout(sp, m.requestTimeout(), "--model-timeout", m.changed("model-timeout"))
		a := conn.advisor(sp.Model, timeout, g)
		a.TimeoutSetting = setting
		m.maxBuiltTimeout = max(m.maxBuiltTimeout, timeout)
		if err := a.Validate(); err != nil && conn.allowExternal {
			return nil, fmt.Errorf("model profile %s: %w", sp.Name, err)
		}
		tier := 0
		if conn.allowExternal {
			tier = hostedTier
		}
		if sp.Tier != nil {
			tier = *sp.Tier
		}
		p := local.Profile{Name: sp.Name, Tier: tier, Chooser: local.NewGuarded(a, a.CacheScope(), m.cacheTTL, m.maxConsecutiveFailures, m.circuitCooldown, m.maxConcurrent).WithProfile(sp.Name)}
		if l := sp.Limits; l != nil {
			p.RateLimit, p.TokenLimit = l.Rate, l.Tokens
			p.RateWindow, _ = parseOptionalDuration(l.RateWindow, "rateWindow")
			p.TokenWindow, _ = parseOptionalDuration(l.TokenWindow, "tokenWindow")
			p.TimeLimit, _ = parseOptionalDuration(l.Time, "time")
			p.TimeWindow, _ = parseOptionalDuration(l.TimeWindow, "timeWindow")
		}
		if p.RateLimit > 0 && p.RateWindow == 0 {
			p.RateWindow = time.Minute
		}
		if p.TokenLimit > 0 && p.TokenWindow == 0 {
			p.TokenWindow = time.Minute
		}
		if p.TimeLimit > 0 && p.TimeWindow == 0 {
			p.TimeWindow = time.Hour
		}
		if conn.allowExternal {
			applyHostedDefaults(&p, true, true, true)
		}
		if m.resolvedModel == "" {
			m.resolvedModel = sp.Model
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 {
		return nil, errors.New("the selected model profiles have no chat model")
	}
	return m.route(profiles), nil
}

// describe names the configured model source for a startup banner,
// without endpoints' credentials (none are ever in a URL) or keys.
func (m *modelFlags) describe() string {
	switch {
	case m.setup != nil && m.setup.configFile != "":
		names := m.setup.profileNames
		if len(names) == 0 {
			return "profile file " + m.setup.configFile + " (default profile)"
		}
		return "profile file " + m.setup.configFile + " (" + strings.Join(names, ",") + ")"
	case m.conn.provider != "":
		return m.conn.provider + " " + m.model
	case m.endpoint != "":
		return m.endpoint
	}
	return "off"
}

// advisorFor builds one unguarded advisor for a connection spec.
func (m *modelFlags) advisorFor(spec connectionSpec, model string, timeout time.Duration, timeoutSetting string) (local.Advisor, error) {
	policy, err := m.setup.egressPolicy()
	if err != nil {
		return local.Advisor{}, err
	}
	conn, err := resolveConnection(spec, "model", policy)
	if err != nil {
		return local.Advisor{}, err
	}
	g, err := m.setup.guardFor(conn)
	if err != nil {
		return local.Advisor{}, err
	}
	a := conn.advisor(model, timeout, g)
	a.TimeoutSetting = timeoutSetting
	return a, a.Validate()
}

// flagSpec is the connection named by the command-line flags.
func (m *modelFlags) flagSpec() connectionSpec {
	return m.conn.spec(m.endpoint, m.allowNonLoopback, m.allowedHosts, m.tlsTrustFile)
}

// profileAdvisor builds the advisor of one --model-config profile; an
// empty name selects --model-profile-name or the default profile. timeout
// is the command's own --timeout (timeoutFlag), which overrides the
// profile's timeout only when set explicitly.
func (m *modelFlags) profileAdvisor(name string, timeout time.Duration, timeoutFlag string) (local.Advisor, string, error) {
	cfg, err := m.setup.config()
	if err != nil {
		return local.Advisor{}, "", err
	}
	if cfg == nil {
		return local.Advisor{}, "", errors.New("a model profile requires --model-config")
	}
	var selected []modelProfile
	if name != "" {
		selected, err = pickProfiles(cfg, []string{name})
	} else {
		selected, err = m.setup.selected()
	}
	if err != nil {
		return local.Advisor{}, "", err
	}
	p := selected[0]
	if p.Model == "" {
		return local.Advisor{}, "", fmt.Errorf("model profile %s has no chat model", p.Name)
	}
	t, setting := profileTimeout(p, timeout, timeoutFlag, m.changed(strings.TrimPrefix(timeoutFlag, "--")))
	a, err := m.advisorFor(p.connectionSpec, p.Model, t, setting)
	if err != nil {
		return local.Advisor{}, "", fmt.Errorf("model profile %s: %w", p.Name, err)
	}
	return a, p.Name, nil
}

// requestTimeout is --model-timeout, or the default when the flag set was
// never registered (zero value).
func (m *modelFlags) requestTimeout() time.Duration {
	if m.timeout == 0 {
		return local.DefaultRequestTimeout
	}
	return m.timeout
}

// profileTimeout is the per-request timeout of a --model-config profile
// and the setting that names it: the command's timeout flag when set
// explicitly, else the profile's own timeout (validated when the file is
// loaded), else the flag's value (its default).
func profileTimeout(p modelProfile, flagValue time.Duration, flag string, flagSet bool) (time.Duration, string) {
	if !flagSet {
		if d, err := parseOptionalDuration(p.Timeout, "timeout"); err == nil && d > 0 {
			return d, "timeout of model profile " + p.Name
		}
	}
	return flagValue, flag
}

// checkRequestTimeout rejects a per-request model timeout outside 1s..2m.
func checkRequestTimeout(flag string, timeout time.Duration) error {
	if timeout < time.Second || timeout > local.MaxRequestTimeout {
		return fmt.Errorf("%s must be between 1s and %s", flag, local.MaxRequestTimeout)
	}
	return nil
}
