package cli

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

// providerPreset names a hosted service so users do not type URLs. Every
// preset except openai-compatible is a hosted provider and requires
// --model-allow-external.
type providerPreset struct {
	name     string
	wire     local.Provider
	endpoint string
	// endpointRequired: the user names the resource (Azure) or server.
	endpointRequired bool
	regionRequired   bool
	// maxCompletionTokens: OpenAI deprecated max_tokens.
	maxCompletionTokens bool
	embeddings          bool
	keyEnv              string
	notes               string
	// hostSuffixes are documented host suffixes of the provider's own
	// per-customer resources (Azure); such a host is allowlisted
	// implicitly like the preset's canonical host.
	hostSuffixes []string
}

var providerPresets = []providerPreset{
	{name: "openai", wire: local.ProviderOpenAICompatible, endpoint: "https://api.openai.com/v1", maxCompletionTokens: true, embeddings: true, keyEnv: "OPENAI_API_KEY", notes: "Bearer key; max_completion_tokens"},
	{name: "anthropic", wire: local.ProviderAnthropic, endpoint: "https://api.anthropic.com", keyEnv: "ANTHROPIC_API_KEY", notes: "Messages API; x-api-key, anthropic-version " + local.AnthropicVersion},
	{name: "azure-openai", wire: local.ProviderAzureOpenAI, endpointRequired: true, maxCompletionTokens: true, embeddings: true, keyEnv: "AZURE_OPENAI_API_KEY", hostSuffixes: []string{".openai.azure.com", ".cognitiveservices.azure.com", ".services.ai.azure.com"}, notes: "api-key header; v1 API (/openai/v1) or --model-api-version for deployment URLs; --model is the deployment name"},
	{name: "bedrock", wire: local.ProviderBedrock, regionRequired: true, keyEnv: "AWS_BEARER_TOKEN_BEDROCK", notes: "Converse API with a Bedrock API key (Bearer); --model-region; --model is a model or inference profile ID"},
	{name: "gemini", wire: local.ProviderOpenAICompatible, endpoint: "https://generativelanguage.googleapis.com/v1beta/openai", embeddings: true, keyEnv: "GEMINI_API_KEY", notes: "OpenAI-compatible endpoint; Bearer key"},
	{name: "openrouter", wire: local.ProviderOpenAICompatible, endpoint: "https://openrouter.ai/api/v1", embeddings: true, keyEnv: "OPENROUTER_API_KEY", notes: "Bearer key"},
	{name: "groq", wire: local.ProviderOpenAICompatible, endpoint: "https://api.groq.com/openai/v1", keyEnv: "GROQ_API_KEY", notes: "Bearer key"},
	{name: "mistral", wire: local.ProviderOpenAICompatible, endpoint: "https://api.mistral.ai/v1", embeddings: true, keyEnv: "MISTRAL_API_KEY", notes: "Bearer key"},
	{name: "openai-compatible", wire: local.ProviderOpenAICompatible, endpointRequired: true, embeddings: true, notes: "any server or gateway speaking /chat/completions and /embeddings under --model-endpoint's base path (LiteLLM, vLLM, Together, ...); optional Bearer key"},
}

func lookupPreset(name string) (providerPreset, bool) {
	for _, p := range providerPresets {
		if p.name == name {
			return p, true
		}
	}
	return providerPreset{}, false
}

// implicitHost reports whether u is the preset's own host, which is then
// allowlisted without --model-allowed-host: the canonical host of its
// built-in endpoint, the Bedrock runtime host of region, or a host under
// one of hostSuffixes. Any other endpoint given with a preset (a gateway,
// a proxy, a typo or an attacker's host) must be named explicitly.
func (p providerPreset) implicitHost(u *url.URL, region string) bool {
	if u.Port() != "" && u.Port() != "443" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if p.endpoint != "" {
		if canonical, err := url.Parse(p.endpoint); err == nil && host == canonical.Hostname() {
			return true
		}
	}
	if p.regionRequired && regionPattern.MatchString(region) && host == "bedrock-runtime."+region+".amazonaws.com" {
		return true
	}
	for _, suffix := range p.hostSuffixes {
		if label := strings.TrimSuffix(host, suffix); label != host && label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}

func presetNames() string {
	names := make([]string, len(providerPresets))
	for i, p := range providerPresets {
		names[i] = p.name
	}
	return strings.Join(names, "|")
}

// Default caps for a hosted profile that sets none of its own: a Choose
// prompt is at most ~1000 estimated tokens, so these allow sustained
// serve/watch use while bounding cost.
const (
	hostedRateLimit   = 20
	hostedRateWindow  = time.Minute
	hostedTokenLimit  = 200000
	hostedTokenWindow = time.Hour
	hostedTimeLimit   = 10 * time.Minute
	hostedTimeWindow  = time.Hour
)

// connectionSpec is one model connection as a user wrote it, from flags or
// a profile.
type connectionSpec struct {
	Provider         string   `json:"provider,omitempty"`
	Endpoint         string   `json:"endpoint,omitempty"`
	Region           string   `json:"region,omitempty"`
	APIKeyFile       string   `json:"apiKeyFile,omitempty"`
	APIKeyEnv        string   `json:"apiKeyEnv,omitempty"`
	AllowExternal    bool     `json:"allowExternal,omitempty"`
	AllowNonLoopback bool     `json:"allowNonLoopback,omitempty"`
	AllowedHosts     []string `json:"allowedHosts,omitempty"`
	TLSTrustFile     string   `json:"tlsTrustFile,omitempty"`
	APIVersion       string   `json:"apiVersion,omitempty"`
	ReasoningEffort  string   `json:"reasoningEffort,omitempty"`
	// StructuredOutput asks the provider for a JSON answer matching the
	// task's schema, which K8G validates itself. Only openai-compatible and
	// azure-openai define the field; any other provider is an error.
	StructuredOutput bool `json:"structuredOutput,omitempty"`
	// DeepReview spends one extra request, after the tool rounds, asking
	// the model to check its answer against the tool results it received.
	DeepReview bool `json:"deepReview,omitempty"`
}

// modelConnection is a resolved, validated connection. apiKey never
// leaves through String or JSON (see local.Credential).
type modelConnection struct {
	label               string
	provider            local.Provider
	endpoint            string
	allowExternal       bool
	allowNonLoopback    bool
	allowedHosts        []string
	tlsTrustFile        string
	apiKey              local.Credential
	apiVersion          string
	reasoningEffort     string
	structuredOutput    bool
	deepReview          bool
	maxCompletionTokens bool
	embeddings          bool
}

// host is the endpoint's host, for messages; never includes a key.
func (c modelConnection) host() string {
	if u, err := url.Parse(c.endpoint); err == nil {
		return u.Hostname()
	}
	return ""
}

// hostPort is the endpoint's host[:port], for the egress policy.
func (c modelConnection) hostPort() string {
	if u, err := url.Parse(c.endpoint); err == nil {
		return u.Host
	}
	return ""
}

func (c modelConnection) advisor(model string, timeout time.Duration, guard *local.EgressGuard) local.Advisor {
	return local.Advisor{Endpoint: c.endpoint, Model: model, Timeout: timeout, AllowNonLoopback: c.allowNonLoopback, AllowedHosts: c.allowedHosts, TLSTrustFile: c.tlsTrustFile,
		Provider: c.provider, ProviderName: c.label, APIKey: c.apiKey, AllowExternal: c.allowExternal, Guard: guard, APIVersion: c.apiVersion, ReasoningEffort: c.reasoningEffort, MaxCompletionTokens: c.maxCompletionTokens, StructuredOutput: c.structuredOutput, DeepReview: c.deepReview}
}

func (c modelConnection) embedder(model string, timeout time.Duration, batch int, guard *local.EgressGuard) *local.Embedder {
	return &local.Embedder{Endpoint: c.endpoint, Model: model, Timeout: timeout, AllowNonLoopback: c.allowNonLoopback, AllowedHosts: c.allowedHosts, TLSTrustFile: c.tlsTrustFile, BatchSize: batch,
		Provider: c.provider, ProviderName: c.label, APIKey: c.apiKey, AllowExternal: c.allowExternal, Guard: guard, APIVersion: c.apiVersion}
}

var (
	envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	regionPattern  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
)

// readAPIKey loads a key from a private file or a named environment
// variable. The key itself is never accepted as a flag value.
func readAPIKey(file, env, flagPrefix string) (local.Credential, error) {
	if file != "" && env != "" {
		return local.Credential{}, fmt.Errorf("--%s-api-key-file and --%s-api-key-env are mutually exclusive", flagPrefix, flagPrefix)
	}
	switch {
	case file != "":
		raw, err := readPrivateSecret(expandHome(file))
		if err != nil {
			return local.Credential{}, fmt.Errorf("cannot read the %s API key file: %w", flagPrefix, err)
		}
		return local.NewCredential(raw)
	case env != "":
		if !envNamePattern.MatchString(env) {
			return local.Credential{}, fmt.Errorf("--%s-api-key-env must name an environment variable, not hold a key", flagPrefix)
		}
		raw, ok := os.LookupEnv(env)
		if !ok || strings.TrimSpace(raw) == "" {
			return local.Credential{}, fmt.Errorf("environment variable %s named by --%s-api-key-env is not set", env, flagPrefix)
		}
		return local.NewCredential(raw)
	}
	return local.Credential{}, nil
}

// expandHome expands a leading "~/" so profile files can name keys the
// way users write them.
func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// resolveConnection turns a spec into a connection: preset endpoint and
// host allowlist entry, key loading and the external-consent rule. policy
// is the effective egress policy, checked here for every connection that
// leaves the machine (hosted or on-premises) so a blocked provider or host
// fails before any request is built.
func resolveConnection(spec connectionSpec, flagPrefix string, policy local.EffectivePolicy) (modelConnection, error) {
	c := modelConnection{endpoint: spec.Endpoint, allowExternal: spec.AllowExternal, allowNonLoopback: spec.AllowNonLoopback, allowedHosts: append([]string(nil), spec.AllowedHosts...), tlsTrustFile: spec.TLSTrustFile, apiVersion: spec.APIVersion, reasoningEffort: spec.ReasoningEffort, structuredOutput: spec.StructuredOutput, deepReview: spec.DeepReview, embeddings: true}
	key, err := readAPIKey(spec.APIKeyFile, spec.APIKeyEnv, flagPrefix)
	if err != nil {
		return c, err
	}
	c.apiKey = key
	hosted := false
	if spec.Provider != "" {
		preset, ok := lookupPreset(spec.Provider)
		if !ok {
			return c, fmt.Errorf("unknown --%s-provider %q (one of %s)", flagPrefix, spec.Provider, presetNames())
		}
		c.label, c.provider, c.maxCompletionTokens, c.embeddings = preset.name, preset.wire, preset.maxCompletionTokens, preset.embeddings
		hosted = preset.name != "openai-compatible"
		switch {
		case preset.regionRequired && c.endpoint == "":
			if !regionPattern.MatchString(spec.Region) {
				return c, fmt.Errorf("provider %s requires --%s-region (for example us-east-1)", preset.name, flagPrefix)
			}
			c.endpoint = "https://bedrock-runtime." + spec.Region + ".amazonaws.com"
		case preset.endpointRequired && c.endpoint == "":
			return c, fmt.Errorf("provider %s requires --%s-endpoint", preset.name, flagPrefix)
		case c.endpoint == "":
			c.endpoint = preset.endpoint
		}
		if spec.Region != "" && !preset.regionRequired {
			return c, fmt.Errorf("--%s-region only applies to provider bedrock", flagPrefix)
		}
		if hosted {
			u, err := url.Parse(c.endpoint)
			if err != nil || u.Scheme != "https" {
				return c, fmt.Errorf("provider %s requires an https endpoint", preset.name)
			}
			// Only the preset's own host is allowlisted implicitly; any
			// other host must be named with --model-allowed-host.
			if preset.implicitHost(u, spec.Region) {
				c.allowedHosts = append(c.allowedHosts, u.Host)
			}
		}
	} else if spec.Region != "" || spec.APIVersion != "" || spec.ReasoningEffort != "" || spec.StructuredOutput {
		// Deep review is not in this list: the original local client runs
		// tools too, so it can review an answer without a provider.
		return c, fmt.Errorf("--%s-region, --%s-api-version, --%s-reasoning-effort and --%s-structured-output require --%s-provider", flagPrefix, flagPrefix, flagPrefix, flagPrefix, flagPrefix)
	}
	if c.endpoint == "" {
		return c, fmt.Errorf("requires --%s-endpoint or --%s-provider", flagPrefix, flagPrefix)
	}
	if hosted && !c.allowExternal {
		return c, fmt.Errorf("provider %s sends prompts to %s, outside this machine and cluster: pass --%s-allow-external (or allowExternal: true in the profile) to consent", c.label, c.host(), flagPrefix)
	}
	if local.NeedsEgressGuard(c.endpoint) {
		label := c.label
		if label == "" {
			label = string(local.ProviderOpenAICompatible)
		}
		if err := policy.Admit(label, c.hostPort(), c.allowExternal); err != nil {
			return c, err
		}
	}
	return c, nil
}

// connFlags are the provider flags shared by every command that talks to a
// model, under a prefix ("model", "embedding"). The endpoint, model and
// on-premises flags stay where they were registered before providers.
type connFlags struct {
	prefix           string
	provider         string
	region           string
	apiKeyFile       string
	apiKeyEnv        string
	allowExternal    bool
	apiVersion       string
	reasoningEffort  string
	structuredOutput bool
	deepReview       bool
}

func (f *connFlags) register(cmd *cobra.Command, prefix string, chat bool) {
	f.prefix = prefix
	cmd.Flags().StringVar(&f.provider, prefix+"-provider", "", "Provider preset: "+strings.ReplaceAll(presetNames(), "|", ", ")+" (see 'k8g models list'); empty: a local OpenAI-compatible server")
	cmd.Flags().StringVar(&f.region, prefix+"-region", "", "AWS region for --"+prefix+"-provider bedrock, e.g. us-east-1")
	cmd.Flags().StringVar(&f.apiKeyFile, prefix+"-api-key-file", "", "File holding the provider API key; must be private (0600)")
	cmd.Flags().StringVar(&f.apiKeyEnv, prefix+"-api-key-env", "", "Name of the environment variable holding the provider API key (never the key itself)")
	cmd.Flags().BoolVar(&f.allowExternal, prefix+"-allow-external", false, "Allow sending "+prefix+" requests to a hosted provider; names are pseudonymized and secrets checked for first")
	cmd.Flags().StringVar(&f.apiVersion, prefix+"-api-version", "", "Azure OpenAI api-version for deployment URLs, e.g. 2024-10-21; empty uses the v1 API")
	if chat {
		cmd.Flags().StringVar(&f.reasoningEffort, prefix+"-reasoning-effort", "", "Reasoning effort for OpenAI-compatible or Azure reasoning models: "+strings.Join(local.ReasoningEfforts, ", "))
		cmd.Flags().BoolVar(&f.structuredOutput, prefix+"-structured-output", false, "Ask an OpenAI-compatible or Azure provider for a JSON answer matching the task's schema; K8G validates it against the same schema")
		cmd.Flags().BoolVar(&f.deepReview, prefix+"-deep-review", false, "Spend one extra request letting the model check its own answer against the tool results it received")
	}
}

func (f *connFlags) set() bool {
	return f.provider != "" || f.region != "" || f.apiKeyFile != "" || f.apiKeyEnv != "" || f.allowExternal || f.apiVersion != "" || f.reasoningEffort != "" || f.structuredOutput || f.deepReview
}

func (f *connFlags) spec(endpoint string, allowNonLoopback bool, allowedHosts []string, tlsTrustFile string) connectionSpec {
	return connectionSpec{Provider: f.provider, Endpoint: endpoint, Region: f.region, APIKeyFile: f.apiKeyFile, APIKeyEnv: f.apiKeyEnv, AllowExternal: f.allowExternal, AllowNonLoopback: allowNonLoopback, AllowedHosts: allowedHosts, TLSTrustFile: tlsTrustFile, APIVersion: f.apiVersion, ReasoningEffort: f.reasoningEffort, StructuredOutput: f.structuredOutput, DeepReview: f.deepReview}
}
