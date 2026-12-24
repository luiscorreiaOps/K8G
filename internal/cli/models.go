package cli

import (
	"cmp"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

// modelsCommand lists the supported providers and tests configured model
// connections. "list" is static; "test" sends one real A/B choice request
// per connection; "egress-preview" prints hosted requests without sending.
func modelsCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "models", Short: "List model providers, test configured model connections and preview hosted egress",
		Long: `Set up the optional AI model that advises 'k8g investigate' and other
commands. The model only proposes (which query to run next, a short
note); K8G's rules and gates decide.

Use 'models list' to see the supported providers, 'models test' to check
that a connection works before you rely on it, and 'models
egress-preview' to see exactly what would be sent to a hosted provider.

By default a model must run on this machine (a loopback endpoint such as
Ollama or llama.cpp). An on-premises server needs
both --model-allow-nonloopback and --model-allowed-host, and a hosted
provider needs --model-allow-external. Requests to anything but loopback
pass the egress guard: names are pseudonymized, secrets are scanned out
and your egress policy applies. API keys come from an environment
variable or a private file, never from a flag value.

See docs/ai/providers.md.`,
		Example: `# Show the supported providers
k8g models list

# Test a local Ollama model
k8g models test --model-endpoint http://127.0.0.1:11434 --model qwen2.5:1.5b

# Test a hosted provider, key read from an environment variable
k8g models test --model-provider gemini --model gemini-3.5-flash-lite \
  --model-api-key-env GEMINI_API_KEY --model-allow-external

# Test the default profile of a profiles file
k8g models test --model-config models.json`}
	var listConfig string
	list := &cobra.Command{Use: "list", Short: "Show supported providers or your model profiles",
		Long: `Print a table of the model providers K8G supports: wire format, default
endpoint, whether it is local or hosted, whether it can embed runbooks,
and how to pass its key. With --model-config, list the profiles in that
file instead: where each connects and where its key would come from.

Nothing is sent over the network and keys are never read or printed.

See docs/ai/providers.md.`,
		Example: `# Supported providers
k8g models list

# Profiles of your profiles file
k8g models list --model-config models.json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if listConfig != "" {
				cfg, err := loadModelsConfig(listConfig)
				if err != nil {
					return fail(2, err.Error())
				}
				return listProfiles(out, cfg)
			}
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "PROVIDER\tWIRE FORMAT\tDEFAULT ENDPOINT\tSCOPE\tEMBEDDINGS\tNOTES")
			fmt.Fprintln(w, "(default)\tOpenAI-compatible /v1/chat/completions\t--model-endpoint origin\tloopback-only (127.0.0.1), or on-premises HTTPS with --model-allow-nonloopback\tyes (/v1/embeddings)\tOllama, llama.cpp server, LM Studio, vLLM; no key")
			// The local default first, then the presets by name.
			for _, p := range sortedRows(providerPresets, func(a, b providerPreset) int { return cmp.Compare(a.name, b.name) }) {
				endpoint := p.endpoint
				switch {
				case p.regionRequired:
					endpoint = "https://bedrock-runtime.{region}.amazonaws.com"
				case p.endpointRequired && p.name == "azure-openai":
					endpoint = "--model-endpoint https://{resource}.openai.azure.com"
				case p.endpointRequired:
					endpoint = "--model-endpoint (base URL)"
				}
				scope := "hosted: requires --model-allow-external"
				if p.name == "openai-compatible" {
					scope = "loopback, on-premises or hosted (--model-allow-external)"
				}
				emb := "no"
				if p.embeddings {
					emb = "yes"
				}
				if p.keyEnv != "" {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s; key e.g. --model-api-key-env %s\n", p.name, p.wire, endpoint, scope, emb, p.notes, p.keyEnv)
				} else {
					fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", p.name, p.wire, endpoint, scope, emb, p.notes)
				}
			}
			fmt.Fprintln(w, "\t\t\t\t\t")
			fmt.Fprintln(w, "CAPABILITIES\ttext A/B (or A/B/C, A/B/C/D)/ABSTAIN choice and short sanitized anomaly notes; no tool calling, no streaming, no JSON mode\t\t\t\t")
			fmt.Fprintln(w, "HOSTED EGRESS\tpseudonymized names, DLP scan, egress policy, byte limits, optional audit and dry run ('k8g models egress-preview'); see docs/ai/providers.md\t\t\t\t")
			fmt.Fprintf(w, "KNOWLEDGE\tprompts carry reference notes from the embedded knowledge pack %s (see 'k8g ai'); evaluate a model with 'k8g ai eval'\t\t\t\t\n", knowledge.Ref())
			fmt.Fprintln(w, "RESILIENCE\tinvestigate/serve --model-cache-ttl/--model-max-consecutive-failures/--model-circuit-cooldown/--model-max-concurrent; multi-profile routing with --model-profile or --model-config profiles and --model-escalate\t\t\t\t")
			return w.Flush()
		}}
	list.Flags().StringVar(&listConfig, "model-config", "", "List the profiles of this profiles file instead; key values are never shown")
	mf := &modelFlags{}
	var timeout time.Duration
	test := &cobra.Command{Use: "test", Short: "Check that model connections answer",
		Long: `Send one small, real request to each configured model and report whether
it answered correctly. The request is a fixed connectivity question with
no cluster data. Run it after setting up a model or changing providers.

Name the model with --model-endpoint (or --model-provider) and --model,
with one or more --model-profile values, or with a profiles file
(--model-config tests its default profile, or each one you name with
the --model-profile-name flag). One
model prints a single OK line; several print one row per profile, failed
ones first. The command exits 1 if any model fails.

The same endpoint rules as 'k8g investigate' apply: loopback by default,
with explicit flags for on-premises or hosted models. Hosted requests pass
the egress guard; add --model-egress-dry-run to print them instead of
sending.

See docs/ai/providers.md.`,
		Example: `# Test a local Ollama model
k8g models test --model-endpoint http://127.0.0.1:11434 --model qwen2.5:1.5b

# Test a hosted provider, key read from a private file
k8g models test --model-provider anthropic --model claude-haiku-5-5 \
  --model-api-key-file ~/.config/k8g/anthropic.key --model-allow-external

# Test two profiles of a profiles file, one row each
k8g models test --model-config models.json \
  --model-profile-name gemini --model-profile-name local

# Test two ad hoc profiles in one run
k8g models test \
  --model-profile name=small,endpoint=http://127.0.0.1:11434,model=qwen3:4b \
  --model-profile name=big,endpoint=http://127.0.0.1:8088,model=qwen3:32b`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			defer mf.setup.close()
			if !mf.configured() {
				return fail(2, "models test requires --model-endpoint and --model, --model-provider and --model, --model-profile or --model-config")
			}
			if err := checkRequestTimeout("--timeout", timeout); err != nil {
				return fail(2, err.Error())
			}
			targets, single, err := mf.testTargets(timeout, "--timeout")
			if err != nil {
				return fail(2, err.Error())
			}
			if single {
				choice, err := targets[0].Chooser.Choose(cmd.Context(), "Connectivity test: this is not a real investigation decision. Reply with either letter.", []string{"A", "B"})
				if err != nil {
					return fail(1, "model endpoint test failed: "+err.Error())
				}
				_, err = fmt.Fprintf(out, "OK: endpoint responded with a valid choice (%s)\n", choice)
				return err
			}
			results := local.NewRouter(targets, false).HealthCheck(cmd.Context())
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "PROFILE\tSTATUS")
			failed := false
			// Working profiles first, as doctor lists checks, then failed
			// ones; by name within each.
			rank := func(p local.Profile) int {
				if results[p.Name] != nil {
					return 1
				}
				return 0
			}
			for _, p := range sortedRows(targets, func(a, b local.Profile) int {
				return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Name, b.Name))
			}) {
				if err := results[p.Name]; err != nil {
					fmt.Fprintf(w, "%s\tFAIL: %s\n", p.Name, err.Error())
					failed = true
				} else {
					fmt.Fprintf(w, "%s\tOK\n", p.Name)
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if failed {
				return fail(1, "one or more model profiles failed their health check")
			}
			return nil
		}}
	test.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Timeout per request (1s to 2m); overrides a --model-config profile's timeout when set")
	mf.registerConnection(test, "Model URL, e.g. http://127.0.0.1:8088 (same flag as 'k8g investigate')", "Model name served by the endpoint")
	test.Flags().StringArrayVar(&mf.profiles, "model-profile", nil, `Also test this profile, as "name=...,endpoint=...,model=..." (as in 'k8g investigate'); repeatable`)
	root.AddCommand(list, test, egressPreviewCommand(out))
	return root
}

// listProfiles prints a profiles file without resolving keys or sending
// anything: where each profile connects and where its key would come from.
func listProfiles(out io.Writer, cfg *modelsConfig) error {
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "PROFILE\tPROVIDER\tENDPOINT\tMODEL\tEXTERNAL\tKEY SOURCE\tEMBEDDING")
	describe := func(spec connectionSpec) (provider, endpoint, key string) {
		provider, endpoint, key = spec.Provider, spec.Endpoint, "-"
		if provider == "" {
			provider = "(default)"
		}
		if p, ok := lookupPreset(spec.Provider); ok && endpoint == "" {
			endpoint = p.endpoint
			if p.regionRequired {
				endpoint = "https://bedrock-runtime." + spec.Region + ".amazonaws.com"
			}
		}
		switch {
		case spec.APIKeyEnv != "":
			key = "env " + spec.APIKeyEnv
		case spec.APIKeyFile != "":
			key = "file " + spec.APIKeyFile
		}
		return provider, endpoint, key
	}
	for _, p := range profileRows(cfg) {
		provider, endpoint, key := describe(p.connectionSpec)
		emb := "-"
		if e := p.Embedding; e != nil {
			emb = e.Model
			if e.Provider != "" || e.Endpoint != "" {
				ep, ee, _ := describe(e.connectionSpec)
				emb += " (" + ep + " " + ee + ")"
			}
		}
		model := p.Model
		if model == "" {
			model = "-"
		}
		if p.Name == cfg.DefaultProfile {
			model += " [default]"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%t\t%s\t%s\n", p.Name, provider, endpoint, model, p.AllowExternal, key, emb)
	}
	return w.Flush()
}

// profileRows lists the default profile first, then the others by name.
func profileRows(cfg *modelsConfig) []modelProfile {
	rank := func(p modelProfile) int {
		if p.Name == cfg.DefaultProfile {
			return 0
		}
		return 1
	}
	return sortedRows(cfg.Profiles, func(a, b modelProfile) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Name, b.Name))
	})
}
