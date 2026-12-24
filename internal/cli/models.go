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
	root := &cobra.Command{Use: "models", Short: "List model providers, test configured model connections and preview hosted egress"}
	var listConfig string
	list := &cobra.Command{Use: "list", Short: "Describe the supported providers and their capabilities, and the profiles of --model-config (no network call)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	list.Flags().StringVar(&listConfig, "model-config", "", "list the profiles of this model profiles file instead (names, providers, hosts and key sources; never keys)")
	mf := &modelFlags{}
	var timeout time.Duration
	test := &cobra.Command{Use: "test", Short: "Send one real A/B choice request to each configured model connection and report success/failure", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		// Failed profiles first, then by name.
		rank := func(p local.Profile) int {
			if results[p.Name] != nil {
				return 0
			}
			return 1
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
	test.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Request timeout (1s to 2m). With --model-config, a profile's own timeout applies unless this flag is set")
	mf.registerConnection(test, "Model origin or base URL, e.g. http://127.0.0.1:8088 (same flag as 'k8g investigate')", "Model identifier served by the endpoint")
	test.Flags().StringArrayVar(&mf.profiles, "model-profile", nil, `Repeatable: also (or instead) health-check an additional profile, as "name=...,endpoint=...,model=..." (same syntax as 'k8g investigate --model-profile', tier/rate/ratewindow keys are accepted but irrelevant here). Any number of these turns the single OK line into a per-profile health-check table and exit code 1 if any profile fails`)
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
