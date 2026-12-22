package cli

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

// modelsCommand lists and tests one configured local model endpoint. The
// only provider is local.Advisor, a loopback OpenAI-compatible
// chat/completions client, which covers Ollama, llama.cpp server, LM Studio
// and vLLM. "list" describes that provider statically; "test" is the live
// probe. Multi-profile routing (--model-profile) is not involved here.
func modelsCommand(out io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "models", Short: "List and test the configured local model endpoint"}
	list := &cobra.Command{Use: "list", Short: "Describe the one supported provider type and its capabilities (no network call)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "PROVIDER\tWIRE FORMAT\tSCOPE\tCAPABILITIES")
		fmt.Fprintln(w, "local\tOpenAI-compatible /v1/chat/completions\tloopback-only (127.0.0.1)\ttext A/B (or A/B/C, A/B/C/D) /ABSTAIN choice only; no tool calling, no streaming, no JSON mode")
		fmt.Fprintln(w, "\t\t\tCompatible local servers: Ollama, llama.cpp server, LM Studio, vLLM (any server speaking this same wire format)")
		fmt.Fprintln(w, "\t\t\tOptional resilience wrapper (investigate/serve --model-cache-ttl/--model-max-consecutive-failures/--model-circuit-cooldown/--model-max-concurrent): response cache, circuit breaker, bounded concurrency -- all off by default")
		fmt.Fprintln(w, "\t\t\tOptional multi-profile routing (investigate/serve --model-profile, repeatable, plus --model-escalate): a local.Router picks between several configured endpoints by case complexity/availability/latency, with optional one-shot escalation to a bigger profile on ABSTAIN")
		return w.Flush()
	}}
	var endpoint, model string
	var timeout time.Duration
	var allowNonLoopback bool
	var allowedHosts []string
	var tlsTrustFile string
	var profiles []string
	test := &cobra.Command{Use: "test", Short: "Send one real A/B choice request to --model-endpoint (or every --model-profile) and report success/failure", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if endpoint == "" && model == "" && len(profiles) == 0 {
			return fail(2, "models test requires --model-endpoint and --model, and/or --model-profile")
		}
		if (endpoint == "") != (model == "") {
			return fail(2, "models test requires both --model-endpoint and --model, or neither")
		}
		guard := func(ep, mdl string) local.Advisor {
			return local.Advisor{Endpoint: ep, Model: mdl, Timeout: timeout, AllowNonLoopback: allowNonLoopback, AllowedHosts: allowedHosts, TLSTrustFile: tlsTrustFile}
		}
		if len(profiles) == 0 {
			// Single endpoint: no health-check table.
			advisor := guard(endpoint, model)
			choice, err := advisor.Choose(cmd.Context(), "Connectivity test: this is not a real investigation decision. Reply with either letter.", []string{"A", "B"})
			if err != nil {
				return fail(1, "model endpoint test failed: "+err.Error())
			}
			_, err = fmt.Fprintf(out, "OK: endpoint responded with a valid choice (%s)\n", choice)
			return err
		}
		var router []local.Profile
		if endpoint != "" {
			router = append(router, local.Profile{Name: "primary", Chooser: guard(endpoint, model)})
		}
		for i, raw := range profiles {
			p, err := parseProfile(raw, i+1)
			if err != nil {
				return fail(2, err.Error())
			}
			router = append(router, local.Profile{Name: p.name, Chooser: guard(p.endpoint, p.model)})
		}
		results := local.NewRouter(router, false).HealthCheck(cmd.Context())
		w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "PROFILE\tSTATUS")
		failed := false
		for _, p := range router {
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
	test.Flags().StringVar(&endpoint, "model-endpoint", "", "Explicit loopback model origin, e.g. http://127.0.0.1:8088 (same flag as 'k8g investigate')")
	test.Flags().StringVar(&model, "model", "", "Model identifier served by the local endpoint")
	test.Flags().DurationVar(&timeout, "timeout", 15*time.Second, "Request timeout (capped at 30s by local.Advisor regardless of this value)")
	test.Flags().BoolVar(&allowNonLoopback, "model-allow-nonloopback", false, "Allow --model-endpoint to be an on-premises HTTPS origin instead of a literal loopback one -- requires --model-allowed-host naming it explicitly")
	test.Flags().StringArrayVar(&allowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port --model-endpoint is permitted to be when --model-allow-nonloopback is set; no wildcards")
	test.Flags().StringVar(&tlsTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for --model-endpoint instead of the OS trust store; requires --model-allow-nonloopback")
	test.Flags().StringArrayVar(&profiles, "model-profile", nil, `Repeatable: also (or instead) health-check an additional profile, as "name=...,endpoint=...,model=..." (same syntax as 'k8g investigate --model-profile', tier/rate/ratewindow keys are accepted but irrelevant here). Any number of these turns the single OK line into a per-profile health-check table and exit code 1 if any profile fails`)
	root.AddCommand(list, test)
	return root
}
