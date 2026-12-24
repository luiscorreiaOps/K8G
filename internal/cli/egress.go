package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/spf13/cobra"
)

// registerRef records one resource's namespace and name with the guard.
func registerRef(g *local.EgressGuard, r domain.ResourceRef) {
	g.RegisterNamespaces(r.Namespace)
	g.RegisterNames(r.Name)
}

// registerBundleIdentifiers records every namespace, resource, node and
// cluster name of a collected snapshot, so the guard replaces them in any
// prompt text (context blocks, runbook snippets, explanations) and checks
// the namespace deny-list against them. A nil guard does nothing.
func registerBundleIdentifiers(g *local.EgressGuard, b domain.Bundle, r domain.Report) {
	if g == nil {
		return
	}
	g.RegisterNamespaces(scopeNamespaces(b.Namespace)...)
	g.RegisterNamespaces(scopeNamespaces(r.Namespace)...)
	g.RegisterNames(b.Cluster)
	for _, c := range append(append([]domain.Coverage(nil), b.Coverage...), r.Coverage...) {
		g.RegisterNamespaces(scopeNamespaces(c.Namespace)...)
		g.RegisterNamespaces(c.IncompleteNamespaces...)
	}
	for _, e := range b.Evidence {
		o := e.Observation
		registerRef(g, o.Ref)
		if o.Regarding != nil {
			registerRef(g, *o.Regarding)
		}
		for _, owner := range o.Owners {
			registerRef(g, owner)
		}
		g.RegisterNames(o.Node, o.ServiceName)
	}
	for _, f := range r.Findings {
		registerRef(g, f.Resource)
	}
	for _, n := range r.Topology.Nodes {
		registerRef(g, n.Resource)
	}
}

// scopeNamespaces is each namespace of a scope ("demo,payments"), without
// the all-namespaces scope "*".
func scopeNamespaces(scope string) []string {
	var out []string
	for _, ns := range domain.SplitNamespaces(scope) {
		if ns != "*" {
			out = append(out, ns)
		}
	}
	return out
}

// deniedScope returns the first namespace of a scope that the egress
// policy denies, or "".
func deniedScope(g *local.EgressGuard, scope string) string {
	for _, ns := range scopeNamespaces(scope) {
		if g.NamespaceDenied(ns) {
			return ns
		}
	}
	return ""
}

// deniedRef reports whether r is in a namespace the egress policy denies.
func deniedRef(g *local.EgressGuard, r domain.ResourceRef) bool {
	return g != nil && g.NamespaceDenied(r.Namespace)
}

// egressPosture describes the effective egress configuration for doctor.
func egressPosture(setup *modelSetup, external bool) doctorCheck {
	c := doctorCheck{Name: "model-egress"}
	policy, err := setup.egressPolicy()
	if err != nil {
		c.Status, c.Detail = doctorFail, err.Error()
		c.Fix = "fix the policy file: it must be valid kind ModelEgressPolicy JSON, not writable by group or others, and the system file owned by root"
		return c
	}
	source := "built-in defaults (no policy file)"
	if len(policy.Sources) > 0 {
		source = strings.Join(policy.Sources, " + ")
	}
	pseudo := "on"
	if setup.sendIdentifiers {
		pseudo = "off (--model-send-identifiers)"
	}
	audit := "off"
	if setup.auditFile != "" {
		audit = setup.auditFile
	}
	denied := "none"
	if len(policy.DeniedNamespaces) > 0 {
		denied = strings.Join(policy.DeniedNamespaces, ",")
	}
	c.Detail = fmt.Sprintf("policy: %s; external providers allowed: %t; hosted provider configured: %t; pseudonymization: %s; DLP: %s; denied namespaces: %s; limits: %d bytes/request, %d bytes/run; audit: %s",
		source, policy.AllowExternal, external, pseudo, policy.DLPMode, denied, policy.MaxRequestBytes, policy.MaxRunBytes, audit)
	var risks []string
	if external && setup.sendIdentifiers {
		risks = append(risks, "resource names are sent in clear")
	}
	if external && setup.auditFile == "" {
		risks = append(risks, "hosted requests are not audited (--model-egress-audit)")
	}
	if external && len(policy.Sources) == 0 {
		risks = append(risks, "no egress policy file restricts providers, hosts or namespaces")
	}
	if external && policy.DLPMode != local.DLPBlock {
		risks = append(risks, "DLP redacts instead of blocking")
	}
	switch {
	case setup.sendIdentifiers && policy.RequirePseudonymize:
		c.Status, c.Fix = doctorFail, "the egress policy requires pseudonymization: remove --model-send-identifiers"
	case external && !policy.AllowExternal:
		c.Status, c.Fix = doctorFail, "the egress policy blocks hosted providers: use a local or on-premises model"
	case len(risks) > 0:
		c.Status, c.Fix = doctorWarn, "review: "+strings.Join(risks, "; ")
	default:
		c.Status = doctorOK
	}
	return c
}

// egressPreviewCommand prints, without sending, the requests a configured
// non-loopback model (hosted or on-premises) would receive for
// representative synthetic inputs.
func egressPreviewCommand(out io.Writer) *cobra.Command {
	mf := &modelFlags{}
	ef := &embeddingFlags{}
	var task string
	cmd := &cobra.Command{Use: "egress-preview", Short: "Show what a hosted model would receive, without sending it", Long: `Prints the exact requests a hosted or other non-loopback model would
receive from K8G, built from made-up sample data, and sends nothing.
Use it before you allow a hosted provider, to see what leaves your
network.

Each request is shown after K8G replaces namespace and resource names
with pseudonyms and removes anything that looks like a secret, with its
size and hash; the API key is never printed and none is needed. A model
on this machine (loopback) has nothing to preview. See
docs/ai/providers.md.`,
		Example: `# Preview what OpenAI would receive
k8g models egress-preview --model-provider openai --model gpt-4o-mini --model-allow-external
# Preview only embedding requests to Mistral
k8g models egress-preview --embedding-provider mistral --embedding-model mistral-embed --embedding-allow-external
# Preview the profiles of a model configuration file
k8g models egress-preview --model-config models.json`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			ef.setup = mf.setup
			mf.setup.dryRun = true
			mf.setup.dryRunOut = out
			defer mf.setup.close()
			ctx := cmd.Context()
			printed := false
			if task == "all" || task == "choose" || task == "explain" {
				advisor, err := mf.build()
				if err != nil {
					return fail(2, err.Error())
				}
				if advisor != nil {
					if mf.setup.externalGuard() == nil {
						fmt.Fprintln(out, "chat model is on loopback: nothing leaves this machine, nothing to preview")
					} else {
						g := mf.setup.externalGuard()
						g.RegisterNamespaces("payments")
						g.RegisterNames("checkout-api", "checkout-api-7d9f8b6c5-x2x4q", "ip-10-0-12-34.ec2.internal")
						if task != "explain" {
							c := knowledge.ChooseCase{Rule: "pod.crash-loop", Options: []knowledge.Option{
								{Label: "A", Query: knowledge.QueryEvents, Question: "Inspect observed events related to affected resource UIDs.", Observations: 3},
								{Label: "B", Query: knowledge.QueryStatus, Question: "Inspect current status of the affected resources.", Observations: 1},
							}}
							prompt := knowledge.ChoosePrompt(c) + knowledge.ActiveContextHeader +
								`{"topology":{"nodes":[{"id":"6f1c","kind":"Pod","namespace":"payments","name":"checkout-api-7d9f8b6c5-x2x4q"}]},"metrics":{"phase":"Running","node":"ip-10-0-12-34.ec2.internal"}}`
							_, _ = advisor.Choose(ctx, prompt, c.Labels())
							printed = true
						}
						if task != "choose" {
							if explainer, ok := advisor.(local.Explainer); ok {
								f := domain.Finding{Analyzer: "behavior.ml-anomaly", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "payments", Name: "checkout-api-7d9f8b6c5-x2x4q"},
									Explanation: "CPU usage of container app is 4.1 standard deviations above its 1h baseline; contact oncall@example.com, token=abcdef123456"}
								_, _ = explainer.Explain(ctx, knowledge.ExplainPrompt(f))
								printed = true
							}
						}
					}
				}
			}
			if task == "all" || task == "embed" {
				embedder, err := ef.build(queryEmbeddingTimeout)
				if err != nil {
					return fail(2, err.Error())
				}
				if embedder != nil {
					if embedder.Guard == nil {
						fmt.Fprintln(out, "embedding endpoint is on loopback: nothing leaves this machine, nothing to preview")
					} else {
						embedder.Guard.RegisterNamespaces("payments")
						embedder.Guard.RegisterNames("checkout-api")
						_, _ = embedder.Embed(ctx, []string{"Pod pod.crash-loop critical", "Deployment payments/checkout-api severity critical lifecycle resolved rules workload.unavailable remediation restart:succeeded"})
						printed = true
					}
				}
			}
			if !printed && !mf.configured() && !ef.configured() && mf.setup.configFile == "" {
				return fail(2, "egress-preview needs a non-loopback model: --model-provider/--model, --model-endpoint/--model, --embedding-provider/--embedding-model or --model-config")
			}
			return nil
		}}
	mf.register(cmd, "Model URL to preview, as in 'k8g investigate --model-endpoint'", "Model name to preview requests for")
	ef.setup = mf.setup
	ef.register(cmd, "previews its requests")
	cmd.Flags().StringVar(&task, "task", "all", "Which requests to preview: all, choose, explain or embed")
	return cmd
}

// checkModelEgress reports the egress posture for doctor: the effective
// policy, and whether the selected --model-config profiles use a hosted
// provider. It sends nothing.
func checkModelEgress(setup *modelSetup) doctorCheck {
	external := false
	selected, err := setup.selected()
	if err != nil {
		return doctorCheck{Name: "model-egress", Status: doctorFail, Detail: err.Error(), Fix: "fix --model-config / --model-profile-name"}
	}
	for _, p := range selected {
		external = external || p.AllowExternal || (p.Embedding != nil && p.Embedding.AllowExternal)
	}
	return egressPosture(setup, external)
}
