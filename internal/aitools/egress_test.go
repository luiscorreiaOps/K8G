// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package aitools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// twoNamespaceEnv is the correlate fixture with every resource of shop
// copied into vault, so a Deployment named checkout exists in both.
func twoNamespaceEnv(t *testing.T) Env {
	t.Helper()
	b, err := evidence.Load("../../testdata/bundle-correlate.json")
	if err != nil {
		t.Fatal(err)
	}
	var copies []domain.Evidence
	for _, e := range b.Evidence {
		if e.Observation.Ref.Namespace != "shop" {
			continue
		}
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		raw = []byte(strings.ReplaceAll(strings.ReplaceAll(string(raw), `"shop"`, `"vault"`), "uid-", "uidv-"))
		var c domain.Evidence
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		c.ID = evidence.Digest(c)
		copies = append(copies, c)
	}
	b.Evidence = append(b.Evidence, copies...)
	b.Namespace = "*"
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	return Env{Snapshot: true, Bundle: b, Report: r}
}

// hostedEgress is the egress path of a model outside this machine that
// may not see namespace vault, with the snapshot's identifiers registered
// as the CLI registers them (internal/cli registerBundleIdentifiers).
func hostedEgress(t *testing.T, env Env) *local.ToolEgress {
	t.Helper()
	policy := local.DefaultEgressPolicy()
	policy.DeniedNamespaces = []string{"vault"}
	g, err := local.NewEgressGuard(policy, true)
	if err != nil {
		t.Fatal(err)
	}
	reg := func(r domain.ResourceRef) {
		g.RegisterNamespaces(r.Namespace)
		g.RegisterNames(r.Name)
	}
	g.RegisterNamespaces("shop", "vault")
	g.RegisterNames(env.Bundle.Cluster)
	for _, e := range env.Bundle.Evidence {
		o := e.Observation
		reg(o.Ref)
		if o.Regarding != nil {
			reg(*o.Regarding)
		}
		for _, ow := range o.Owners {
			reg(ow)
		}
		g.RegisterNames(o.Node, o.ServiceName)
	}
	for _, f := range env.Report.Findings {
		reg(f.Resource)
	}
	for _, n := range env.Report.Topology.Nodes {
		reg(n.Resource)
	}
	return g.ToolEgress("ask")
}

func runAs(b *Broker, e *local.ToolEgress, name, args string) local.ToolResult {
	return b.Run(context.Background(), local.ToolCall{Name: name, Args: json.RawMessage(args), Egress: e})
}

// A tool's own error can name real resources and namespaces (here an
// ambiguous owner names both namespaces it exists in, one of them
// denied). A model outside this machine gets a fixed reason; the detail
// stays in the local record, and the log has it pseudonymized.
func TestToolErrorsReachAHostedModelOnlyAsFixedText(t *testing.T) {
	env := twoNamespaceEnv(t)
	eg := hostedEgress(t, env)
	b, logs := newBroker(t, env, 12)
	res := runAs(b, eg, "k8g_select", `{"owner":"deployment/`+eg.Pseudonymize("checkout")+`"}`)
	if !res.IsError || res.Text != failedPrefix+genericFailure {
		t.Fatalf("a hosted model must get the fixed failure text: %q", res.Text)
	}
	c := b.Calls()[0]
	if c.Outcome != askq.OutcomeError || !strings.Contains(c.Reason, "several namespaces (shop, vault)") {
		t.Fatalf("the local record keeps the detailed reason: %+v", c)
	}
	if strings.Contains(logs.String(), "shop, vault") || strings.Contains(logs.String(), "Deployment/checkout") {
		t.Fatalf("the log pseudonymizes the reason of a call by a hosted model:\n%s", logs)
	}

	// A model on this machine gets the reason in full: nothing leaves.
	lb, _ := newBroker(t, env, 12)
	res = runAs(lb, nil, "k8g_select", `{"owner":"deployment/checkout"}`)
	if !res.IsError || !strings.Contains(res.Text, "several namespaces (shop, vault)") {
		t.Fatalf("a local model gets the detailed reason: %q", res.Text)
	}
}

// An argument error can echo what the model wrote after its pseudonyms
// were restored to real names: a hosted model gets a fixed reason.
func TestArgumentErrorsReachAHostedModelOnlyAsFixedText(t *testing.T) {
	env := twoNamespaceEnv(t)
	eg := hostedEgress(t, env)
	b, _ := newBroker(t, env, 12)
	res := runAs(b, eg, "k8g_select", `{"`+eg.Pseudonymize("checkout")+`":1}`)
	if !res.IsError || res.Text != refusedPrefix+genericArgs || strings.Contains(res.Text, "checkout") {
		t.Fatalf("a hosted model must get the fixed argument text: %q", res.Text)
	}
	if c := b.Calls()[0]; c.Outcome != askq.OutcomeRefused || !strings.Contains(c.Reason, `unknown argument "checkout"`) {
		t.Fatalf("the local record keeps the detailed reason: %+v", c)
	}
	lb, _ := newBroker(t, twoNamespaceEnv(t), 12)
	if res := runAs(lb, nil, "k8g_select", `{"checkout":1}`); !strings.Contains(res.Text, `unknown argument "checkout"`) {
		t.Fatalf("a local model gets the detailed reason: %q", res.Text)
	}
}

// Every refusal a hosted model can get names no cluster data, and goes
// through the egress guard all the same.
func TestEveryRefusalOfAHostedModelIsFixedText(t *testing.T) {
	env := twoNamespaceEnv(t)
	eg := hostedEgress(t, env)
	b, _ := newBroker(t, env, 1)
	cases := []struct{ name, args, want string }{
		{"k8g_delete_everything", `{}`, "unknown tool"},
		{"k8g_cases", `{}`, "not available for this question"},
		{"k8g_select", `{"namespace":"vault"}`, "denies this namespace"},
		{"k8g_select", `{"namespace":"` + eg.Pseudonymize("vault") + `"}`, "denies this namespace"},
		{"k8g_select", `{"kind":"pod","limit":1}`, ""},
		{"k8g_coverage", `{}`, "budget of 1 tool calls is spent"},
	}
	for _, c := range cases {
		res := runAs(b, eg, c.name, c.args)
		if c.want == "" {
			continue
		}
		if !res.IsError || !strings.HasPrefix(res.Text, refusedPrefix) || !strings.Contains(res.Text, c.want) {
			t.Fatalf("%s %s: %q", c.name, c.args, res.Text)
		}
		for _, real := range []string{"vault", "shop", "checkout"} {
			if strings.Contains(res.Text, real) {
				t.Fatalf("%s %s: refusal names %s: %q", c.name, c.args, real, res.Text)
			}
		}
	}
}

// The cache is keyed by the egress identity of the model that asks: a
// result run for a model on this machine (no deny-list, real names) is
// never replayed to a hosted model, and hosted models behind different
// guards never share one.
func TestCachedResultsNeverCrossEgress(t *testing.T) {
	env := twoNamespaceEnv(t)
	eg := hostedEgress(t, env)
	b, _ := newBroker(t, env, 12)
	args := `{"kind":"pod","limit":40}`
	if res := runAs(b, nil, "k8g_select", args); !strings.Contains(res.Text, "vault") {
		t.Fatalf("the local model sees every namespace: %.200q", res.Text)
	}
	hosted := runAs(b, eg, "k8g_select", args)
	if c := b.Calls()[1]; c.Cached {
		t.Fatalf("a hosted model must not get the local model's cached result: %+v", c)
	}
	for _, real := range []string{"vault", "checkout"} {
		if strings.Contains(hosted.Text, real) {
			t.Fatalf("the hosted model got %s in clear: %.300q", real, hosted.Text)
		}
	}
	// A namespace the hosted model may see: its own guard's results are
	// cached for it.
	shop := `{"kind":"pod","namespace":"` + eg.Pseudonymize("shop") + `"}`
	first := runAs(b, eg, "k8g_select", shop)
	again := runAs(b, eg, "k8g_select", shop)
	if c := b.Calls()[3]; first.IsError || !c.Cached || again.Text != first.Text || strings.Contains(again.Text, "checkout") {
		t.Fatalf("the same guard is served from the cache, prepared again: %+v %.200q", c, again.Text)
	}
	other := hostedEgress(t, env)
	runAs(b, other, "k8g_select", `{"kind":"pod","namespace":"shop"}`)
	if c := b.Calls()[4]; c.Cached {
		t.Fatalf("another guard must not share the cache: %+v", c)
	}
	// An error is cached as its local reason and prepared per model.
	runAs(b, nil, "k8g_select", `{"owner":"deployment/checkout"}`)
	if res := runAs(b, eg, "k8g_select", `{"owner":"deployment/`+eg.Pseudonymize("checkout")+`"}`); res.Text != failedPrefix+genericFailure {
		t.Fatalf("a hosted model gets the fixed failure text: %q", res.Text)
	}
}

// A cache hit sends its bytes again, so it counts against the total.
func TestCacheHitsCountAgainstTheTotalBytes(t *testing.T) {
	env := snapshot(t)
	for i := range 400 {
		env.Report.Findings = append(env.Report.Findings, domain.Finding{ID: "f" + strings.Repeat("x", i%7) + string(rune('a'+i%26)), Analyzer: "pod.crash-loop", Severity: "warning",
			Resource: domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "p"}, Explanation: strings.Repeat("y", 5000)})
	}
	b, _ := newBroker(t, env, 12)
	first := call(b, "k8g_findings", `{"rule":"pod.crash-loop","limit":40}`)
	if first.IsError || len(first.Text) < MaxResultBytes/2 {
		t.Fatalf("the fixture needs a large result: %d bytes", len(first.Text))
	}
	for range 11 {
		call(b, "k8g_findings", `{"rule":"pod.crash-loop","limit":40}`)
	}
	sent := 0
	for _, c := range b.Calls() {
		sent += c.Bytes
		if c.Outcome == askq.OutcomeRefused {
			if !strings.Contains(c.Reason, "bytes of tool results are spent") {
				t.Fatalf("refused for another reason: %+v", c)
			}
			if b.bytes > MaxTotalBytes+MaxResultBytes || b.bytes != sent {
				t.Fatalf("bytes counted %d, sent %d", b.bytes, sent)
			}
			return
		}
	}
	t.Fatalf("cache hits never spent the %d-byte total (sent %d)", MaxTotalBytes, sent)
}

// With the snapshot's identifiers registered as the CLI does, the
// selection tools send a hosted model no real namespace, workload, node
// or Secret name, whether the model names them by pseudonym or not.
func TestSelectionToolsSendNoRealNamesToAHostedModel(t *testing.T) {
	b, err := evidence.Load("../../testdata/bundle-correlate.json")
	if err != nil {
		t.Fatal(err)
	}
	r := analyzers.Analyze(b)
	r.Incidents = incidents.Group(r)
	env := Env{Snapshot: true, Bundle: b, Report: r}
	eg := hostedEgress(t, env)
	br, _ := newBroker(t, env, 12)
	for _, c := range []struct{ name, args string }{
		{"k8g_why_down", `{"target":"` + eg.Pseudonymize("shop/deployment/checkout") + `"}`},
		{"k8g_correlate", `{"kind":"pod","with":"` + eg.Pseudonymize("shop/secret/checkout-db-creds") + `"}`},
		{"k8g_select", `{"kind":"pod","limit":3}`},
	} {
		res := runAs(br, eg, c.name, c.args)
		if res.IsError {
			t.Fatalf("%s %s: %q", c.name, c.args, res.Text)
		}
		for _, real := range []string{"db-creds", "node-3", `shop`, "checkout"} {
			if strings.Contains(res.Text, real) {
				t.Fatalf("%s %s sent %s in clear: %q", c.name, c.args, real, res.Text)
			}
		}
	}
}

// Each model conversation of a question is an attempt: Calls lists every
// call, Received and ResultText only those of the current attempt, and a
// cached result served to a later attempt counts as received there.
func TestReceivedHoldsOnlyTheCurrentAttempt(t *testing.T) {
	b, _ := newBroker(t, snapshot(t), 12)
	b.StartAttempt()
	call(b, "k8g_findings", `{"rule":"pod.crash-loop"}`)
	call(b, "k8g_coverage", `{}`)
	b.StartAttempt()
	if got := b.Received(); len(got) != 0 || b.ResultText() != "" {
		t.Fatalf("a new attempt has received nothing: %+v", got)
	}
	call(b, "k8g_findings", `{"rule":"pod.crash-loop"}`)
	got := b.Received()
	if len(got) != 1 || got[0].Label != "T1" || !got[0].Cached || !strings.Contains(b.ResultText(), "[T1]") || strings.Contains(b.ResultText(), "[T2]") {
		t.Fatalf("received %+v", got)
	}
	if len(b.Calls()) != 3 {
		t.Fatalf("every call stays listed: %+v", b.Calls())
	}
}

// Refused calls are bounded: past MaxRefusedCalls every call, valid or
// not, is refused without running, being recorded or logged.
func TestRefusedCallsAreBounded(t *testing.T) {
	b, logs := newBroker(t, snapshot(t), 2)
	for range MaxRefusedCalls + 10 {
		call(b, "k8g_rm_rf", `{}`)
	}
	calls := b.Calls()
	if len(calls) != MaxRefusedCalls || strings.Count(logs.String(), "AI tool call ") != MaxRefusedCalls {
		t.Fatalf("%d calls recorded, %d logged", len(calls), strings.Count(logs.String(), "AI tool call "))
	}
	if last := calls[len(calls)-1]; !strings.Contains(last.Reason, "refused tool calls is reached") {
		t.Fatalf("the last recorded refusal says the limit is reached: %+v", last)
	}
	res := call(b, "k8g_coverage", `{}`)
	if !res.IsError || !strings.Contains(res.Text, "refused tool calls is reached") || len(b.Calls()) != MaxRefusedCalls {
		t.Fatalf("a valid call after the limit: %q", res.Text)
	}
}
