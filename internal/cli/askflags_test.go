package cli

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/sre/correlate/fixture"
)

func TestAskRefusesFlagsTheQuestionDoesNotUse(t *testing.T) {
	file := shopFile(t, fixture.Options{Pods: 10, Failing: 2})
	m := newLoopbackModel(t, "Node node-3 is under memory pressure [E1].")
	model := []string{"--model-endpoint", m.srv.URL, "--model", "fake-model"}
	dir := t.TempDir()
	db, sreFile := filepath.Join(dir, "k8g.db"), filepath.Join(dir, "sre.yaml")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		// --text routes to a question; the flags of one question are not used.
		{"text with --rule", []string{"--text", "checkout caiu", "--rule", "pod.crash-loop"}, "--rule is for finding questions (the finding's rule, when its resource has several), not for --text"},
		{"text with --with", []string{"--text", "checkout caiu", "--with", "node/node-3"}, "--with is for selection/correlation (the members and the other resource), not for --text"},
		{"text with -l", []string{"--text", "checkout caiu", "-l", "app=checkout"}, "--selector is for selection/correlation"},
		{"text with --period", []string{"--text", "checkout caiu", "--period", "current"}, "--period is for sla questions (the SLA period), not for --text"},
		// SLO, SLA, case and rightsize flags were accepted on the wrong question.
		{"period on rightsize", []string{"workload/rightsize", "shop/deployment/checkout", "--period", "previous"}, "--period is for sla questions (the SLA period), not for workload/rightsize"},
		{"period on case", []string{"case/handoff", "inc-1", "--period", "previous"}, "--period is for sla questions (the SLA period), not for case/handoff"},
		{"period on slo", []string{"slo/burn", "checkout-availability", "--period", "previous"}, "--period is for sla questions (the SLA period), not for slo/burn"},
		{"sre-file on case", []string{"case/handoff", "inc-1", "--sre-file", sreFile}, "--sre-file is for slo and sla questions (the declarations and their evaluation), not for case/handoff"},
		{"sre-file on rightsize", []string{"workload/rightsize", "shop/deployment/checkout", "--sre-file", sreFile}, "--sre-file is for slo and sla questions (the declarations and their evaluation), not for workload/rightsize"},
		{"prometheus-url on finding", []string{"finding/explain", "shop/pod/checkout-7d9-00000", "--prometheus-url", "http://127.0.0.1:9"}, "--prometheus-url is for slo and sla questions"},
		{"prometheus-endpoint on finding", []string{"finding/explain", "shop/pod/checkout-7d9-00000", "--prometheus-endpoint", "http://127.0.0.1:9"}, "--prometheus-endpoint is for workload/rightsize (its usage history), not for finding/explain"},
		{"prometheus-endpoint on slo", []string{"slo/burn", "checkout-availability", "--prometheus-endpoint", "http://127.0.0.1:9"}, "--prometheus-endpoint is for workload/rightsize (its usage history), not for slo/burn"},
		{"plaintext credentials on why-down", []string{"workload/why-down", "shop/deployment/checkout", "--allow-plaintext-credentials"}, "--allow-plaintext-credentials is for workload/rightsize, slo and sla questions (a credential header over plain http to Prometheus), not for workload/why-down"},
		{"plaintext credentials on case", []string{"case/handoff", "inc-1", "--allow-plaintext-credentials=false"}, "--allow-plaintext-credentials is for workload/rightsize, slo and sla questions"},
		{"db on rightsize", []string{"workload/rightsize", "shop/deployment/checkout", "--db", db}, "--db is for case, slo and sla questions, not for workload/rightsize"},
		{"db on coverage with tools off", []string{"coverage/gaps", "--db", db, "--ai-tools", "off"}, "--db is for case, slo and sla questions and the AI's case tools, when a model answers with AI tools on (not with no model, ai.answers off or --ai-tools off), not for coverage/gaps"},
		{"file on case", []string{"case/handoff", "inc-1", "--file", file}, "--file is for questions about a snapshot (a saved evidence file instead of collecting), not for case/handoff"},
		{"file on sla", []string{"sla/risk", "checkout-gold", "--file", file}, "--file is for questions about a snapshot"},
		{"selection flag on finding", []string{"finding/explain", "shop/pod/checkout-7d9-00000", "--owner", "deployment/checkout"}, "--owner is for selection/correlation (the members and the other resource), not for finding/explain"},
		{"limit on why-down", []string{"workload/why-down", "shop/deployment/checkout", "--limit", "5"}, "--limit is for selection/correlation"},
		{"rule on selection", []string{"selection/correlation", "-l", "app=checkout", "--with", "node/node-3", "--rule", "pod.crash-loop"}, "--rule is for finding questions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A snapshot question reads the saved file, never a cluster, even
			// if the flag were not refused.
			args := append(append([]string{"ask"}, tc.args...), model...)
			if !slices.Contains(tc.args, "--file") && !slices.Contains([]string{"case/handoff", "slo/burn", "sla/risk"}, tc.args[0]) {
				args = append(args, "--file", file)
			}
			code, out, errOut := runK8G(t, args...)
			if code != 2 || !strings.Contains(errOut, tc.want) {
				t.Fatalf("exit %d, want 2 with %q:\n%s%s", code, tc.want, errOut, out)
			}
		})
	}
	// why-down without a model is answered by K8G's rules: --db serves no
	// AI tool there.
	code, _, errOut := runK8G(t, "ask", "workload/why-down", "shop/deployment/checkout", "--file", file, "--db", db)
	if code != 2 || !strings.Contains(errOut, "--db is for case, slo and sla questions and the AI's case tools") || !strings.Contains(errOut, "not for workload/why-down") {
		t.Fatalf("why-down without a model with --db: %d %s", code, errOut)
	}
	if n := len(m.requests()); n != 0 {
		t.Fatalf("a refused flag sent %d request(s) to the model", n)
	}
	// The flags a question uses are still accepted.
	code, _, errOut = runK8G(t, append([]string{"ask", "finding/explain", "demo/pod/pending", "--rule", "pod.pending", "--file", replayFile}, model...)...)
	if code != 0 {
		t.Fatalf("finding with --rule: %d %s", code, errOut)
	}
	code, _, errOut = runK8G(t, "ask", "workload/why-down", "shop/deployment/checkout", "--file", file, "--language", "pt-BR")
	if code != 0 {
		t.Fatalf("why-down with --file and --language: %d %s", code, errOut)
	}
}
