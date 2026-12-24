package cli

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// coverageSnapshot is the replay snapshot scoped to two namespaces, with
// lists forbidden in the second.
func coverageSnapshot(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(replayFile)
	if err != nil {
		t.Fatal(err)
	}
	var b domain.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Namespace = "demo,payments-core"
	for i := range b.Coverage {
		b.Coverage[i].Namespace = b.Namespace
	}
	b.Coverage = append(b.Coverage, domain.Coverage{Resource: "/v1, Resource=secrets-probe", Namespace: b.Namespace, Status: "partial", Reason: "forbidden", Pages: 1, IncompleteNamespaces: []string{"payments-core"}})
	if len(b.Coverage) > 0 {
		b.Coverage[0].Status, b.Coverage[0].Reason, b.Coverage[0].IncompleteNamespaces = "partial", "forbidden", []string{"payments-core"}
	}
	out, _ := json.Marshal(b)
	p := filepath.Join(t.TempDir(), "snapshot.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func hostedAskArgs(t *testing.T, m *fakeModelServer, ca string, args ...string) []string {
	t.Helper()
	_, port, _ := net.SplitHostPort(m.srv.Listener.Addr().String())
	host := "localhost:" + port
	return append(args, "--model-provider", "openai-compatible", "--model-endpoint", "https://"+host+"/v1", "--model", "hosted-model",
		"--model-allow-external", "--model-allowed-host", host, "--model-tls-trust-file", ca, "--model-api-key-env", "K8G_TEST_MODEL_KEY")
}

// TestCoverageQuestionsNeverSendANamespaceInClear: every namespace of
// the scope and of each list, complete or not, is pseudonymized.
func TestCoverageQuestionsNeverSendANamespaceInClear(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	m, ca := newHostedModel(t, "Pods are not readable in one namespace.")
	code, out, errOut := runK8G(t, hostedAskArgs(t, m, ca, "ask", "coverage/gaps", "--file", coverageSnapshot(t))...)
	if code != 0 {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	reqs := m.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests: %d", len(reqs))
	}
	for _, name := range []string{"payments-core", "demo,", `demo"`, "namespace demo", "fixture-cluster"} {
		if strings.Contains(reqs[0], name) {
			t.Errorf("%q reached the hosted model:\n%s", name, reqs[0])
		}
	}
	if !strings.Contains(reqs[0], "forbidden") {
		t.Fatalf("the coverage was not sent: %s", reqs[0])
	}
}

// TestCoverageQuestionsRefuseADeniedNamespace: a denied namespace in the
// scope or in a list refuses the question before any request.
func TestCoverageQuestionsRefuseADeniedNamespace(t *testing.T) {
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	for _, deny := range []string{"payments-*", "demo"} {
		isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"deniedNamespaces":["`+deny+`"]}`)
		m, ca := newHostedModel(t, "answer")
		code, out, errOut := runK8G(t, hostedAskArgs(t, m, ca, "ask", "coverage/gaps", "--file", coverageSnapshot(t))...)
		if code == 0 || !strings.Contains(errOut, "egress policy denies") {
			t.Fatalf("%s: %d %s %s", deny, code, out, errOut)
		}
		if n := len(m.requests()); n != 0 {
			t.Fatalf("%s: %d request(s) sent", deny, n)
		}
	}
}
