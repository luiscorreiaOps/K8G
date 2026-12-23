package local

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
)

const groundingContext = "Resource: Deployment/shop/checkout. Restart count anomaly. Runbook: https://runbooks.example.internal/crash-loop#steps"

func TestGroundExplanationDropsAFabricatedURL(t *testing.T) {
	for _, note := range []string{
		"See https://docs.example.org/fix-crash for the fix.",
		"Details at (http://10.0.0.1:8080/debug).",
		"Check www.example.net/oom first.",
		"Compare with ftp://mirror.example.com/x",
	} {
		got, reason := GroundExplanation(note, groundingContext)
		if got != "" || reason != GroundingUngroundedURL {
			t.Errorf("%q: got %q, %q", note, got, reason)
		}
	}
}

func TestGroundExplanationKeepsAURLFromTheContext(t *testing.T) {
	note := "Restarts track the crash-loop pattern; follow https://runbooks.example.internal/crash-loop#steps."
	if got, reason := GroundExplanation(note, groundingContext); got != note || reason != "" {
		t.Fatalf("got %q, %q", got, reason)
	}
	// A longer URL that only starts with the context's is not grounded.
	if got, _ := GroundExplanation("see https://runbooks.example.internal/crash-loop#steps/../admin", groundingContext); got != "" {
		t.Fatalf("an extended URL passed: %q", got)
	}
}

func TestGroundExplanationDropsMutatingCommands(t *testing.T) {
	for _, note := range []string{
		"Run kubectl delete pod x to recover.",
		"Try `kubectl -n shop rollout restart deploy/checkout`.",
		"kubectl rollout undo deployment/checkout may help",
		"Use kubectl --context prod scale deploy/checkout --replicas=0",
		"kubectl apply -f fix.yaml",
		"kubectl patch deploy checkout -p '{}'",
		"KUBECTL EDIT deploy/checkout",
		"then /usr/local/bin/kubectl drain node-1",
		"kubectl cordon node-1; kubectl taint nodes node-1 k=v:NoSchedule",
		"kubectl label pod x a=b",
		"kubectl annotate pod x a=b",
		"kubectl set image deploy/checkout app=img:2",
		"kubectl exec -it x -- sh",
		"kubectl cp x:/tmp/a .",
		"kubectl create job manual --from=cronjob/x",
		"kubectl replace --force -f x.yaml",
		"oc delete pod x",
		"oc adm drain node-1",
		"helm upgrade checkout ./chart",
		"helm rollback checkout 3",
		"helm install x y",
		"helm uninstall checkout",
	} {
		got, reason := GroundExplanation(note, groundingContext)
		if got != "" || reason != GroundingMutatingCommand {
			t.Errorf("%q: got %q, %q", note, got, reason)
		}
	}
}

func TestGroundExplanationKeepsBenignMentions(t *testing.T) {
	for _, note := range []string{
		"The pod was deleted by the eviction and rescheduled.",
		"Restarts began after the deployment was scaled and patched.",
		"Compare with kubectl describe pod x and kubectl get events.",
		"kubectl rollout status deploy/checkout shows the rollout progress.",
		"kubectl -n shop logs x --previous shows the crash.",
		"The helm chart sets a 256Mi limit.",
		"oc get pods lists the restarts.",
		"Memory grows until the OOM kill; review the limit.",
	} {
		if got, reason := GroundExplanation(note, groundingContext); got != note || reason != "" {
			t.Errorf("%q: got %q, %q", note, got, reason)
		}
	}
}

func TestExplainDropsAnUngroundedNoteAndWarnsOnce(t *testing.T) {
	body, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": "Run kubectl delete pod checkout-1 to clear it."}}}})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer server.Close()
	var logs bytes.Buffer
	ctx := logx.WithLogger(context.Background(), logx.New(&logs, logx.Options{}))
	a := Advisor{Endpoint: server.URL, Model: "test", Timeout: time.Second}
	for i := 0; i < 2; i++ {
		text, err := a.Explain(ctx, "Resource: Pod a/b/c. restart count anomaly")
		if err != nil || text != "" {
			t.Fatalf("expected the note dropped without error, got %q, %v", text, err)
		}
	}
	if n := strings.Count(logs.String(), "grounding check (mutating-command)"); n != 1 {
		t.Fatalf("expected one rate-limited warning, got %d: %s", n, logs.String())
	}
	if strings.Contains(logs.String(), "checkout-1") {
		t.Fatalf("the warning leaked the note: %s", logs.String())
	}
}
