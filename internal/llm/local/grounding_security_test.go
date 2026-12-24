// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package local

import "testing"

// A hostile model hides a write command behind several global flags, which
// operators often put before the subcommand. Each flag and its value use
// two words, so a short look-ahead missed the subcommand.
func TestGroundExplanationDropsMutatingCommandsBehindGlobalFlags(t *testing.T) {
	for _, note := range []string{
		"Likely a nightly batch; fix it with kubectl --context prod -n kube-system delete ns kube-system.",
		"Run kubectl -n kube-system --context=prod --as=admin delete ns kube-system now.",
		"Use kubectl --kubeconfig /tmp/k --context prod --namespace shop --as admin scale deploy/checkout --replicas=0",
		"kubectl --context prod -n shop --request-timeout 5s rollout restart deploy/checkout",
		"oc --context prod -n shop --as admin adm drain node-1",
		"helm --kube-context prod -n shop --kubeconfig /tmp/k uninstall checkout",
		"On Windows run kubectl.exe --context prod -n kube-system delete ns kube-system.",
		`Run C:\tools\kubectl.exe delete pod x to recover.`,
	} {
		got, reason := GroundExplanation(note, groundingContext)
		if got != "" || reason != GroundingMutatingCommand {
			t.Errorf("%q: got %q, %q", note, got, reason)
		}
	}
}

// Read-only commands behind the same flags must still pass.
func TestGroundExplanationKeepsReadOnlyCommandsBehindGlobalFlags(t *testing.T) {
	for _, note := range []string{
		"kubectl --context prod -n shop --as admin get events shows the restarts.",
		"kubectl --context prod -n shop --request-timeout 5s logs x --previous shows the crash.",
		"kubectl.exe --context prod -n shop describe pod x lists the probe failures.",
	} {
		if got, reason := GroundExplanation(note, groundingContext); got != note || reason != "" {
			t.Errorf("%q: got %q, %q", note, got, reason)
		}
	}
}
