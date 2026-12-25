package console

import (
	"errors"
	"strings"
	"testing"
)

// fixingSource is a source whose collections fail and that knows what to
// do about the error, as the console's CLI source does.
type fixingSource struct{ *fakeSource }

func (fixingSource) Fix(err string) string {
	if strings.Contains(err, "context not found") {
		return "List contexts with 'kubectl config get-contexts' and pass one with --context, or unset a stale KUBECONFIG."
	}
	return ""
}

// A long collection error wraps at every size, paths included, so the
// whole message (its last path too) is on screen, never cut at the edge;
// the fix for it is shown under WHAT TO DO.
func TestCollectionFailedWrapsTheWholeMessage(t *testing.T) {
	const last = "/srv/platform-team/shared-configuration/clusters/kubeconfigs/missing-file.yaml"
	msg := `kubeconfig context not found: "dev-cluster" is not in the kubeconfig (read from /srv/platform-team/shared-configuration/clusters/kubeconfigs/dev-and-staging/config; missing: ` + last + `); 'kubectl config get-contexts' lists the contexts`
	for _, size := range [][2]int{{80, 24}, {60, 20}} {
		src := fixingSource{fixture(t)}
		src.scanErr = errors.New(msg)
		m := start(t, src, caps[0], size[0], size[1])
		checkFrame(t, m, size[0], size[1])
		var all strings.Builder
		for l := range strings.SplitSeq(stripStyle(view(m)), "\n") {
			if w := len([]rune(l)); w > size[0] {
				t.Fatalf("%dx%d: a line is wider than the terminal: %q", size[0], size[1], l)
			}
			if strings.Contains(l, "…") && strings.Contains(l, "/") {
				t.Fatalf("%dx%d: the message is cut: %q", size[0], size[1], l)
			}
			all.WriteString(strings.TrimSpace(l))
		}
		// The whole message is on the first screen; its fix may sit below
		// the fold on a small terminal: scroll to it.
		if first := strings.ReplaceAll(all.String(), " ", ""); !strings.Contains(first, strings.ReplaceAll(last+");", " ", "")) {
			t.Fatalf("%dx%d: the last path is not on the first screen:\n%s", size[0], size[1], view(m))
		}
		drive(t, m, key("end"))
		for l := range strings.SplitSeq(stripStyle(view(m)), "\n") {
			all.WriteString(strings.TrimSpace(l))
		}
		joined := all.String()
		for _, want := range []string{`"dev-cluster" is not in the kubeconfig`, "dev-and-staging/config;", last + ");", "lists the contexts", "kubectl config get-contexts", "unset a stale KUBECONFIG"} {
			// Wrapped pieces join without the line breaks.
			if !strings.Contains(strings.ReplaceAll(joined, " ", ""), strings.ReplaceAll(want, " ", "")) {
				t.Errorf("%dx%d: the screen lacks %q:\n%s", size[0], size[1], want, view(m))
			}
		}
		if t.Failed() {
			return
		}
	}
}
