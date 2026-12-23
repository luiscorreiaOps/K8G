package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// renderRecentChanges writes the "Recent changes" section of investigate's
// text output. Lines carry no tabs so the findings table that follows keeps
// its own column alignment. An empty list is reported as "none found in the
// collected evidence", never as "nothing changed".
func renderRecentChanges(w io.Writer, rc domain.RecentChanges) {
	root := evidence.Safe(rc.Root.Kind + "/" + rc.Root.Namespace + "/" + rc.Root.Name)
	fmt.Fprintf(w, "Recent changes, reconstructed from collected evidence, from %s to the first failure signal of %s at %s (window %s; timing only, not causal proof):\n", rc.WindowStart, root, rc.FirstFailureAt, rc.Window)
	if len(rc.Changes) == 0 {
		fmt.Fprintln(w, "  none found in the collected evidence for this window")
	}
	for _, c := range rc.Changes {
		before := time.Duration(c.BeforeFailureSeconds) * time.Second
		line := fmt.Sprintf("  %s  %s before  %s %s: %s", c.At, before, c.Resource.Kind, c.Resource.Name, c.Summary)
		if len(c.Containers) > 0 {
			var parts []string
			for _, ct := range c.Containers {
				parts = append(parts, fmt.Sprintf("%s (restarts %d)", ct.Name, ct.Restarts))
			}
			line += "; containers " + strings.Join(parts, ", ")
		}
		fmt.Fprintln(w, evidence.Safe(line))
	}
	if rc.Truncated {
		fmt.Fprintln(w, "  (older changes omitted)")
	}
	for _, c := range rc.Context {
		fmt.Fprintln(w, evidence.Safe("  context: "+c))
	}
	for _, l := range rc.Limitations {
		fmt.Fprintln(w, evidence.Safe("  limitation: "+l))
	}
	fmt.Fprintln(w)
}
