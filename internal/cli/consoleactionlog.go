package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// consoleHistoryCommand shows or clears the console's action log, the
// same log as the console's Preferences > Action log.
func consoleHistoryCommand(out io.Writer, path *string) *cobra.Command {
	var clear bool
	cmd := &cobra.Command{Use: "history", Short: "Show or clear the console's action log: its last scans, investigations, commands and AI questions", Args: cobra.NoArgs,
		Long: `Shows the console's action log, newest first: each collection,
investigation, k8g command, AI question and AI test the console ran, when,
for how long and how it ended. It is the same log as Preferences > Action
log in the console.

The log keeps the newest 500 actions; older ones go first. It holds no
command output and no secret, only what ran and a short outcome. It is
yours to clear: --clear empties it, and the clearing is written to the
console audit log, which is never cleared.`,
		Example: `# The console's last actions
k8g console history
# As JSON (or -o yaml)
k8g console history -o json
# Empty the log
k8g console history --clear`,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := consoleSettingsPath(*path)
			if err != nil {
				return fail(2, err.Error())
			}
			hp := consolecfg.HistoryPath(p)
			if clear {
				if err := clearConsoleHistory(p, "cli"); err != nil {
					return fail(1, err.Error())
				}
				_, err := fmt.Fprintln(out, "console action log cleared: "+evidence.Safe(hp))
				return err
			}
			acts, skipped, err := consolecfg.ReadActions(hp)
			if err != nil {
				return fail(1, hp+": "+err.Error())
			}
			if format, _ := cmd.Flags().GetString("output"); format == "json" || format == "yaml" {
				if acts == nil {
					acts = []consolecfg.Action{}
				}
				return writeStructured(out, format, struct {
					File    string              `json:"file"`
					Skipped int                 `json:"skipped"`
					Actions []consolecfg.Action `json:"actions"`
				}{evidence.Safe(hp), skipped, acts})
			}
			return renderHistoryText(out, hp, acts, skipped)
		}}
	cmd.Flags().BoolVar(&clear, "clear", false, "Empty the action log (the clearing is audited)")
	return cmd
}

// clearConsoleHistory empties the action log next to the settings file
// at path and audits it.
func clearConsoleHistory(path, via string) error {
	if err := consolecfg.ClearActions(consolecfg.HistoryPath(path)); err != nil {
		return err
	}
	return consolecfg.Append(consolecfg.AuditPath(path), consolecfg.Entry{Actor: actor(), Event: "clear-history", File: consolecfg.HistoryPath(path), Via: via})
}

// renderHistoryText prints the log as the console shows it: days, then a
// line per action, newest first.
func renderHistoryText(out io.Writer, path string, acts []consolecfg.Action, skipped int) error {
	var caps tui.Caps
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	g := caps.G()
	var b strings.Builder
	b.WriteString("\n " + caps.Badge(tui.Fox, "K8G") + " " + caps.Paint(tui.Strong, "console action log") + "  " + caps.Paint(tui.Meta, evidence.Safe(path)) + "\n")
	b.WriteString("   " + caps.Paint(tui.Meta, fmt.Sprintf("%d kept, newest first; at most %d, past that the oldest go", len(acts), consolecfg.HistoryMax)) + "\n")
	if skipped > 0 {
		b.WriteString("   " + caps.Paint(tui.Warning, fmt.Sprintf("%d damaged lines skipped", skipped)) + "\n")
	}
	if len(acts) == 0 {
		b.WriteString("\n   " + caps.Paint(tui.Meta, "nothing logged yet") + "\n")
	}
	day := ""
	for i := len(acts) - 1; i >= 0; i-- {
		a := acts[i]
		t := a.Time.Local()
		if d := t.Format("Mon 02 Jan 2006"); d != day {
			day = d
			b.WriteString("\n " + caps.Paint(tui.Strong, d) + "\n")
		}
		mark, role := g.Check, tui.OK
		switch a.Status {
		case "failed", "timeout":
			mark, role = g.Cross, tui.Critical
		case "refused":
			mark, role = g.Cross, tui.Warning
		case "cancelled":
			mark, role = "-", tui.Meta
		}
		detail := a.Detail
		if a.Status != "ok" {
			detail = strings.TrimSuffix(a.Status+": "+detail, ": ")
		}
		what := []rune(a.What)
		if len(what) > 40 {
			what = append(what[:40-len([]rune(g.Ellipsis))], []rune(g.Ellipsis)...)
		}
		fmt.Fprintf(&b, " %s %s  %s %s%s  %s  %s\n", caps.Paint(tui.Meta, "│"), caps.Paint(tui.Meta, t.Format("15:04:05")), caps.Paint(role, mark),
			caps.Paint(tui.Keyword, fmt.Sprintf("%-11s", a.Kind)), fmt.Sprintf("%-40s", string(what)), caps.Paint(tui.Meta, fmt.Sprintf("%7s", humanTook(a))), caps.Paint(role, detail))
	}
	_, err := io.WriteString(out, b.String()+"\n")
	return err
}

// humanTook is an action's duration, short.
func humanTook(a consolecfg.Action) string {
	d := a.Took()
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d.Minutes() < 1:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}
