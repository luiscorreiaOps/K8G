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
			// Times in the console's own zone (display.timezone).
			loc := time.Local
			if s, _, err := consolecfg.Load(p); err == nil {
				loc = s.Display.Location()
			}
			return renderHistoryText(out, hp, acts, skipped, loc)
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

// renderHistoryText prints the log as the console shows it: a log line
// per action, newest first.
func renderHistoryText(out io.Writer, path string, acts []consolecfg.Action, skipped int, loc *time.Location) error {
	var caps tui.Caps
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	var b strings.Builder
	b.WriteString("\n " + caps.Badge(tui.Fox, "K8G") + " " + caps.Paint(tui.Strong, "console action log") + "  " + caps.Paint(tui.Meta, evidence.Safe(path)) + "\n")
	b.WriteString("   " + caps.Paint(tui.Meta, fmt.Sprintf("%d kept, newest first; at most %d, past that the oldest go", len(acts), consolecfg.HistoryMax)) + "\n")
	if skipped > 0 {
		b.WriteString("   " + caps.Paint(tui.Warning, fmt.Sprintf("%d damaged lines skipped", skipped)) + "\n")
	}
	if len(acts) == 0 {
		b.WriteString("\n   " + caps.Paint(tui.Meta, "nothing logged yet") + "\n")
	}
	if len(acts) > 0 {
		b.WriteString("\n")
	}
	// The console's log line: time, level, key=value fields.
	for i := len(acts) - 1; i >= 0; i-- {
		a := acts[i]
		role := map[string]tui.Role{"INFO": tui.Info, "WARN": tui.Warning, "ERROR": tui.Critical}[a.Level()]
		parts := []string{caps.Paint(tui.Meta, a.LogTime(loc)), caps.Paint(role, fmt.Sprintf("%-5s", a.Level()))}
		var fields []string
		for _, f := range a.LogFields() {
			v, vr := evidence.Safe(f.Value), tui.Plain
			switch f.Key {
			case "action":
				vr, v = tui.Keyword, fmt.Sprintf("%-11s", v)
			case "status", "result":
				if a.Status != "ok" {
					vr = role
				}
			}
			fields = append(fields, caps.Paint(tui.Meta, f.Key+"=")+caps.Paint(vr, v))
		}
		b.WriteString(" " + strings.Join(parts, "  ") + "  " + strings.Join(fields, " ") + "\n")
	}
	_, err := io.WriteString(out, b.String()+"\n")
	return err
}
