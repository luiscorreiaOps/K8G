package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// consoleSettingsCommand shows and changes the console settings from the
// shell, with the same validation and audit as the Settings screen. Only
// the console reads the file: these settings never change another
// command.
func consoleSettingsCommand(out io.Writer, path *string) *cobra.Command {
	root := &cobra.Command{Use: "settings", Short: "Show or change the console's own settings (its AI model and display)",
		Long: `Shows and changes the settings of 'k8g console': the AI model it asks,
how its answers work and how it draws. They are the same settings as the
console's Preferences screen (the p key), with the same checks and the same
audit log.

The file is console-only: no other k8g command reads it, so nothing set
here changes the CLI. It never holds a key: name the environment
variable that holds it (ai.key-env) or a private key file (ai.key-file,
mode 0600, yours). The file is written atomically with mode 0600, and
refused when it is a link, belongs to another account or others can
write it.

See docs/console.md.`,
		Example: `# Show every setting and where its value comes from
k8g console settings show
# The same as JSON (or -o yaml)
k8g console settings show -o json
# Use a model on this machine
k8g console settings set ai.endpoint http://127.0.0.1:11434
k8g console settings set ai.model qwen2.5:7b
# A hosted provider, its key read from an environment variable
k8g console settings set ai.provider gemini
k8g console settings set ai.key-env GEMINI_API_KEY
k8g console settings set ai.allow-external on
# Back to the default
k8g console settings unset ai.allow-external
# Times in Brasília time
k8g console settings set display.timezone America/Sao_Paulo
# Every setting back to its default
k8g console settings reset --yes`}
	open := func() (string, consolecfg.Settings, error) {
		p, err := consoleSettingsPath(*path)
		if err != nil {
			return "", consolecfg.Settings{}, fail(2, err.Error())
		}
		s, _, err := consolecfg.Load(p)
		if err != nil {
			return "", s, fail(2, p+": "+err.Error())
		}
		return p, s, nil
	}
	show := &cobra.Command{Use: "show", Short: "Show every console setting, its value and where it comes from", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			p, s, err := open()
			if err != nil {
				return err
			}
			// -o is the root's persistent flag, validated there.
			if format, _ := cmd.Flags().GetString("output"); format == "json" || format == "yaml" {
				return writeStructured(out, format, settingsView(p, &s))
			}
			return renderSettingsText(out, p, &s)
		}}
	set := &cobra.Command{Use: "set SETTING VALUE", Short: "Change one console setting, validated and audited", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, s, err := open()
			if err != nil {
				return err
			}
			msg, err := changeSetting(p, &s, args[0], args[1], false, "cli")
			if err != nil {
				return fail(2, err.Error())
			}
			_, err = fmt.Fprintln(out, evidence.Safe(msg))
			return err
		}}
	unset := &cobra.Command{Use: "unset SETTING", Short: "Return one console setting to its default", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, s, err := open()
			if err != nil {
				return err
			}
			msg, err := changeSetting(p, &s, args[0], "", true, "cli")
			if err != nil {
				return fail(2, err.Error())
			}
			_, err = fmt.Fprintln(out, msg)
			return err
		}}
	var yes bool
	reset := &cobra.Command{Use: "reset --yes", Short: "Return every console setting to its default, audited", Args: cobra.NoArgs,
		Long: `Returns every setting of the console settings file to its default, the
same as Preferences > Reset every setting to its default. It needs --yes,
since it clears every choice in the file at once; the reset is written to
the console audit log with the settings it cleared. Flags given to
'k8g console' still declare what they declare.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !yes {
				return fail(2, "reset clears every console setting at once: run it again with --yes")
			}
			p, err := consoleSettingsPath(*path)
			if err != nil {
				return fail(2, err.Error())
			}
			_, msg, err := resetSettings(p, "cli")
			if err != nil {
				return fail(2, err.Error())
			}
			_, err = fmt.Fprintln(out, evidence.Safe(msg))
			return err
		}}
	reset.Flags().BoolVar(&yes, "yes", false, "Confirm the reset")
	root.AddCommand(show, set, unset, reset)
	return root
}

// settingView is one console setting in 'console settings show -o
// json|yaml': its value ("" when unset), where the value comes from, the
// default it falls back to, its allowed values and the flag that
// declares the same choice for one run.
type settingView struct {
	Name    string   `json:"name"`
	Label   string   `json:"label"`
	Value   string   `json:"value"`
	Source  string   `json:"source"`
	Default string   `json:"default"`
	Options []string `json:"options,omitempty"`
	Flag    string   `json:"flag,omitempty"`
}

type settingsFileView struct {
	File     string        `json:"file"`
	Settings []settingView `json:"settings"`
}

func settingsView(path string, s *consolecfg.Settings) settingsFileView {
	v := settingsFileView{File: evidence.Safe(path), Settings: []settingView{}}
	for _, f := range consolecfg.Fields {
		value, source := f.Get(s), "settings"
		if value == "" {
			source = "default"
		}
		v.Settings = append(v.Settings, settingView{Name: f.Name, Label: f.Label, Value: evidence.Safe(value), Source: source, Default: f.Default, Options: f.Options, Flag: f.Flag})
	}
	return v
}

// renderSettingsText prints the settings the way the Preferences screen
// groups them (consolecfg.Groups): what the settings add up to, then each
// group with every setting's effective value and where it comes from.
func renderSettingsText(out io.Writer, path string, s *consolecfg.Settings) error {
	var caps tui.Caps
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	width := doctorWidth(out)
	values := map[string]string{}
	for _, f := range consolecfg.Fields {
		values[f.Name] = f.Get(s)
	}
	var b strings.Builder
	b.WriteString("\n " + caps.Badge(tui.Fox, "K8G") + " " + caps.Paint(tui.Strong, "console settings") + "  " + caps.Paint(tui.Meta, evidence.Safe(path)) + "\n")
	b.WriteString("   " + caps.Paint(tui.Meta, "console only: no other k8g command reads this file; the cluster is never changed") + "\n\n")
	b.WriteString("   " + caps.Paint(tui.Strong, "now") + "  " + evidence.Safe(consolecfg.AnswersFrom(values).Sentence()) + "\n")
	nameWidth, valueWidth := 0, 0
	type row struct {
		name, value, source string
		role                tui.Role
	}
	rows := map[string]row{}
	for _, f := range consolecfg.Fields {
		r := row{name: f.Name, value: evidence.Safe(values[f.Name]), source: "set here", role: tui.Keyword}
		switch {
		case consolecfg.NotUsed(f.Name, values) != "":
			r.value, r.source, r.role = "-", consolecfg.NotUsed(f.Name, values), tui.Meta
		case r.value == "":
			r.value, r.source, r.role = f.DefaultFor(values), "default", tui.Meta
		}
		rows[f.Name] = r
		nameWidth = max(nameWidth, len(r.name))
		valueWidth = max(valueWidth, min(34, len(r.value)))
	}
	g := caps.G()
	for _, grp := range consolecfg.Groups {
		b.WriteString("\n" + doctorHeading(caps, grp.Title, width) + "\n")
		b.WriteString("   " + caps.Paint(tui.Meta, grp.About) + "\n")
		for _, name := range grp.Names {
			r := rows[name]
			value := ansi.Truncate(r.value, 34, g.Ellipsis)
			line := "   " + r.name + strings.Repeat(" ", nameWidth-len(r.name)) + "  " +
				caps.Paint(r.role, value) + strings.Repeat(" ", max(0, valueWidth-ansi.StringWidth(value))) + "  " + caps.Paint(tui.Meta, r.source)
			if width > 0 {
				line = ansi.Truncate(line, width-1, g.Ellipsis)
			}
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n   " + caps.Paint(tui.Meta, "change one with 'k8g console settings set NAME VALUE'; back to the default with 'unset NAME'") + "\n")
	_, err := io.WriteString(out, b.String())
	return err
}
