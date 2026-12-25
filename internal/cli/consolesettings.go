package cli

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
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
k8g console settings unset ai.allow-external`}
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
			fmt.Fprintf(out, "console settings: %s\n\n", evidence.Safe(p))
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "SETTING\tVALUE\tSOURCE\tVALUES")
			for _, f := range consolecfg.Fields {
				value, source := f.Get(&s), "settings"
				if value == "" {
					value, source = "-", "default: "+f.Default
				}
				values := "text"
				if len(f.Options) > 0 {
					values = fmt.Sprint(f.Options)
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", f.Name, evidence.Safe(value), source, values)
			}
			return w.Flush()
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
	root.AddCommand(show, set, unset)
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
