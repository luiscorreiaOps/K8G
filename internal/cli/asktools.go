package cli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/aitools"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// AI tools flag names and modes.
const (
	aiToolsFlag         = "ai-tools"
	aiToolsMaxCallsFlag = "ai-tools-max-calls"
	aiToolsOn           = "on"
	aiToolsOff          = "off"
)

// aiToolsFlags are --ai-tools and --ai-tools-max-calls.
type aiToolsFlags struct {
	mode     string
	maxCalls int
	cmd      *cobra.Command
}

func (f *aiToolsFlags) register(cmd *cobra.Command) {
	f.cmd = cmd
	cmd.Flags().StringVar(&f.mode, aiToolsFlag, "", "Let the model run K8G's read-only AI tools to check its answer: on or off (default on; 'k8g ask tools' lists them)")
	cmd.Flags().IntVar(&f.maxCalls, aiToolsMaxCallsFlag, 0, fmt.Sprintf("Most tool calls the model may make for one question (1-%d, default %d)", aitools.MaxCalls, aitools.DefaultMaxCalls))
}

// resolve combines the flags with ai.tools and ai.toolsMaxCalls of
// --config. A flag that differs from the file's declaration is an error:
// neither overrides the other. Undeclared, tools are on with the default
// budget.
func (f *aiToolsFlags) resolve(cfg *config.Config) (bool, int, error) {
	fileMode, fileMax, source := "", 0, ""
	if cfg != nil && cfg.AI != nil {
		fileMode, fileMax, source = cfg.AI.Tools, cfg.AI.ToolsMaxCalls, cfg.Source
	}
	mode := fileMode
	if f.cmd != nil && f.cmd.Flags().Changed(aiToolsFlag) {
		if f.mode != aiToolsOn && f.mode != aiToolsOff {
			return false, 0, fail(2, "--"+aiToolsFlag+" must be on or off")
		}
		if fileMode != "" && fileMode != f.mode {
			return false, 0, fail(2, fmt.Sprintf("--%s %s conflicts with ai.tools of %s (%s): neither overrides the other, so change one of them", aiToolsFlag, f.mode, source, fileMode))
		}
		mode = f.mode
	}
	max := fileMax
	if f.cmd != nil && f.cmd.Flags().Changed(aiToolsMaxCallsFlag) {
		if f.maxCalls < 1 || f.maxCalls > aitools.MaxCalls {
			return false, 0, fail(2, fmt.Sprintf("--%s must be between 1 and %d", aiToolsMaxCallsFlag, aitools.MaxCalls))
		}
		if fileMax != 0 && fileMax != f.maxCalls {
			return false, 0, fail(2, fmt.Sprintf("--%s %d conflicts with ai.toolsMaxCalls of %s (%d): neither overrides the other, so change one of them", aiToolsMaxCallsFlag, f.maxCalls, source, fileMax))
		}
		max = f.maxCalls
	}
	if max == 0 {
		max = aitools.DefaultMaxCalls
	}
	// A budget with tools off is a conflict, wherever each is declared
	// (both in the file is a config error).
	if mode == aiToolsOff {
		switch {
		case f.cmd != nil && f.cmd.Flags().Changed(aiToolsMaxCallsFlag):
			return false, 0, fail(2, "--"+aiToolsMaxCallsFlag+" has no effect with AI tools off")
		case fileMax != 0:
			return false, 0, fail(2, fmt.Sprintf("ai.toolsMaxCalls of %s has no effect with AI tools off: remove it or turn tools on", source))
		}
	}
	return mode != aiToolsOff, max, nil
}

// askToolsEnv is what a question's tools may read.
type askToolsEnv struct {
	snap   *console.Snapshot
	cases  aitools.CaseStore
	dbPath string
}

// newAskBroker builds the tool broker of one question: the snapshot (or
// none, for a case question), the --db file when given, K8G's offline
// checks, and who asks what, for the log. The console can use it too.
func (r *askRuntime) newAskBroker(ctx context.Context, q askq.Question, target string, env askToolsEnv, maxCalls int) *aitools.Broker {
	e := aitools.Env{Cases: env.cases}
	if snap := env.snap; snap != nil {
		e.Snapshot = true
		e.Bundle, e.Report, e.Notes = snap.Bundle, snap.Report, snap.Notes
		e.Investigate = func(ctx context.Context, target string) (domain.Report, error) {
			return console.Investigate(ctx, snap, target)
		}
	}
	e.Doctor = func(context.Context) []aitools.Check { return r.offlineChecks(env) }
	return aitools.New(aitools.Options{
		Env: e, MaxCalls: maxCalls,
		Actor: actor(), Provider: r.provider, Model: r.name, Question: q.Name(), Target: target,
		Log: logx.From(ctx).Named("ask-tools"),
	})
}

// offlineChecks are the checks of 'k8g doctor' that need no cluster:
// the build, the snapshot's coverage, the model egress posture and the
// --db file. They name no path, key or namespace.
func (r *askRuntime) offlineChecks(env askToolsEnv) []aitools.Check {
	checks := []aitools.Check{{Name: "versions", Status: doctorOK, Detail: "k8g " + versionLabel()}}
	if env.snap != nil {
		c := aitools.Check{Name: "api-discovery", Status: doctorOK, Detail: coverageDetail(env.snap.Report.Status, env.snap.Bundle.Coverage)}
		if env.snap.Report.Status != "complete" {
			c.Status = doctorFail
		}
		checks = append(checks, c)
	}
	if policy, err := r.setup.egressPolicy(); err == nil {
		pseudo := "on"
		if r.setup.sendIdentifiers {
			pseudo = "off"
		}
		audit := "off"
		if r.setup.auditFile != "" {
			audit = "on"
		}
		checks = append(checks, aitools.Check{Name: "model-egress", Status: doctorOK, Detail: fmt.Sprintf("model outside this machine: %t; pseudonymization %s; DLP %s; policy file: %t; denied namespace patterns: %d; audit %s",
			r.external(), pseudo, policy.DLPMode, len(policy.Sources) > 0, len(policy.DeniedNamespaces), audit)})
	}
	if env.dbPath != "" {
		c := checkIncidentsDB(env.dbPath)
		checks = append(checks, aitools.Check{Name: c.Name, Status: c.Status, Detail: strings.ReplaceAll(c.Detail, env.dbPath, "the --db file")})
	}
	return checks
}

// renderToolCalls prints what K8G ran for the AI, or why it ran nothing.
// Every call is listed, also those of a model profile that failed before
// the question was asked again without tools.
func renderToolCalls(v *reportView, a askq.Answer) {
	switch a.Tools {
	case askq.ToolsUnavailable:
		v.wrapped(1, 0, tui.Meta, "AI TOOLS  not available: "+evidence.Safe(a.ToolsReason)+"; the question was asked once, without tools.")
		if len(a.ToolCalls) == 0 {
			return
		}
	case askq.ToolsOff, "":
		return
	default:
		if len(a.ToolCalls) == 0 {
			v.wrapped(1, 0, tui.Meta, "AI TOOLS  offered; the model ran none.")
			return
		}
	}
	v.heading(fmt.Sprintf("K8G RAN FOR THE AI (%d call(s), read-only, logged)", len(a.ToolCalls)))
	for _, c := range a.ToolCalls {
		label := c.Label
		if label == "" {
			label = "--"
		}
		role := tui.OK
		if c.Outcome != askq.OutcomeOK {
			role = tui.Warning
		}
		args := c.Args
		if args == "" {
			args = "{}"
		}
		v.wrapped(3, 4, tui.Plain, label+"  "+c.Tool+" "+evidence.Safe(args))
		detail := c.Outcome
		if c.Cached {
			detail += " (cached)"
		}
		if c.Reason != "" {
			detail += ": " + evidence.Safe(c.Reason)
		}
		detail += fmt.Sprintf("; %dms, %d bytes", c.DurationMS, c.Bytes)
		v.wrapped(7, 0, role, detail)
		if c.Command != "" {
			v.wrapped(7, 0, tui.Meta, "same data: "+evidence.Safe(c.Command))
		}
	}
}

// toolView is one tool as 'k8g ask tools' shows it.
type toolView struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Args        []aitools.Param `json:"args"`
	Command     string          `json:"command"`
	Needs       string          `json:"needs,omitempty"`
}

// askToolsCommand lists the tools the AI may run.
func askToolsCommand(out io.Writer, output *string) *cobra.Command {
	return &cobra.Command{
		Use:   "tools",
		Short: "List the read-only tools the AI may run while it answers",
		Long: fmt.Sprintf(`Lists every tool K8G lets the model call while it answers a question,
with its arguments and the k8g command that shows the same data. The
list is closed: nothing else can be called. Every tool only reads the
question's snapshot, the knowledge pack or the --db file, in-process;
none writes, runs a program, reads files, Secrets or credentials, or
calls the cluster.

Each call is validated (types, character sets, lengths, enums), bounded
(at most %d calls per question by default, %d with
--ai-tools-max-calls, %d KiB per result, per-call and total time
limits), refused for a namespace the egress policy denies, logged and
listed in the answer. See docs/ai/ask.md.`, aitools.DefaultMaxCalls, aitools.MaxCalls, aitools.MaxResultBytes>>10),
		Example: `# The tools and their arguments
k8g ask tools
# As JSON
k8g ask tools -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var views []toolView
			for _, d := range aitools.Catalog() {
				views = append(views, toolView{Name: d.Name, Description: d.Description, Args: d.Params, Command: d.Command, Needs: d.Needs})
			}
			switch *output {
			case "json", "yaml":
				return writeStructured(out, *output, views)
			}
			v := newReportView(out)
			v.title("ask tools", fmt.Sprintf("%d read-only tools", len(views)), fmt.Sprintf("%d calls per question by default", aitools.DefaultMaxCalls))
			for _, t := range views {
				v.line("")
				v.wrapped(1, 0, tui.Keyword, t.Name)
				v.wrapped(3, 0, tui.Plain, t.Description)
				for _, p := range t.Args {
					v.wrapped(3, 4, tui.Plain, "--"+p.Name+"  "+paramText(p))
				}
				if len(t.Args) == 0 {
					v.wrapped(3, 0, tui.Meta, "no arguments")
				}
				if t.Needs != "" {
					v.wrapped(3, 0, tui.Meta, "needs "+t.Needs)
				}
				v.wrapped(3, 0, tui.Meta, "same data: "+t.Command)
			}
			return v.flush(out)
		},
	}
}

// paramText describes one argument: type, required, bounds.
func paramText(p aitools.Param) string {
	parts := []string{string(p.Kind)}
	if p.Required {
		parts = append(parts, "required")
	}
	switch {
	case len(p.Enum) > 0:
		parts = append(parts, "one of "+strings.Join(p.Enum, ", "))
	case p.Kind == aitools.Integer:
		parts = append(parts, fmt.Sprintf("%d-%d", p.Min, p.Max))
	case p.MaxLen > 0:
		parts = append(parts, fmt.Sprintf("at most %d characters", p.MaxLen))
	}
	if p.Default != nil {
		parts = append(parts, fmt.Sprintf("default %v", p.Default))
	}
	return strings.Join(parts, ", ") + ": " + p.Description
}
