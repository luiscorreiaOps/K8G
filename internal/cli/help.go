package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// rootSummary is the one line that says what K8G is.
const rootSummary = "Kubernetes diagnostics, incident analysis, and operational safety."

// helpGroups are the areas the top-level commands are listed under, in
// the order people need them.
var helpGroups = []*cobra.Group{
	{ID: "diagnose", Title: "Diagnose"},
	{ID: "evidence", Title: "Evidence and history"},
	{ID: "learn", Title: "Learning, rules and models"},
	{ID: "safety", Title: "Guardrails and remediation"},
	{ID: "serve", Title: "Servers and integrations"},
	{ID: "secrets", Title: "Tokens, secrets and endpoint checks"},
	{ID: "setup", Title: "Setup"},
}

// helpIndex places every top-level command in a group, in reading order,
// with a one-line summary short enough for one terminal line. The full
// description stays in the command's own help (Long).
var helpIndex = []struct{ group, name, short string }{
	{"diagnose", "scan", "Find problems in a namespace or the whole cluster"},
	{"diagnose", "console", "Explore findings, incidents and topology interactively"},
	{"diagnose", "investigate", "Investigate one workload step by step, with evidence"},
	{"diagnose", "diagnose", "Analyze a resource and everything it owns"},
	{"diagnose", "incidents", "Group findings into incidents by owning workload"},
	{"diagnose", "explain", "Explain a finding rule: meaning, causes, checks"},
	{"diagnose", "ask", "Ask the AI model a fixed question about one item"},
	{"diagnose", "why", "Say what is wrong in your words; routed to one question"},
	{"diagnose", "topology", "Show how resources relate to each other"},
	{"diagnose", "logs", "Read one container's logs, bounded and sanitized"},
	{"diagnose", "reach", "Check whether NetworkPolicies allow a connection"},
	{"diagnose", "select", "Select a set of resources and summarize what they share"},
	{"diagnose", "correlate", "Relate a set of resources to one other resource"},
	{"diagnose", "rbac", "Check who can do what, from collected RBAC"},
	{"diagnose", "query", "Query Prometheus, Loki, Tempo and other backends"},
	{"diagnose", "rightsize", "Recommend requests, limits and HPA settings from usage"},
	{"diagnose", "cloud-context", "Guess the cloud provider from Node metadata"},
	{"evidence", "watch", "Take snapshots over time and report what changes"},
	{"evidence", "replay", "Analyze a saved snapshot offline"},
	{"evidence", "compare", "Compare two saved snapshots"},
	{"evidence", "investigations", "Show saved investigations of an incident"},
	{"evidence", "cases", "Acknowledge, resolve and time incidents (MTTA, MTTR)"},
	{"evidence", "slo", "SLOs: attainment, error budget, burn rates, alerts"},
	{"evidence", "sla", "SLAs: availability, response times, credits per period"},
	{"evidence", "db", "Size, trim, export, import or reset a --db file"},
	{"evidence", "store", "Manage Evidence Vault keys and sealed snapshots"},
	{"evidence", "outbox", "Inspect and retry pending notifications"},
	{"learn", "learn", "Learn this cluster's routines into a signed pack"},
	{"learn", "rules", "Test local rules against saved snapshots"},
	{"learn", "ranking", "Train and inspect the learned incident ranking"},
	{"learn", "models", "List, test and preview AI model providers"},
	{"learn", "ai", "Export datasets and evaluate advisory models"},
	{"learn", "docs", "Index and search your Markdown runbooks"},
	{"safety", "guardian", "Detect risky changes in snapshots and audit logs"},
	{"safety", "guardian-webhook", "Admission webhook that enforces a policy file"},
	{"safety", "plan", "Draft remediation plans for review; never applies"},
	{"safety", "lab-remediate", "Run signed remediation on allowlisted lab targets"},
	{"serve", "serve", "Serve the read-only API on loopback"},
	{"serve", "mcp", "Serve read-only tools to AI assistants over MCP"},
	{"serve", "a2a-serve", "Serve read-only diagnostics to agents over A2A"},
	{"serve", "metrics-serve", "Serve Prometheus metrics on loopback"},
	{"serve", "alertmanager-webhook-serve", "Turn Alertmanager alerts into incidents"},
	{"serve", "otlp-receive-serve", "Turn severe OTLP log exports into incidents"},
	{"serve", "agui-serve", "Stream a read-only scan to an AG-UI client"},
	{"serve", "generic-webhook-serve", "Turn signed external signals into incidents"},
	{"serve", "sentry-webhook-serve", "Turn Sentry issues into incidents"},
	{"serve", "integrations", "List and test notification destinations"},
	{"secrets", "api-token", "Create the local API token file"},
	{"secrets", "api-health", "Check that the local API answers"},
	{"secrets", "metrics-token", "Create the metrics endpoint token file"},
	{"secrets", "metrics-health", "Check that the metrics endpoint answers"},
	{"secrets", "a2a-token", "Create the A2A endpoint token file"},
	{"secrets", "a2a-health", "Check that the A2A endpoint answers"},
	{"secrets", "alertmanager-webhook-token", "Create the Alertmanager webhook token file"},
	{"secrets", "otlp-receive-token", "Create the OTLP receiver token file"},
	{"secrets", "otlp-receive-health", "Check the OTLP receiver answers"},
	{"secrets", "agui-token", "Create the AG-UI endpoint token file"},
	{"secrets", "generic-webhook-secret", "Create the generic webhook signing secret"},
	{"secrets", "sentry-webhook-import-secret", "Store Sentry's client secret in a private file"},
	{"setup", "doctor", "Check the installation, cluster access and integrations"},
	{"setup", "config", "Create and check the configuration file"},
	{"setup", "version", "Print the K8G version"},
	{"setup", "completion", "Generate shell completion scripts"},
	{"setup", "help", "Help about any command"},
}

// rootStart is what a new user runs first.
var rootStart = [][2]string{
	{"k8g doctor", "check setup and cluster access"},
	{"k8g scan -n <namespace>", "find problems (-A for all)"},
	{"k8g console", "explore interactively"},
	{"k8g investigate deployment/<name> -n <ns>", "dig into one workload"},
}

// rootFlagSections groups the root's flags; a flag not listed goes to
// "Other".
var rootFlagSections = []struct {
	title string
	names []string
}{
	{"Cluster access", []string{"context", "kubeconfig", "namespace", "all-namespaces", "in-cluster", "allow-exec-auth", "config", "timeout", "page-size", "max-objects"}},
	{"Output", []string{"output", "color", "explain", "llm", "fail-on", "require-complete"}},
	{"Logs and tracing", []string{"log-level", "log-format", "debug", "otel-endpoint", "otel-logs"}},
	{"Prometheus", []string{"prometheus-endpoint", "prometheus-header", "prometheus-header-file", "prometheus-saturation-threshold"}},
	{"Optional sources (each adds lists to collect)", []string{"include-cert-manager", "include-policy-reports", "include-cluster-policy-reports", "include-trivy-reports", "include-gateway-api", "include-vpa", "include-fluxcd", "include-gatekeeper-constraints", "include-kuma-mesh", "include-scheduling-simulation", "include-cilium-policies", "include-calico-policies", "include-antrea-policies"}},
}

// globalHints are the root flags a subcommand's help names in one line.
var globalHints = []string{"context", "namespace", "all-namespaces", "kubeconfig", "config", "output", "color", "log-level"}

// applyHelp groups the top-level commands, gives each its summary (moving
// a longer description into Long) and installs the help renderer.
func applyHelp(root *cobra.Command) {
	root.Short = rootSummary
	root.AddGroup(helpGroups...)
	root.SetHelpCommandGroupID("setup")
	root.SetCompletionCommandGroupID("setup")
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, c := range root.Commands() {
		i := slices.IndexFunc(helpIndex, func(e struct{ group, name, short string }) bool { return e.name == c.Name() })
		if i < 0 {
			continue
		}
		e := helpIndex[i]
		if c.Long == "" && c.Short != "" && c.Short != e.short {
			c.Long = c.Short + "."
		}
		c.GroupID, c.Short = e.group, e.short
	}
	root.SetHelpFunc(func(c *cobra.Command, _ []string) {
		out := c.OutOrStdout()
		caps, width := helpTerminal(c, out)
		_, _ = io.WriteString(out, renderHelp(c, caps, width))
	})
}

// helpTerminal is the help's capabilities and width: color by --color and
// the terminal, width from the terminal (80 for a pipe), capped for reading.
func helpTerminal(c *cobra.Command, out io.Writer) (tui.Caps, int) {
	if tw, ok := out.(*tui.Writer); ok {
		out = tw.Underlying()
	}
	f, _ := out.(*os.File)
	mode := tui.Auto
	if fl := c.Flag("color"); fl != nil && (fl.Value.String() == string(tui.Always) || fl.Value.String() == string(tui.Never)) {
		mode = tui.Mode(fl.Value.String())
	}
	isTerm := func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }
	caps := tui.Detect(f, mode, isTerm)
	width := 80
	if f != nil && isTerm(f) {
		// One cell short of the edge, where terminals wrap.
		if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
			width = cols - 1
		}
	}
	return caps, max(60, min(width, 110))
}

// renderHelp is a command's help: what it does, how to call it, examples,
// subcommands by group, its flags (the root's by section) and, for a
// subcommand, the global flags it accepts.
func renderHelp(c *cobra.Command, caps tui.Caps, width int) string {
	var b strings.Builder
	heading := func(s string) { b.WriteString("\n" + caps.Paint(tui.Strong, s) + "\n") }
	badge := caps.Badge(tui.Fox, "K8G") + " "
	if !c.HasParent() {
		b.WriteString(badge + caps.Paint(tui.Strong, rootSummary) + "\n")
	} else {
		// The summary sits beside the command path when both fit.
		title := badge + caps.Paint(tui.Strong, c.CommandPath())
		if 6+len(c.CommandPath())+2+ansi.StringWidth(c.Short) <= width {
			b.WriteString(title + caps.Paint(tui.Meta, "  "+c.Short) + "\n")
		} else {
			b.WriteString(title + "\n  " + caps.Paint(tui.Meta, c.Short) + "\n")
		}
		if long := strings.TrimSpace(c.Long); long != "" {
			b.WriteString("\n")
			for _, l := range wrapParagraphs(long, width-2) {
				if l == "" {
					b.WriteString("\n")
					continue
				}
				b.WriteString("  " + l + "\n")
			}
		}
	}

	heading("Usage")
	if c.Runnable() {
		b.WriteString("  " + caps.Paint(tui.Keyword, c.UseLine()) + "\n")
	}
	if c.HasAvailableSubCommands() {
		b.WriteString("  " + caps.Paint(tui.Keyword, c.CommandPath()+" <command> [flags]") + "\n")
	}
	if len(c.Aliases) > 0 {
		b.WriteString("  " + caps.Paint(tui.Meta, "also: "+strings.Join(c.Aliases, ", ")) + "\n")
	}

	if !c.HasParent() {
		heading("Start here")
		w := 0
		for _, s := range rootStart {
			w = max(w, len(s[0]))
		}
		for _, s := range rootStart {
			b.WriteString("  " + caps.Paint(tui.Keyword, s[0]) + strings.Repeat(" ", w-len(s[0])+3) + caps.Paint(tui.Meta, s[1]) + "\n")
		}
	}

	if ex := strings.TrimSpace(c.Example); ex != "" {
		heading("Examples")
		// Each example starts with a # comment and gets a blank line
		// before it; continuation lines keep their indent.
		prevBlank := true
		for _, l := range strings.Split(ex, "\n") {
			l = strings.TrimRight(l, " \t")
			trimmed := strings.TrimSpace(l)
			switch {
			case trimmed == "":
				if !prevBlank {
					b.WriteString("\n")
				}
				prevBlank = true
				continue
			case strings.HasPrefix(trimmed, "#"):
				if !prevBlank {
					b.WriteString("\n")
				}
				b.WriteString("  " + caps.Paint(tui.Meta, trimmed) + "\n")
			case l != trimmed:
				b.WriteString("    " + caps.Paint(tui.Keyword, trimmed) + "\n")
			default:
				b.WriteString("  " + caps.Paint(tui.Keyword, trimmed) + "\n")
			}
			prevBlank = false
		}
	}

	if c.HasAvailableSubCommands() {
		subs := slices.DeleteFunc(slices.Clone(c.Commands()), func(s *cobra.Command) bool { return !s.IsAvailableCommand() && s.Name() != "help" })
		// Names are aligned within each list, so one long name does not
		// push every other group's summaries to the right.
		nameW := 0
		widest := func(cs []*cobra.Command) {
			nameW = 0
			for _, s := range cs {
				nameW = max(nameW, len(s.Name()))
			}
		}
		// A summary that does not fit beside the names wraps under its
		// own column.
		line := func(s *cobra.Command) {
			col := 2 + nameW + 3
			lines := wrapWords(s.Short, width-col)
			b.WriteString("  " + caps.Paint(tui.Keyword, s.Name()) + strings.Repeat(" ", nameW-len(s.Name())+3) + lines[0] + "\n")
			for _, l := range lines[1:] {
				b.WriteString(strings.Repeat(" ", col) + l + "\n")
			}
		}
		groups := c.Groups()
		if len(groups) == 0 {
			heading("Commands")
			widest(subs)
			for _, s := range subs {
				line(s)
			}
		}
		for _, g := range groups {
			var in []*cobra.Command
			for _, s := range subs {
				if s.GroupID == g.ID {
					in = append(in, s)
				}
			}
			if len(in) == 0 {
				continue
			}
			// Top-level commands follow the help index; others keep
			// cobra's alphabetical order.
			slices.SortStableFunc(in, func(a, b *cobra.Command) int { return helpPosition(a.Name()) - helpPosition(b.Name()) })
			heading(g.Title)
			widest(in)
			for _, s := range in {
				line(s)
			}
		}
		if len(groups) > 0 {
			var other []*cobra.Command
			for _, s := range subs {
				if s.GroupID == "" {
					other = append(other, s)
				}
			}
			if len(other) > 0 {
				heading("Other commands")
				widest(other)
				for _, s := range other {
					line(s)
				}
			}
		}
	}

	// A command's own flags, including those it shares with its
	// subcommands.
	local := c.LocalFlags()
	if local.HasAvailableFlags() {
		if !c.HasParent() {
			for _, sec := range rootFlagSections {
				fs := pflag.NewFlagSet(sec.title, pflag.ContinueOnError)
				fs.SortFlags = false // the section's own order: most used first
				for _, n := range sec.names {
					if f := local.Lookup(n); f != nil && !f.Hidden {
						fs.AddFlag(f)
					}
				}
				if fs.HasAvailableFlags() {
					heading("Flags: " + sec.title)
					b.WriteString(renderFlags(caps, fs, width))
				}
			}
			rest := pflag.NewFlagSet("other", pflag.ContinueOnError)
			local.VisitAll(func(f *pflag.Flag) {
				for _, sec := range rootFlagSections {
					if slices.Contains(sec.names, f.Name) {
						return
					}
				}
				if !f.Hidden {
					rest.AddFlag(f)
				}
			})
			if rest.HasAvailableFlags() {
				heading("Flags: Other")
				b.WriteString(renderFlags(caps, rest, width))
			}
		} else {
			heading("Flags")
			b.WriteString(renderFlags(caps, local, width))
		}
	}
	if c.HasParent() {
		// Flags a parent command shares with its subcommands (for example
		// lab-remediate's --lab-context) are listed in full; the root's
		// global flags are named in one line.
		rootFlags := c.Root().PersistentFlags()
		shared := pflag.NewFlagSet("shared", pflag.ContinueOnError)
		c.InheritedFlags().VisitAll(func(f *pflag.Flag) {
			if rootFlags.Lookup(f.Name) == nil && !f.Hidden {
				shared.AddFlag(f)
			}
		})
		if shared.HasAvailableFlags() {
			heading("Flags shared with " + c.Parent().CommandPath() + " commands")
			b.WriteString(renderFlags(caps, shared, width))
		}
		var names []string
		inherited := c.InheritedFlags()
		for _, n := range globalHints {
			if f := inherited.Lookup(n); f != nil {
				if f.Shorthand != "" {
					names = append(names, "-"+f.Shorthand+"/--"+n)
				} else {
					names = append(names, "--"+n)
				}
			}
		}
		if len(names) > 0 {
			heading("Global flags")
			for _, l := range wrapList(names, "  ", width-2) {
				b.WriteString("  " + caps.Paint(tui.Keyword, l) + "\n")
			}
			b.WriteString("  " + caps.Paint(tui.Meta, "and more; 'k8g --help' explains them all.") + "\n")
		}
	}
	b.WriteString("\n")
	switch {
	case !c.HasParent():
		b.WriteString(caps.Paint(tui.Meta, "Run ") + caps.Paint(tui.Keyword, "k8g <command> --help") + caps.Paint(tui.Meta, " for a command's flags and examples.") + "\n" + caps.Paint(tui.Meta, "Docs: "+repoURL) + "\n")
	case c.HasAvailableSubCommands():
		hint := c.CommandPath() + " <command> --help"
		if len("Run "+hint+" for a subcommand's flags and examples.") <= width {
			b.WriteString(caps.Paint(tui.Meta, "Run ") + caps.Paint(tui.Keyword, hint) + caps.Paint(tui.Meta, " for a subcommand's flags and examples.") + "\n")
		} else {
			b.WriteString(caps.Paint(tui.Meta, "Run ") + caps.Paint(tui.Keyword, hint) + "\n" + caps.Paint(tui.Meta, "for a subcommand's flags and examples.") + "\n")
		}
	}
	return b.String()
}

const repoURL = "https://github.com/luiscorreiaOps/K8G"

func helpPosition(name string) int {
	i := slices.IndexFunc(helpIndex, func(e struct{ group, name, short string }) bool { return e.name == name })
	if i < 0 {
		return len(helpIndex)
	}
	return i
}

// flagColumn is the widest flag name kept beside its description; a
// longer one puts the description on the next line.
const flagColumn = 30

// renderFlags lists flags as "  -n, --name type   description (default x)",
// wrapping descriptions to width under their own column.
func renderFlags(caps tui.Caps, fs *pflag.FlagSet, width int) string {
	type row struct{ name, typ, usage string }
	var rows []row
	nameW := 0
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		typ, usage := pflag.UnquoteUsage(f)
		name := "    --" + f.Name
		if f.Shorthand != "" {
			name = "-" + f.Shorthand + ", --" + f.Name
		}
		if def := flagDefault(f); def != "" {
			usage += " (default " + def + ")"
		}
		rows = append(rows, row{name, typ, usage})
		if w := len(name) + len(typ) + 1; w <= flagColumn {
			nameW = max(nameW, w)
		}
	})
	var b strings.Builder
	col := 2 + nameW + 3
	for _, r := range rows {
		label := caps.Paint(tui.Keyword, r.name)
		w := len(r.name)
		if r.typ != "" {
			label += " " + caps.Paint(tui.Meta, r.typ)
			w += 1 + len(r.typ)
		}
		lines := wrapWords(r.usage, width-col)
		if w > nameW {
			b.WriteString("  " + label + "\n")
		} else {
			b.WriteString("  " + label + strings.Repeat(" ", nameW-w+3) + paintDefault(caps, lines[0]) + "\n")
			lines = lines[1:]
		}
		for _, l := range lines {
			b.WriteString(strings.Repeat(" ", col) + paintDefault(caps, l) + "\n")
		}
	}
	return b.String()
}

// flagDefault is a flag's default as help shows it, or "" for a zero
// value.
func flagDefault(f *pflag.Flag) string {
	switch f.DefValue {
	case "", "false", "0", "0s", "[]", "0.0", "<nil>":
		return ""
	}
	if f.Value.Type() == "string" {
		return fmt.Sprintf("%q", f.DefValue)
	}
	return f.DefValue
}

// paintDefault dims a trailing "(default ...)".
func paintDefault(caps tui.Caps, l string) string {
	if j := strings.LastIndex(l, "(default "); j >= 0 && strings.HasSuffix(l, ")") {
		return l[:j] + caps.Paint(tui.Meta, l[j:])
	}
	return l
}

// wrapParagraphs wraps prose to width, keeping blank lines between
// paragraphs and lines that are indented or look like list items or
// commands as they are.
func wrapParagraphs(s string, width int) []string {
	var out []string
	var para []string
	flush := func() {
		if len(para) > 0 {
			out = append(out, wrapWords(strings.Join(para, " "), width)...)
			para = nil
		}
	}
	for _, l := range strings.Split(s, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case t == "":
			flush()
			out = append(out, "")
		case l != t || strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ") || strings.HasPrefix(t, "k8g ") || strings.HasPrefix(t, "# "):
			flush()
			out = append(out, l)
		default:
			para = append(para, t)
		}
	}
	flush()
	return out
}
