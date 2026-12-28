package console

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// The console runs a few k8g commands itself, so a check such as doctor
// does not need another terminal. Only the commands of cliCommands run:
// each one only reads (the cluster, the --db file or local settings),
// none writes, remediates, starts a server or a watch, or prints a secret.
// Everything else is refused, whatever it is called.
//
// The console builds and checks the argument array; the Runner (the
// cli package, through internal/selfrun) runs it as this same binary in a
// subprocess, never through a shell, with K8G_NO_WELCOME=1 and
// --color=never, in the background like an investigation: the header
// shows it, x cancels it, a timeout ends it and its output is capped. The
// output is sanitized here and shown as a page; the run is logged (who,
// which command, the exit code), never its output. This package itself
// starts no program.

// Runner is implemented by a Source that can run k8g commands from the
// console.
type Runner interface {
	// RunSetup says how commands run: the console's own flags each
	// command takes, and whether the binary was found.
	RunSetup() RunSetup
	// Run runs this k8g binary with args (validated by the console), at
	// most runTimeout, with the output capped, and returns it raw.
	Run(ctx context.Context, args []string, columns int) RunOutput
	// RecordRun logs one run: the actor, the command (its arguments) and
	// its exit code, never its output.
	RecordRun(args []string, exit int, status string) error
}

// RunOutput is a finished run as the Runner returns it.
type RunOutput struct {
	Output []byte
	// Exit is the exit code, -1 when it did not exit by itself.
	Exit int
	// Cut is set when the output passed the caps.
	Cut, TimedOut bool
	Err           error
	Took          time.Duration
}

// RunSetup is how the console runs k8g commands.
type RunSetup struct {
	// Missing says why commands cannot run ("" when they can).
	Missing string
	// DB is the console's --db file, "" without one.
	DB string
	// Live is set when the console collects from a cluster (not --file):
	// the namespace scope is then passed to commands that read the
	// cluster.
	Live bool
	// Pass returns the console's own flags (--context, --kubeconfig,
	// --db, --file, --sre-file, the model flags, --console-settings) that
	// the command at path takes, each as --name=value.
	Pass func(path []string) []string
	// SRE is set when the console was started with --sre-file, which the
	// slo and sla commands read.
	SRE bool
}

// cliFlag is a flag the user may type after a command: a read-only
// filter. help describes it in the suggestions.
type cliFlag struct {
	name string
	help string
	// values, when set, are the only values accepted.
	values []string
	bool   bool
	// ref takes a resource, Kind/name or namespace/Kind/name; list takes
	// comma-separated values.
	ref, list bool
}

// cliCommand is one command of the closed allowlist.
type cliCommand struct {
	path []string
	desc string
	// args is the argument hint; positional is how many plain arguments
	// it takes; posRef, that they are resources (kind/name).
	args       string
	positional int
	posRef     bool
	flags      []cliFlag
	// required are flags it cannot run without.
	required []string
	// db commands read the console's --db; cluster commands read the
	// cluster with the console's context and scope (or the console's
	// --file); sre commands need the console's --sre-file.
	db, cluster, sre bool
	// viaK8G commands run only as :k8g <command>, since the console has a
	// command of the same name (:select, :correlate).
	viaK8G bool
}

// selectionFlags are the read-only flags of k8g select and correlate a
// console run accepts. --refs-file is refused: the console passes no
// path the user types.
var selectionFlags = []cliFlag{
	{name: "selector", help: "label selector, app=web or app=web,tier=db", list: true},
	{name: "owner", help: "members owned by this workload: deployment/web", ref: true},
	{name: "node", help: "members running on this Node"},
	{name: "name", help: "one search word of the name"},
	{name: "status", help: "failing, pending, not-ready, restarting, healthy or with-findings (comma: any of)", list: true, values: []string{"failing", "pending", "not-ready", "restarting", "healthy", "with-findings"}},
	{name: "kind", help: "kinds to select (default Pod; comma for several)", list: true},
	{name: "limit", help: "most members kept"},
}

// sreFlags are the read-only flags of k8g slo and sla a console run
// accepts.
var sreFlags = []cliFlag{{name: "at", help: "evaluate as of this RFC 3339 time instead of now"}}

// maxSRENames bounds the SLO or SLA names one slo or sla run takes.
const maxSRENames = 8

var periodFlag = cliFlag{name: "period", help: "current, previous, YYYY-MM or YYYY-Qn"}

var timeFlagHelp = "RFC 3339 time or a duration such as 30d"

// cliCommands is the closed allowlist. Nothing outside it runs.
var cliCommands = []cliCommand{
	{path: []string{"doctor"}, desc: "check cluster access, what K8G can read and the integrations named", cluster: true},
	{path: []string{"version"}, desc: "the k8g version and build"},
	{path: []string{"explain"}, desc: "every rule, or what one rule means", args: "[rule]", positional: 1},
	{path: []string{"cases", "list"}, desc: "incident cases with status, owner and episodes (--db)", db: true, flags: []cliFlag{
		{name: "status", help: "open, acknowledged, mitigated or resolved", values: []string{"open", "acknowledged", "mitigated", "resolved"}},
		{name: "owner", help: "cases this owner holds"}, {name: "namespace", help: "cases in this namespace"},
		{name: "cluster", help: "cases of this cluster identity hash"}, {name: "limit", help: "at most this many"},
	}},
	{path: []string{"cases", "show"}, desc: "one case in full (--db)", args: "--id <incident-id>", db: true, required: []string{"id"}, flags: []cliFlag{{name: "id", help: "incident ID, from cases list"}}},
	{path: []string{"cases", "metrics"}, desc: "response times of the cases (--db)", db: true, flags: []cliFlag{
		{name: "namespace", help: "cases in this namespace"}, {name: "cluster", help: "cases of this cluster identity hash"},
		{name: "since", help: timeFlagHelp}, {name: "until", help: timeFlagHelp},
	}},
	{path: []string{"cases", "verify"}, desc: "verify the case log's hash chain (--db)", db: true},
	{path: []string{"incidents", "list"}, desc: "recorded incidents, most recent first (--db)", db: true, flags: []cliFlag{
		{name: "lifecycle", help: "open or resolved", values: []string{"open", "resolved"}},
		{name: "namespace", help: "incidents of scans of this scope"}, {name: "cluster", help: "incidents of this cluster identity hash"},
		{name: "limit", help: "at most this many"}, {name: "since", help: timeFlagHelp}, {name: "until", help: timeFlagHelp},
	}},
	{path: []string{"incidents", "show"}, desc: "one recorded incident (--db)", args: "--id <incident-id>", db: true, required: []string{"id"}, flags: []cliFlag{{name: "id", help: "incident ID, from incidents list"}}},
	{path: []string{"incidents", "report"}, desc: "a postmortem draft of one incident (--db)", args: "--id <incident-id>", db: true, required: []string{"id"}, flags: []cliFlag{{name: "id", help: "incident ID, from incidents list"}}},
	{path: []string{"ask", "list"}, desc: "the fixed AI questions K8G can ask"},
	{path: []string{"select"}, desc: "select resources and summarize them, as the CLI prints it (:k8g select)", viaK8G: true, cluster: true,
		flags: append(append([]cliFlag(nil), selectionFlags...), cliFlag{name: "compare", help: "also compare with the rest of the workload", bool: true}, cliFlag{name: "rows", help: "members per page (0: all)"}, cliFlag{name: "page", help: "which page of members"})},
	{path: []string{"correlate"}, desc: "relate selected resources to one other resource (:k8g correlate)", args: "--with <Kind/name>", viaK8G: true, cluster: true, required: []string{"with"},
		flags: append(append([]cliFlag(nil), selectionFlags...), cliFlag{name: "with", help: "the other resource: node/ip-1, deployment/db", ref: true}, cliFlag{name: "window", help: "how far before the failures a change counts, 1m to 24h"})},
	{path: []string{"slo", "list"}, desc: "the declared SLOs (--sre-file)", sre: true, flags: sreFlags},
	{path: []string{"slo", "status"}, desc: "each SLO's attainment, budget and burn; one name shows its burn rates, alerts and forecast (--sre-file)", args: "[name...]", positional: maxSRENames, sre: true, flags: sreFlags},
	{path: []string{"sla", "list"}, desc: "the declared SLAs (--sre-file)", sre: true, flags: sreFlags},
	{path: []string{"sla", "status"}, desc: "each SLA's period status (--sre-file)", args: "[name...]", positional: maxSRENames, sre: true, flags: append(append([]cliFlag(nil), sreFlags...), periodFlag)},
	{path: []string{"sla", "report"}, desc: "an SLA period report (--sre-file)", args: "[name...]", positional: maxSRENames, sre: true, flags: append(append([]cliFlag(nil), sreFlags...), periodFlag)},
	{path: []string{"ask", "tools"}, desc: "the read-only tools the AI may run while it answers"},
	{path: []string{"rightsize"}, desc: "requests, limits and HPA advice from usage; --patch only prints a preview", args: "[kind/name]", positional: 1, posRef: true, cluster: true, flags: []cliFlag{
		{name: "selector", help: "equality label selector of the workloads, a=b,c=d", list: true},
		{name: "since", help: "usage window: 1d to 90d (default 14d)"},
		{name: "rank", help: "namespace-wide order", values: []string{"waste", "risk"}},
		{name: "patch", help: "add a YAML patch preview (never applied)", bool: true},
	}},
	{path: []string{"models", "list"}, desc: "the model providers and profiles"},
	{path: []string{"console", "settings", "show"}, desc: "the console's settings and where each comes from"},
}

// Bounds on what the user types after a command.
const (
	maxCLIArgs   = 12
	maxCLIArgLen = 128
	// maxPassLen bounds a passed-through flag (a path).
	maxPassLen = 4096
)

// Bounds on a run, which the Runner applies and the page reports.
const (
	RunTimeout = 2 * time.Minute
	// LongRunTimeout bounds rightsize, which reads up to 5 minutes of
	// usage history after the cluster.
	LongRunTimeout = 6 * time.Minute
	MaxOutput      = 2 << 20
	MaxLines       = 20000
	// maxLineRunes cuts a single line of output.
	maxLineRunes = 4096
)

// cliArgOK reports whether a typed argument uses only the characters a
// rule, an ID, a name, a number or a time needs: no shell characters, no
// path separators, no spaces.
func cliArgOK(a string) bool {
	if a == "" || len(a) > maxCLIArgLen || strings.Contains(a, "..") {
		return false
	}
	for _, r := range a {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:@+=-", r)
		if !ok {
			return false
		}
	}
	return true
}

// lookupCLI finds the allowlisted command that words start with, longest
// path first, and returns the remaining words.
func lookupCLI(words []string) (cliCommand, []string, bool) {
	best, n := cliCommand{}, 0
	for _, c := range cliCommands {
		if len(c.path) > len(words) || len(c.path) <= n {
			continue
		}
		ok := true
		for i, p := range c.path {
			if strings.ToLower(words[i]) != p {
				ok = false
				break
			}
		}
		if ok {
			best, n = c, len(c.path)
		}
	}
	return best, words[n:], n > 0
}

// cliRun is one validated command to run.
type cliRun struct {
	spec cliCommand
	// args are the typed arguments, normalized (--name=value).
	args []string
	// display is the command as the page and the log show it.
	display string
}

// parseCLI validates the words of a typed k8g command against the
// allowlist. It returns a reason when the command is refused.
func parseCLI(words []string) (cliRun, string) {
	if len(words) > 0 && strings.EqualFold(words[0], "k8g") {
		words = words[1:]
	}
	if len(words) == 0 {
		return cliRun{}, "name a command: " + cliNames()
	}
	spec, rest, ok := lookupCLI(words)
	if !ok {
		return cliRun{}, "the console runs only " + cliNames() + "; run other commands in a terminal"
	}
	if len(rest) > maxCLIArgs {
		return cliRun{}, fmt.Sprintf("too many arguments (at most %d)", maxCLIArgs)
	}
	r := cliRun{spec: spec}
	have := map[string]bool{}
	positional := 0
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if !strings.HasPrefix(a, "-") {
			if positional >= spec.positional {
				return cliRun{}, "k8g " + strings.Join(spec.path, " ") + " takes no argument " + quoteArg(a)
			}
			if spec.posRef {
				if why := flagValueOK(cliFlag{name: "argument", ref: true}, a); why != "" {
					return cliRun{}, "refused argument " + quoteArg(a) + ": kind/name or namespace/kind/name"
				}
			} else if !cliArgOK(a) {
				return cliRun{}, "refused argument " + quoteArg(a) + ": letters, digits and . _ : @ + = - only, at most 128"
			}
			positional++
			r.args = append(r.args, a)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		if !strings.HasPrefix(a, "--") || name == "" {
			return cliRun{}, "refused flag " + quoteArg(a) + ": " + flagNames(spec)
		}
		f, ok := specFlag(spec, name)
		if !ok {
			return cliRun{}, "refused flag " + quoteArg(a) + ": " + flagNames(spec)
		}
		if have[name] {
			return cliRun{}, "--" + name + " is given twice"
		}
		have[name] = true
		if f.bool {
			if hasValue {
				return cliRun{}, "--" + name + " takes no value"
			}
			r.args = append(r.args, "--"+name)
			continue
		}
		if !hasValue {
			if i+1 >= len(rest) || strings.HasPrefix(rest[i+1], "-") {
				return cliRun{}, "--" + name + " needs a value"
			}
			i++
			value = rest[i]
		}
		if why := flagValueOK(f, value); why != "" {
			return cliRun{}, why
		}
		r.args = append(r.args, "--"+name+"="+value)
	}
	for _, req := range spec.required {
		if !have[req] {
			return cliRun{}, "k8g " + strings.Join(spec.path, " ") + " needs --" + req
		}
	}
	r.display = "k8g " + strings.Join(append(append([]string(nil), spec.path...), r.args...), " ")
	return r, ""
}

// flagValueOK checks one typed flag value: the characters of cliArgOK,
// a '/' in a resource and ',' between the values of a list.
func flagValueOK(f cliFlag, value string) string {
	refused := "refused value " + quoteArg(value) + " for --" + f.name + ": letters, digits and . _ : @ + = - only, at most 128"
	if strings.HasPrefix(value, "-") || len(value) > maxCLIArgLen {
		return refused
	}
	parts := []string{value}
	switch {
	case f.ref:
		parts = strings.Split(value, "/")
		if len(parts) < 2 || len(parts) > 3 {
			return "--" + f.name + " takes Kind/name or namespace/Kind/name"
		}
	case f.list:
		parts = strings.Split(value, ",")
	}
	for _, p := range parts {
		if !cliArgOK(p) {
			return refused
		}
		if len(f.values) > 0 && !containsFold(f.values, p) {
			return "--" + f.name + " must be one of " + strings.Join(f.values, ", ")
		}
	}
	return ""
}

func specFlag(spec cliCommand, name string) (cliFlag, bool) {
	for _, f := range spec.flags {
		if f.name == name {
			return f, true
		}
	}
	return cliFlag{}, false
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func flagNames(spec cliCommand) string {
	if len(spec.flags) == 0 {
		return "k8g " + strings.Join(spec.path, " ") + " takes no flag here"
	}
	var names []string
	for _, f := range spec.flags {
		names = append(names, "--"+f.name)
	}
	return "here it takes " + strings.Join(names, ", ")
}

// quoteArg shows a refused argument safely and briefly.
func quoteArg(a string) string {
	a = safe(a)
	if utf8.RuneCountInString(a) > 40 {
		a = string([]rune(a)[:40]) + "..."
	}
	return "'" + a + "'"
}

// cliNames lists the allowlist briefly.
func cliNames() string {
	return "doctor, version, explain, cases list|show|metrics|verify, incidents list|show|report, ask list|tools, k8g select, k8g correlate, slo list|status, sla list|status|report, rightsize, models list and console settings show"
}

// runner returns the source's runner, when it has one.
func (s *state) runner() (Runner, bool) {
	r, ok := s.src.(Runner)
	return r, ok
}

// cliJob validates a typed command and returns the job that runs it, or
// says why it cannot run.
func (s *state) cliJob(words []string) *job {
	r, why := parseCLI(words)
	if why != "" {
		s.record("run", "k8g "+strings.Join(words, " "), "refused", 0, why)
		s.fail(why)
		return nil
	}
	rn, ok := s.runner()
	if !ok {
		s.record("run", r.display, "refused", 0, "this console cannot run k8g commands")
		s.fail("this console cannot run k8g commands; run " + r.display + " in a terminal")
		return nil
	}
	setup := rn.RunSetup()
	if setup.Missing != "" {
		s.fail(safe(setup.Missing) + "; run " + r.display + " in a terminal")
		return nil
	}
	if r.spec.sre && !setup.SRE {
		s.warn(r.display + " reads SLO and SLA declarations: start the console with --sre-file <file>")
		return nil
	}
	if r.spec.db {
		if setup.DB == "" {
			s.warn(r.display + " reads an incidents database: start the console with --db <file> (the file 'k8g incidents --db' or 'k8g watch --db' writes)")
			return nil
		}
		if fi, err := os.Stat(setup.DB); err != nil || !fi.Mode().IsRegular() {
			s.fail("the --db file " + safe(setup.DB) + " is not a readable database file; nothing was run")
			return nil
		}
	}
	argv := append([]string(nil), r.spec.path...)
	argv = append(argv, r.args...)
	if setup.Pass != nil {
		for _, p := range setup.Pass(r.spec.path) {
			if !passOK(p) {
				s.fail("refused a passed-through flag; nothing was run")
				return nil
			}
			argv = append(argv, p)
		}
	}
	if r.spec.cluster && setup.Live {
		switch scope := s.src.Scope(); {
		case scope == "*":
			argv = append(argv, "--all-namespaces")
		case scope != "" && cliScopeOK(scope):
			argv = append(argv, "--namespace="+scope)
		}
	}
	if r.spec.path[0] == "doctor" {
		argv = append(argv, "--no-progress")
	}
	argv = append(argv, "--color=never")
	return &job{kind: "run", target: r.display, argv: argv}
}

// RunTimeoutFor is the bound of the run of args (the command path
// first): LongRunTimeout for rightsize, RunTimeout for the others.
func RunTimeoutFor(args []string) time.Duration {
	if len(args) > 0 && args[0] == "rightsize" {
		return LongRunTimeout
	}
	return RunTimeout
}

// passOK checks a flag the console passes through: --name=value, with no
// control character and a bounded length.
func passOK(p string) bool {
	name, _, ok := strings.Cut(strings.TrimPrefix(p, "--"), "=")
	if !strings.HasPrefix(p, "--") || !ok || len(p) > maxPassLen || name == "" || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// cliScopeOK checks a namespace scope before it is passed on.
func cliScopeOK(scope string) bool {
	if len(scope) > 64*51 {
		return false
	}
	for _, r := range scope {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == ',') {
			return false
		}
	}
	return true
}

// runResult is a finished command.
type runResult struct {
	display string
	argv    []string
	lines   []string
	exit    int
	took    time.Duration
	// cut is set when the output passed maxOutput or maxLines.
	cut      bool
	timedOut bool
	err      error
}

type runMsg struct {
	id  int
	res runResult
}

// runCLI runs args through the runner and sanitizes the output.
func runCLI(ctx context.Context, rn Runner, display string, args []string, width int) runResult {
	out := rn.Run(ctx, args, width)
	res := runResult{display: display, argv: args, took: out.Took, exit: out.Exit, cut: out.Cut, timedOut: out.TimedOut, err: out.Err}
	res.lines = sanitizeOutput(out.Output)
	if ctx.Err() != nil && !out.TimedOut {
		res.err, res.exit = context.Canceled, -1
	}
	return res
}

// sanitizeOutput turns raw output into lines safe to draw: escape
// sequences, control, format and bidi characters removed, a carriage
// return keeping what a terminal would show last, tabs expanded and each
// line bounded.
func sanitizeOutput(raw []byte) []string {
	text := strings.ToValidUTF8(string(raw), "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	parts := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(parts) == 1 && parts[0] == "" {
		return nil
	}
	out := make([]string, 0, len(parts))
	for _, l := range parts {
		if i := strings.LastIndexByte(strings.TrimRight(l, "\r"), '\r'); i >= 0 {
			l = l[i+1:]
		}
		out = append(out, cleanLine(ansi.Strip(l)))
	}
	return out
}

// cleanLine keeps printable runes, expands tabs and bounds the line.
func cleanLine(l string) string {
	var b strings.Builder
	col := 0
	for _, r := range l {
		if col >= maxLineRunes {
			break
		}
		switch {
		case r == '\t':
			n := 8 - col%8
			b.WriteString(strings.Repeat(" ", n))
			col += n
		case r == ' ' || unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r):
			b.WriteRune(r)
			col++
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// runJob starts a command in the background, one at a time.
func (m *model) runJob(j *job, now time.Time) []cmd {
	s := m.s
	for _, a := range s.running {
		if a.kind == "run" {
			s.warn(runningLabel(a, now) + " is still running; x cancels it")
			return nil
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	id := s.begin("run", j.target, "running "+j.target, now)
	s.running[len(s.running)-1].cancel = cancel
	rn, ok := s.runner()
	if !ok {
		s.finish(id)
		cancel()
		s.fail("this console cannot run k8g commands")
		return nil
	}
	argv, display, width := j.argv, j.target, max(40, m.w-4)
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		res := runResult{display: display, argv: argv, exit: -1}
		if err := guard(func() error {
			res = runCLI(ctx, rn, display, argv, width)
			return nil
		}); err != nil {
			res.err = err
		}
		return held(ctx, started, minBusy, runMsg{id: id, res: res})
	}}
}

// runDone handles a finished command: it is logged, then shown.
func (s *state) runDone(res runResult, now time.Time) {
	status := "ok"
	switch {
	case res.timedOut:
		status = "timeout"
	case res.cut && res.err != nil:
		status = "cut"
	case errors.Is(res.err, context.Canceled):
		status = "cancelled"
	case res.err != nil:
		status = "error"
	case res.exit != 0:
		status = "failed"
	}
	kept, detail := map[string]string{"ok": "ok", "timeout": "timeout", "cancelled": "cancelled"}[status], fmt.Sprintf("exit %d", res.exit)
	if kept == "" {
		kept = "failed"
	}
	if res.err != nil {
		detail = firstLine(res.err)
	}
	s.record("run", res.display, kept, res.took, detail)
	logged := ""
	if rn, ok := s.runner(); ok && len(res.argv) > 0 {
		if err := rn.RecordRun(res.argv, res.exit, status); err != nil {
			logged = "not recorded in the console audit log: " + safe(err.Error())
		}
	}
	if status == "cancelled" {
		s.say("cancelled " + res.display)
		return
	}
	if res.err != nil && !res.timedOut && !res.cut {
		s.fail(res.display + " did not run: " + safe(res.err.Error()))
		return
	}
	s.push(s.outputPage(res, logged))
	s.announce(s.caps.G().Check+" "+res.display+" finished in "+elapsed(res.took), tui.OK, now)
}

// outputPage shows a command's output: what ran, its exit code, then the
// output as it printed it, lines cut at the screen's edge rather than
// wrapped, so tables stay aligned. It is live, so / filters its lines.
func (s *state) outputPage(res runResult, logged string) page {
	return page{title: "Command", about: res.display, live: func(st *state, filter string) page {
		return st.outputResult(res, logged, filter)
	}}
}

func (s *state) outputResult(res runResult, logged, filter string) page {
	g := s.caps.G()
	role, label := tui.OK, fmt.Sprintf("exit %d", res.exit)
	switch {
	case res.timedOut:
		role, label = tui.Critical, "stopped after "+RunTimeoutFor(res.argv).String()
	case res.cut && res.err != nil:
		role, label = tui.Warning, "stopped at the output cap"
	case res.exit != 0:
		role = tui.Critical
	}
	sep := " · "
	if !s.caps.Unicode {
		sep = ", "
	}
	q := parseQuery(filter)
	var shown []string
	if q.empty() {
		shown = res.lines
	} else {
		for _, l := range res.lines {
			if q.match(fold(l)) {
				shown = append(shown, l)
			}
		}
	}
	head := []line{
		answer("COMMAND", tui.Keyword, safe(res.display)),
		txt("            ", role, g.Dot+" "+label, tui.Meta, sep+elapsed(res.took)+sep+fmt.Sprintf("%d %s", len(res.lines), plural(len(res.lines), "line", "lines"))),
	}
	if !q.empty() {
		head = append(head, countLine(len(shown), len(res.lines), "line", "lines", q))
	}
	var foot []line
	if res.cut {
		foot = append(foot, footnote(fmt.Sprintf("output cut at %d MiB or %d lines; run it in a terminal for the rest", MaxOutput>>20, MaxLines)))
	}
	if logged != "" {
		foot = append(foot, footnote(logged))
	}
	if len(res.argv) > 0 && res.argv[0] == "doctor" {
		if rn, ok := s.runner(); ok && !rn.RunSetup().Live {
			foot = append(foot, footnote("this console reads a file; doctor checks the current kubeconfig and context, not the file"))
		}
	}
	head = append(head, s.keys([2]string{"/", "filter lines"}, [2]string{"Shift+" + arrowsLR(s.caps), "scroll sideways"}, [2]string{"t", "text mode to copy"}, [2]string{"Esc", "back"}), nil)
	p := page{title: "Command", about: res.display, head: head, foot: foot, nowrap: true, match: q}
	for _, l := range shown {
		if !s.caps.Unicode {
			l = asciiGlyphs.Replace(l)
		}
		p.body = append(p.body, txt(" ", l))
	}
	if len(p.body) == 0 {
		if q.empty() {
			p.empty = "the command printed nothing"
		} else {
			p.empty = "no line matches '" + safe(q.raw) + "'"
		}
	}
	return p
}

// asciiGlyphs turns the symbols k8g's reports draw into the console's
// ASCII stand-ins, for a terminal without Unicode.
var asciiGlyphs = strings.NewReplacer("✓", "+", "✗", "x", "●", "*", "○", "o", "◐", "~", "→", "->", "›", ">", "█", "#", "░", ".", "─", "-", "├", "|", "└", "`", "│", "|", "…", "...", "–", "-", "·", "-", "▌", "|", "▏", "|")

func arrowsLR(c tui.Caps) string {
	if c.Unicode {
		return "←/→"
	}
	return "left/right"
}
