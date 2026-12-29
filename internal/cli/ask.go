package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/aitools"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// aiAnswersFlag names the console's --ai-answers flag.
const aiAnswersFlag = "ai-answers"

// AI answers modes.
const (
	aiOnDemand = "on-demand"
	aiAuto     = "auto"
	aiOff      = "off"
)

// noModelHelp says how to configure a model, for errors and the console.
const noModelHelp = "configure a model with --model-endpoint and --model (a model on this machine), --model-provider and --model, or --model-config; see docs/ai/providers.md"

// resolveAIAnswers combines --ai-answers with ai.answers of --config.
// When both declare a mode and they differ, the command stops: neither
// overrides the other. Undeclared, it is on-demand with a model and off
// without.
func resolveAIAnswers(flagValue string, flagSet bool, cfg *config.Config, haveModel bool) (string, error) {
	fromFile := ""
	if cfg != nil && cfg.AI != nil {
		fromFile = cfg.AI.Answers
	}
	if flagSet {
		switch flagValue {
		case aiOnDemand, aiAuto, aiOff:
		default:
			return "", fail(2, "--"+aiAnswersFlag+" must be on-demand, auto or off")
		}
		if fromFile != "" && fromFile != flagValue {
			return "", fail(2, fmt.Sprintf("--%s %s conflicts with ai.answers of %s (%s): neither overrides the other, so change one of them", aiAnswersFlag, flagValue, cfg.Source, fromFile))
		}
		return flagValue, nil
	}
	if fromFile != "" {
		return fromFile, nil
	}
	if haveModel {
		return aiOnDemand, nil
	}
	return aiOff, nil
}

// askRuntime asks the focused questions with the configured model: the
// same model flags, profiles, egress guard and logging as investigate.
type askRuntime struct {
	model askq.Model
	name  string
	// provider names where the model is, for logs: a provider preset,
	// a profile file or an endpoint.
	provider string
	setup    *modelSetup
	// opts are the question options (the answer language).
	opts askq.Options
	// tools turns on K8G's read-only AI tools for each question, at most
	// maxCalls calls, over toolsEnv (the snapshot and --db the caller
	// set).
	tools    bool
	maxCalls int
	toolsEnv askToolsEnv
	// mu serializes registering a snapshot's names with the guard.
	mu sync.Mutex
}

// newAskRuntime builds the runtime from model flags; model is nil when
// none is configured.
func newAskRuntime(mf *modelFlags) (*askRuntime, error) {
	built, err := mf.build()
	if err != nil {
		return nil, err
	}
	r := &askRuntime{setup: mf.setup, name: mf.Model(), provider: modelProviderLabel(mf)}
	if built == nil {
		return r, nil
	}
	// An endpoint this command could never reach (a non-loopback one
	// without --model-allow-nonloopback and its --model-allowed-host) is
	// a configuration error, said before anything is asked.
	if err := mf.invalidEndpoint(); err != nil {
		return nil, err
	}
	answerer, ok := built.(local.Answerer)
	if !ok {
		return nil, errors.New("the configured model cannot answer questions")
	}
	r.model = answerer
	if r.name == "" {
		r.name = "model profiles"
	}
	return r, nil
}

// modelProviderLabel names where the model of mf is, for logs, without
// keys or URLs' credentials (none are ever in a URL).
func modelProviderLabel(mf *modelFlags) string {
	switch {
	case mf.setup != nil && mf.setup.configFile != "":
		return "model-config profiles"
	case mf.conn.provider != "":
		return mf.conn.provider
	case mf.endpoint != "":
		return "endpoint " + mf.endpoint
	}
	return "none"
}

// external reports whether questions leave this machine.
func (r *askRuntime) external() bool { return r.setup.externalGuard() != nil }

// ask sends q about s, from snapshot b and report rep. With a model
// outside this machine, every name of the snapshot is registered for
// pseudonymization first, and an item in a denied namespace is refused
// before anything is built. It logs who asked what, never the content.
// With tools on, the model may run K8G's read-only AI tools over the
// runtime's toolsEnv.
func (r *askRuntime) ask(ctx context.Context, q askq.Question, s askq.Subject, b domain.Bundle, rep domain.Report) (askq.Answer, error) {
	if r == nil {
		return askq.Answer{}, askq.ErrNoModel
	}
	return r.askWith(ctx, q, s, b, rep, r.opts)
}

// askWith is ask with the question options opts (the console's answer
// language, which its Settings screen may change between questions).
func (r *askRuntime) askWith(ctx context.Context, q askq.Question, s askq.Subject, b domain.Bundle, rep domain.Report, opts askq.Options) (askq.Answer, error) {
	var tools *aitools.Broker
	if r != nil && r.tools && r.model != nil {
		tools = r.newAskBroker(ctx, q, s.Target, r.toolsEnv, r.maxCalls)
	}
	return r.askWithTools(ctx, q, s, b, rep, tools, opts)
}

// askWithTools is askWith with the tool broker of the question: nil asks
// once, without tools (--ai-tools off).
func (r *askRuntime) askWithTools(ctx context.Context, q askq.Question, s askq.Subject, b domain.Bundle, rep domain.Report, tools *aitools.Broker, opts askq.Options) (askq.Answer, error) {
	if r == nil || r.model == nil {
		return askq.Answer{}, askq.ErrNoModel
	}
	external := r.external()
	if g := r.setup.externalGuard(); g != nil {
		r.mu.Lock()
		registerBundleIdentifiers(g, b, rep)
		for _, ref := range s.Refs {
			registerRef(g, ref)
		}
		r.mu.Unlock()
		for _, ref := range s.Refs {
			if deniedRef(g, ref) {
				return askq.Answer{}, fmt.Errorf("the model egress policy denies sending data about namespace %s to a model outside this machine", evidence.Safe(ref.Namespace))
			}
		}
	}
	log := logx.From(ctx).Named("ask")
	where, toolsText := "on this machine", "AI tools off"
	if external {
		where = "outside this machine"
	}
	var t askq.Tools
	if tools != nil {
		t, toolsText = tools, fmt.Sprintf("AI tools on, at most %d call(s)", tools.MaxCallsAllowed())
	}
	log.Infof("%s asked %s about %s with model %s (%s, %s); %s", actor(), q.Name(), evidence.Safe(s.Target), evidence.Safe(r.name), evidence.Safe(r.provider), where, toolsText)
	a, err := askq.AskWithTools(ctx, r.model, r.name, external, q, s, opts, t)
	if err != nil {
		ran := 0
		if tools != nil {
			ran = len(tools.Calls())
		}
		log.Warnf("%s about %s failed after %d AI tool call(s): %s", q.Name(), evidence.Safe(s.Target), ran, evidence.Safe(err.Error()))
		return a, err
	}
	outcome := a.Status
	if a.Reason != "" {
		outcome += " (" + a.Reason + ")"
	}
	log.Infof("%s about %s: %s; %d cited, %d unknown citation(s), %d command(s) shown as text; data left this machine: %t; AI tools %s, %d call(s)", q.Name(), evidence.Safe(s.Target), outcome, len(a.Cited), len(a.UnknownCitations), len(a.Commands), external, a.Tools, len(a.ToolCalls))
	return a, nil
}

// subjectFor finds the item a question names in snap: a finding (by
// resource, and by rule when the resource has several), an incident (by
// its workload), an investigation (run on snap) or the coverage.
func subjectFor(ctx context.Context, q askq.Question, target, rule string, snap *console.Snapshot) (askq.Subject, domain.Report, error) {
	r := snap.Report
	if q.Kind == askq.KindCoverage {
		if target != "" {
			return askq.Subject{}, r, errors.New("coverage questions take no target")
		}
		return askq.FromCoverage(r, snap.Notes), r, nil
	}
	if target == "" {
		return askq.Subject{}, r, fmt.Errorf("%s needs a target: [namespace/]kind/name", q.Name())
	}
	ns, kind, name, err := domain.ParseTarget(target)
	if err != nil {
		return askq.Subject{}, r, err
	}
	same := func(ref domain.ResourceRef) bool {
		return strings.EqualFold(ref.Kind, kind) && strings.EqualFold(ref.Name, name) && (ns == "" || strings.EqualFold(ref.Namespace, ns))
	}
	switch q.Kind {
	case askq.KindFinding:
		var match []domain.Finding
		var rules []string
		for _, f := range domain.SortedFindings(r.Findings) {
			if same(f.Resource) && (rule == "" || strings.EqualFold(f.Analyzer, rule)) {
				match = append(match, f)
				rules = append(rules, f.Analyzer)
			}
		}
		switch len(match) {
		case 0:
			return askq.Subject{}, r, fmt.Errorf("no finding on %s%s in this snapshot; 'k8g scan' lists them", evidence.Safe(target), ruleText(rule))
		case 1:
			return askq.FromFinding(match[0], snap.Bundle), r, nil
		}
		return askq.Subject{}, r, fmt.Errorf("%s has %d findings; name one with --rule: %s", evidence.Safe(target), len(match), strings.Join(rules, ", "))
	case askq.KindIncident:
		for _, inc := range r.Incidents {
			if same(inc.Resource) {
				return askq.FromIncident(inc, r, snap.Bundle), r, nil
			}
		}
		return askq.Subject{}, r, fmt.Errorf("no incident for %s in this snapshot; incidents are named by their owning workload ('k8g scan' lists them)", evidence.Safe(target))
	case askq.KindInvestigation:
		rep, err := console.Investigate(ctx, snap, target)
		if err != nil {
			return askq.Subject{}, r, err
		}
		return askq.FromInvestigation(rep, target, snap.Bundle), rep, nil
	}
	return askq.Subject{}, r, fmt.Errorf("question %s cannot be asked yet", q.Name())
}

func ruleText(rule string) string {
	if rule == "" {
		return ""
	}
	return " for rule " + evidence.Safe(rule)
}

func askCommand(out io.Writer, output *string, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error), rs *rightsizeEnv) *cobra.Command {
	p := &askParams{mf: &modelFlags{}, sel: &selectionFlags{}, all: all, sf: &sreFlags{}, rs: rs}
	var list bool
	listCatalog := func() error {
		qs := askq.Catalog()
		switch *output {
		case "json", "yaml":
			return writeStructured(out, *output, qs)
		}
		w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "QUESTION\tASKS\tTARGET")
		for _, q := range qs {
			t := "[namespace/]kind/name"
			switch q.Kind {
			case askq.KindCoverage:
				t = "none"
			case askq.KindCase:
				t = "incident ID, with --db"
			case askq.KindSLO:
				t = "SLO name, with --sre-file"
			case askq.KindSLA:
				t = "SLA name, with --sre-file and --period"
			case askq.KindSelection:
				t = "selection flags and --with"
			case askq.KindWorkload:
				t = "[namespace/]kind/name of a workload or Pod (rightsize: with --prometheus-endpoint)"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", q.Name(), q.Label, t)
		}
		return w.Flush()
	}
	cmd := &cobra.Command{
		Use:   "ask QUESTION [TARGET]",
		Short: "Ask the configured AI model one fixed question about one finding, incident, investigation, workload, selection or the coverage",
		Long: `Asks the configured model one question from a fixed list about one
item of a snapshot, and prints its answer. It is not a chat: the
questions are predetermined, and only that item's own data is sent
(its findings, evidence excerpts, timeline, hypotheses and the
built-in knowledge pack's notes), as data the model is told never to
follow.

Every answer is unverified: K8G's rules decide, never the model. The
answer is checked before you see it: control characters and links that
were not in the data are refused, citations count only for evidence
that was sent, and any command it suggests is shown for you to run,
marked "only reads the cluster" or "check it yourself before you run
it". No command it suggests is ever run by K8G.

With AI tools on (the default; --ai-tools, ai.tools of --config), the
model may also ask K8G to run its read-only AI tools before it answers,
to check its answer against K8G's own data: findings, an investigation,
a rule's notes, topology neighbors, coverage, incidents, selections,
correlations, why a workload is down, cases and metrics with --db,
K8G's offline checks and the knowledge pack. 'k8g ask
tools' lists them. K8G validates, bounds, runs (in-process, on the same
snapshot), logs and lists every call it chose; --ai-tools-max-calls
bounds them (default 6, at most 12). A model that cannot call tools is
asked once without them, and the answer says so.

'k8g ask list' shows the questions. A finding is named by its resource,
with --rule when the resource has several; an incident by its owning
workload; an investigation by its target, which is investigated first;
coverage questions take no target; a case question by its incident ID,
from the --db file 'k8g cases' reads (actors and owners are sent as
person-1, person-2, ..., never by name); an SLO or SLA question by its
declared name, evaluated first like 'k8g slo status' or 'k8g sla
status' (an SLA's party is sent as party-1, its owner as person-1, and
an SLO's PromQL is never sent); a workload/rightsize question
by its workload, whose 14-day rightsizing is computed first from
--prometheus-endpoint (only the computed facts are sent).

workload/why-down asks why an app is down or failing, about a workload
or one of its Pods: K8G sends its Pods by state, the investigation's
ranked hypotheses, the change timeline, how the failing Pods differ from
the rest and how they relate to their Nodes, ConfigMaps, Secrets (by
name), PVCs, Services and Services with no ready endpoint. The answer
must point to one resource of that data ("Points to:"); any other
resource it names (Kind/namespace/name, namespace/Kind/name, "Kind
namespace/name" or Node/name) that is not in the data sent is removed
and marked. Without a model, K8G answers it itself from its rules: top
hypothesis (or, when nothing ranks, the strongest finding), evidence,
related resources and one read-only check, in the --language asked.
selection/correlation takes the selection flags of 'k8g select' and
--with, as 'k8g correlate' does.

--text routes a sentence in Portuguese or English ("meu app web caiu")
locally to one question and target ('k8g why' is the same); several
or no matching resources list candidates and exit 2. The sentence is
never sent, logged or saved. --language (or ai.language in --config)
asks for answers in en or pt-BR.

It needs a model, set with the same flags as investigate, except for
workload/why-down. A model
outside this machine gets pseudonyms instead of names, through the
egress guard. The command logs who asked which question about what,
with which model and whether data left the machine, and every tool call
with its validated arguments and outcome, never the content.
It exits 1 when the answer is refused, and 2, before anything is read
or asked, for a flag the question does not use. See docs/ai/ask.md.`,
		Example: `# List the questions
k8g ask list
# What does this finding mean? Local model, saved snapshot
k8g ask finding/explain demo/pod/web --file snapshot.json \
  --model-endpoint http://127.0.0.1:11434 --model qwen3
# A resource with several findings: name the rule
k8g ask finding/next-check demo/pod/web --rule pod.crash-loop --model-config models.json
# Summarize an incident, as JSON
k8g ask incident/summary shop/deployment/checkout --model-config models.json -o json
# What could the partial lists hide?
k8g ask coverage/gaps -n shop --model-config models.json
# Hand a case over to the next on-call
k8g ask case/handoff <incident-id> --db k8g.db --model-config models.json
# Why is this SLO's budget burning? Why is this SLA at risk?
k8g ask slo/burn checkout-availability --sre-file sre.yaml --model-config models.json
k8g ask sla/risk checkout-gold --period current --sre-file sre.yaml --db k8g.db --model-config models.json
# Why is this app down? K8G answers without a model
k8g ask workload/why-down shop/deployment/web
# In your words, answered in Portuguese
k8g ask --text "meu app web caiu" -n shop --language pt-BR --model-config models.json
# How do the failing checkout Pods relate to the db Deployment?
k8g ask selection/correlation -n shop -l app=checkout --status failing --with deployment/db --model-config models.json
# Why these resource settings? From 14 days of Prometheus usage
k8g ask workload/rightsize shop/deployment/checkout --prometheus-endpoint http://127.0.0.1:9090 --model-config models.json`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if list || (len(args) == 1 && strings.EqualFold(args[0], "list")) {
				defer p.mf.setup.close()
				return listCatalog()
			}
			return runAsk(cmd, out, *output, cfg, collect, p, args)
		},
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List the questions",
		Long: `Lists the fixed questions, with the kind of item each is about and the
target it takes.`,
		Example: `# List the questions
k8g ask list
# As JSON
k8g ask list -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error { return listCatalog() },
	}
	cmd.AddCommand(listCmd, askToolsCommand(out, output))
	p.register(cmd)
	cmd.Flags().StringVar(&p.dbPath, "db", "", "SQLite file 'k8g cases' reads, for case questions, incident SLIs and the AI's case tools")
	cmd.Flags().StringVar(&p.rule, "rule", "", "The finding's rule, when its resource has several (e.g. pod.crash-loop)")
	cmd.Flags().StringVar(&p.text, "text", "", "Route a sentence (pt-BR or en, e.g. \"meu app web caiu\") to one question and target, locally")
	cmd.Flags().StringVar(&p.with, "with", "", "For selection/correlation: the other resource, Kind/name or namespace/Kind/name")
	p.sel.register(cmd, false)
	cmd.Flags().StringVar(&p.period, "period", "current", "SLA period for sla questions: current, previous, YYYY-MM or YYYY-Qn")
	p.sf.registerOn(cmd.Flags(), false)
	cmd.Flags().BoolVar(&list, "list", false, "List the questions and exit")
	return cmd
}

// renderAnswer prints an answer as a report.
func renderAnswer(out io.Writer, a askq.Answer) error {
	v := newReportView(out)
	if a.Deterministic {
		v.title("ask", v.caps.Paint(tui.Keyword, a.Question), evidence.Safe(a.Target), "K8G's rules, no model")
	} else {
		v.title("ask", v.caps.Paint(tui.Keyword, a.Question), evidence.Safe(a.Target), "model "+evidence.Safe(a.Model), "unverified")
	}
	v.line("")
	if a.Status == askq.StatusRefused {
		v.wrapped(3, 2, tui.Warning, "REFUSED  "+a.Reason)
		v.line("")
		v.wrapped(3, 0, tui.Meta, "The answer failed K8G's checks and is not shown. No command was run.")
		renderToolCalls(v, a)
		return v.flush(out)
	}
	v.wrapped(3, 0, tui.Strong, a.Label)
	for _, l := range a.Lines {
		v.wrapped(5, 2, tui.Plain, l)
	}
	if a.Truncated {
		v.wrapped(5, 0, tui.Meta, "(cut to its bounds)")
	}
	if len(a.Cited) > 0 {
		v.heading("CITED EVIDENCE")
		for _, c := range a.Cited {
			v.wrapped(3, 6, tui.Plain, c.Label+"  "+c.Summary)
		}
	}
	if len(a.UnknownCitations) > 0 {
		v.wrapped(3, 0, tui.Warning, "removed citations of evidence that was not sent: "+strings.Join(a.UnknownCitations, ", "))
	}
	if len(a.Pointers) > 0 {
		v.heading("POINTS TO")
		for _, r := range a.Pointers {
			v.wrapped(3, 2, tui.Plain, v.resource(r))
		}
	}
	if a.UnknownResources > 0 {
		v.wrapped(3, 0, tui.Warning, fmt.Sprintf("removed %d %s the answer named that %s not in the data sent", a.UnknownResources, pluralWord(a.UnknownResources, "resource", "resources"), pluralWord(a.UnknownResources, "is", "are")))
	}
	if len(a.Commands) > 0 {
		v.heading("RUN IT YOURSELF  commands the answer suggests; K8G never runs them")
		for _, c := range a.Commands {
			role := tui.OK
			if !c.ReadOnly {
				role = tui.Warning
			}
			v.wrapped(3, 2, tui.Plain, c.Text)
			v.wrapped(5, 0, role, c.Note)
		}
	}
	renderToolCalls(v, a)
	v.line("")
	if a.Deterministic {
		v.wrapped(1, 0, tui.Meta, "NOTE  K8G's own answer from its rules and the snapshot; no model was asked and nothing left this machine. Relations and timing, not proof of cause. Nothing was run.")
		return v.flush(out)
	}
	ran := "Nothing was run."
	if len(a.ToolCalls) > 0 {
		ran = "Only K8G's read-only tools above were run, by K8G."
	}
	v.wrapped(1, 0, tui.Meta, "NOTE  An AI answer, unverified: K8G's rules decide. "+ran+" Data left this machine: "+yesNo(a.DataLeftMachine)+".")
	return v.flush(out)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// askAnswer asks q about s, which holds no snapshot data, and prints the
// answer.
func askAnswer(cmd *cobra.Command, out io.Writer, output string, rt *askRuntime, q askq.Question, s askq.Subject) error {
	a, err := rt.ask(cmd.Context(), q, s, domain.Bundle{}, domain.Report{})
	if err != nil {
		return fail(1, "the model did not answer: "+err.Error())
	}
	switch output {
	case "json", "yaml":
		err = writeStructured(out, output, a)
	default:
		err = renderAnswer(out, a)
	}
	if err != nil {
		return err
	}
	if a.Status == askq.StatusRefused {
		return fail(1, "the answer was refused: "+a.Reason)
	}
	return nil
}

// askCase asks a case question about the case of incident id in dbPath,
// read with sre.LoadCase; no cluster is read.
func askCase(cmd *cobra.Command, out io.Writer, output string, rt *askRuntime, q askq.Question, id, dbPath string) error {
	if dbPath == "" {
		return fail(2, q.Name()+" needs --db, the file 'k8g cases' reads")
	}
	if id == "" {
		return fail(2, q.Name()+" needs an incident ID; 'k8g cases list' shows them")
	}
	store, err := openExistingStore(dbPath, "k8g ask "+q.Name())
	if err != nil {
		return err
	}
	defer store.Close()
	c, err := sre.LoadCase(cmd.Context(), store, id)
	switch {
	case errors.Is(err, sre.ErrNoCase):
		return fail(3, "no incident or case with this ID")
	case errors.Is(err, sre.ErrInvalid):
		return fail(2, err.Error())
	case err != nil:
		return fail(1, "cannot read the case: "+err.Error())
	}
	rt.toolsEnv.cases, rt.toolsEnv.dbPath = store, dbPath
	return askAnswer(cmd, out, output, rt, q, askq.FromCase(c))
}

// askSRE asks an SLO or SLA question about the declaration named, after
// evaluating it like 'k8g slo status' or 'k8g sla status'.
func askSRE(cmd *cobra.Command, out io.Writer, output string, cfg *config.Config, rt *askRuntime, sf *sreFlags, q askq.Question, name, period string) error {
	if name == "" {
		return fail(2, q.Name()+" needs the name of a declared "+string(q.Kind)+"; 'k8g "+string(q.Kind)+" list' shows them")
	}
	var (
		s     askq.Subject
		names map[string]string
	)
	if q.Kind == askq.KindSLO {
		rep, err := runSLOs(cmd, cfg, sf, []string{name})
		if err != nil {
			return err
		}
		s = askq.FromSLO(rep.SLOs[0])
		names = askq.SLOPseudonyms(rep.SLOs[0])
	} else {
		rep, err := runSLAs(cmd, cfg, sf, []string{name}, period)
		if err != nil {
			return err
		}
		s = askq.FromSLA(rep.SLAs[0])
		names = askq.SLAPseudonyms(rep.SLAs[0])
	}
	a, err := rt.ask(cmd.Context(), q, s, domain.Bundle{}, domain.Report{})
	if err != nil {
		return fail(1, "the model did not answer: "+err.Error())
	}
	// The declared names went to the model as slo-1, sla-1; the answer
	// shown here names them again.
	a = askq.RestoreNames(a, names)
	switch output {
	case "json", "yaml":
		err = writeStructured(out, output, a)
	default:
		err = renderAnswer(out, a)
	}
	if err != nil {
		return err
	}
	if a.Status == askq.StatusRefused {
		return fail(1, "the answer was refused: "+a.Reason)
	}
	return nil
}
