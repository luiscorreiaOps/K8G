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
	setup *modelSetup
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
	r := &askRuntime{setup: mf.setup, name: mf.Model()}
	if built == nil {
		return r, nil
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

// external reports whether questions leave this machine.
func (r *askRuntime) external() bool { return r.setup.externalGuard() != nil }

// ask sends q about s, from snapshot b and report rep. With a model
// outside this machine, every name of the snapshot is registered for
// pseudonymization first, and an item in a denied namespace is refused
// before anything is built. It logs who asked what, never the content.
func (r *askRuntime) ask(ctx context.Context, q askq.Question, s askq.Subject, b domain.Bundle, rep domain.Report) (askq.Answer, error) {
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
	log.Infof("%s asked %s about %s with model %s; data leaves this machine: %t", actor(), q.Name(), evidence.Safe(s.Target), evidence.Safe(r.name), external)
	a, err := askq.Ask(ctx, r.model, r.name, external, q, s)
	if err != nil {
		log.Warnf("%s about %s failed: %s", q.Name(), evidence.Safe(s.Target), evidence.Safe(err.Error()))
		return a, err
	}
	log.Infof("%s about %s: %s %s; %d cited, %d unknown citation(s), %d command(s) shown as text", q.Name(), evidence.Safe(s.Target), a.Status, a.Reason, len(a.Cited), len(a.UnknownCitations), len(a.Commands))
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

func askCommand(out io.Writer, output *string, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	mf := &modelFlags{}
	var file, rule, dbPath, period string
	var list bool
	sf := &sreFlags{}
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
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", q.Name(), q.Label, t)
		}
		return w.Flush()
	}
	cmd := &cobra.Command{
		Use:   "ask QUESTION [TARGET]",
		Short: "Ask the configured AI model one fixed question about one finding, incident, investigation or the coverage",
		Long: `Asks the configured model one question from a fixed list about one
item of a snapshot, and prints its answer. It is not a chat: the
questions are predetermined, and only that item's own data is sent
(its findings, evidence excerpts, timeline, hypotheses and the
built-in knowledge pack's notes), as data the model is told never to
follow.

Every answer is unverified: K8G's rules decide, never the model. The
answer is checked before you see it: control characters and links that
were not in the data are refused, citations count only for evidence
that was sent, and any command it suggests is shown as text, marked
read-only or "not run and not endorsed". Nothing is ever run.

'k8g ask list' shows the questions. A finding is named by its resource,
with --rule when the resource has several; an incident by its owning
workload; an investigation by its target, which is investigated first;
coverage questions take no target; a case question by its incident ID,
from the --db file 'k8g cases' reads (actors and owners are sent as
person-1, person-2, ..., never by name); an SLO or SLA question by its
declared name, evaluated first like 'k8g slo status' or 'k8g sla
status' (an SLA's party is sent as party-1, its owner as person-1, and
an SLO's PromQL is never sent).

It needs a model, set with the same flags as investigate. A model
outside this machine gets pseudonyms instead of names, through the
egress guard. The command logs who asked which question about what,
with which model and whether data left the machine, never the content.
It exits 1 when the answer is refused. See docs/ai/ask.md.`,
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
k8g ask sla/risk checkout-gold --period current --sre-file sre.yaml --db k8g.db --model-config models.json`,
		Args: cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			defer mf.setup.close()
			if list || (len(args) == 1 && strings.EqualFold(args[0], "list")) {
				return listCatalog()
			}
			if len(args) == 0 {
				return fail(2, "name a question ('k8g ask list' shows them) and its target")
			}
			q, err := askq.Lookup(args[0])
			if err != nil {
				return fail(2, err.Error())
			}
			target := ""
			if len(args) == 2 {
				target = args[1]
			}
			if rule != "" && q.Kind != askq.KindFinding {
				return fail(2, "--rule is for finding questions")
			}
			if cfg.AI != nil && cfg.AI.Answers == aiOff {
				return fail(2, "ai.answers is off in "+cfg.Source+": nothing is sent to a model")
			}
			rt, err := newAskRuntime(mf)
			if err != nil {
				return fail(2, err.Error())
			}
			if rt.model == nil {
				return fail(2, "k8g ask needs a model: "+noModelHelp)
			}
			if q.Kind == askq.KindCase {
				return askCase(cmd, out, *output, rt, q, target, dbPath)
			}
			if q.Kind == askq.KindSLO || q.Kind == askq.KindSLA {
				sf.db = dbPath
				return askSRE(cmd, out, *output, cfg, rt, sf, q, target, period)
			}
			if cmd.Flags().Changed("sre-file") || cmd.Flags().Changed("period") {
				return fail(2, "--sre-file and --period are for slo and sla questions")
			}
			if dbPath != "" {
				return fail(2, "--db is for case questions")
			}
			var snap *console.Snapshot
			if file != "" {
				b, err := evidence.Load(file)
				if err != nil {
					return fail(2, "cannot load evidence file: "+err.Error())
				}
				snap = console.Analyze(b, 0, nil)
			} else {
				b, err := collect(cmd.Context())
				if err != nil {
					return err
				}
				snap = console.Analyze(b, 0, nil)
			}
			s, rep, err := subjectFor(cmd.Context(), q, target, rule, snap)
			if err != nil {
				return fail(2, err.Error())
			}
			a, err := rt.ask(cmd.Context(), q, s, snap.Bundle, rep)
			if err != nil {
				return fail(1, "the model did not answer: "+err.Error())
			}
			switch *output {
			case "json", "yaml":
				err = writeStructured(out, *output, a)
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
	cmd.AddCommand(listCmd)
	mf.register(cmd, "Model URL: a loopback origin such as http://127.0.0.1:8088, or a provider base URL", "Model name served by --model-endpoint or the provider")
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file 'k8g cases' reads, for case questions and incident SLIs")
	cmd.Flags().StringVar(&period, "period", "current", "SLA period for sla questions: current, previous, YYYY-MM or YYYY-Qn")
	sf.registerOn(cmd.Flags(), false)
	cmd.Flags().StringVar(&file, "file", "", "Read a saved evidence file (from scan --export) instead of collecting")
	cmd.Flags().StringVar(&rule, "rule", "", "The finding's rule, when its resource has several (e.g. pod.crash-loop)")
	cmd.Flags().BoolVar(&list, "list", false, "List the questions and exit")
	return cmd
}

// renderAnswer prints an answer as a report.
func renderAnswer(out io.Writer, a askq.Answer) error {
	v := newReportView(out)
	v.title("ask", v.caps.Paint(tui.Keyword, a.Question), evidence.Safe(a.Target), "model "+evidence.Safe(a.Model), "unverified")
	v.line("")
	if a.Status == askq.StatusRefused {
		v.wrapped(3, 2, tui.Warning, "REFUSED  "+a.Reason)
		v.line("")
		v.wrapped(3, 0, tui.Meta, "The answer failed K8G's checks and is not shown. Nothing was run.")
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
	if len(a.Commands) > 0 {
		v.heading("COMMANDS")
		for _, c := range a.Commands {
			role := tui.OK
			if !c.ReadOnly {
				role = tui.Warning
			}
			v.wrapped(3, 2, tui.Plain, c.Text)
			v.wrapped(5, 0, role, c.Note)
		}
	}
	v.line("")
	v.wrapped(1, 0, tui.Meta, "NOTE  An AI answer, unverified: K8G's rules decide. Nothing was run. Data left this machine: "+yesNo(a.DataLeftMachine)+".")
	return v.flush(out)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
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
	a, err := rt.ask(cmd.Context(), q, askq.FromCase(c), domain.Bundle{}, domain.Report{})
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

// askSRE asks an SLO or SLA question about the declaration named, after
// evaluating it like 'k8g slo status' or 'k8g sla status'.
func askSRE(cmd *cobra.Command, out io.Writer, output string, cfg *config.Config, rt *askRuntime, sf *sreFlags, q askq.Question, name, period string) error {
	if name == "" {
		return fail(2, q.Name()+" needs the name of a declared "+string(q.Kind)+"; 'k8g "+string(q.Kind)+" list' shows them")
	}
	var s askq.Subject
	if q.Kind == askq.KindSLO {
		rep, err := runSLOs(cmd, cfg, sf, []string{name})
		if err != nil {
			return err
		}
		s = askq.FromSLO(rep.SLOs[0])
	} else {
		rep, err := runSLAs(cmd, cfg, sf, []string{name}, period)
		if err != nil {
			return err
		}
		s = askq.FromSLA(rep.SLAs[0])
	}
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
