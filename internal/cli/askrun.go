package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// askParams are the flags of 'k8g ask' and 'k8g why'.
type askParams struct {
	mf                                       *modelFlags
	tf                                       *aiToolsFlags
	sel                                      *selectionFlags
	all                                      *bool
	sf                                       *sreFlags
	rs                                       *rightsizeEnv
	file, rule, dbPath, text, with, language string
	period                                   string
}

// register adds the flags ask and why share: model, --file, --language.
func (p *askParams) register(cmd *cobra.Command) {
	p.mf.register(cmd, "Model URL: a loopback origin such as http://127.0.0.1:8088, or a provider base URL", "Model name served by --model-endpoint or the provider")
	cmd.Flags().StringVar(&p.file, "file", "", "Read a saved evidence file (from scan --export) instead of collecting")
	cmd.Flags().StringVar(&p.language, "language", "", "Answer language: en or pt-BR (or ai.language in --config; they must agree)")
	if p.tf == nil {
		p.tf = &aiToolsFlags{}
	}
	p.tf.register(cmd)
}

// resolveLanguage combines --language with ai.language of --config: both
// declared and different is an error, never an override.
func resolveLanguage(flagValue string, flagSet bool, cfg *config.Config) (askq.Language, error) {
	fromFile := ""
	if cfg != nil && cfg.AI != nil {
		fromFile = cfg.AI.Language
	}
	if flagSet {
		l, err := askq.ParseLanguage(flagValue)
		if err != nil {
			return "", fail(2, "--language: "+err.Error())
		}
		if fromFile != "" && fromFile != string(l) {
			return "", fail(2, fmt.Sprintf("--language %s conflicts with ai.language of %s (%s): neither overrides the other, so change one of them", l, cfg.Source, fromFile))
		}
		return l, nil
	}
	if fromFile != "" {
		l, err := askq.ParseLanguage(fromFile)
		if err != nil {
			return "", fail(2, "ai.language: "+err.Error())
		}
		return l, nil
	}
	return "", nil
}

// targetText is ref as ask takes a target: namespace/Kind/name.
func targetText(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return r.Kind + "/" + r.Name
	}
	return r.Namespace + "/" + r.Kind + "/" + r.Name
}

// runAsk answers one question: named with its target in args, or routed
// from --text. workload/why-down answers without a model, from K8G's own
// rules, when none is configured or ai.answers is off.
func runAsk(cmd *cobra.Command, out io.Writer, output string, cfg *config.Config, collect func(context.Context) (domain.Bundle, error), p *askParams, args []string) error {
	defer p.mf.setup.close()
	lang, err := resolveLanguage(p.language, cmd.Flags().Changed("language"), cfg)
	if err != nil {
		return err
	}
	if p.tf == nil {
		p.tf = &aiToolsFlags{}
	}
	toolsOn, maxCalls, err := p.tf.resolve(cfg)
	if err != nil {
		return err
	}
	var q askq.Question
	target := ""
	if p.text != "" {
		if len(args) > 0 {
			return fail(2, "--text replaces the question and target: give one or the other")
		}
	} else {
		if len(args) == 0 {
			return fail(2, "name a question ('k8g ask list' shows them) and its target, or route a sentence with --text")
		}
		if q, err = askq.Lookup(args[0]); err != nil {
			return fail(2, err.Error())
		}
		if len(args) == 2 {
			target = args[1]
		}
	}
	answersOff := cfg.AI != nil && cfg.AI.Answers == aiOff
	rt, err := newAskRuntime(p.mf)
	if err != nil {
		return fail(2, err.Error())
	}
	rt.opts = askq.Options{Language: lang}
	rt.tools, rt.maxCalls = toolsOn, maxCalls
	needModel := func(q askq.Question) error {
		if q.Kind == askq.KindWorkload && q.ID != "rightsize" {
			return nil // K8G answers why-down itself without a model
		}
		if answersOff {
			return fail(2, "ai.answers is off in "+cfg.Source+": nothing is sent to a model")
		}
		if rt.model == nil {
			return fail(2, "k8g ask needs a model: "+noModelHelp)
		}
		return nil
	}
	// Every flag given must be one the question uses: checked here, before
	// anything is read or asked, so none is silently ignored. --db serves
	// the AI's tools only when a model answers with them on (why-down is
	// answered by K8G's rules without a model).
	toolsRun := toolsOn && rt.model != nil && !answersOff
	asked := useText
	if p.text == "" {
		asked = q.Name()
	}
	if err := checkAskFlags(cmd, askUse(q, p.text != ""), asked, toolsRun); err != nil {
		return err
	}
	if p.text == "" {
		if err := needModel(q); err != nil {
			return err
		}
		if q.Kind == askq.KindCase {
			return askCase(cmd, out, output, rt, q, target, p.dbPath)
		}
		if q.Kind == askq.KindWorkload && q.ID == "rightsize" {
			w, window, err := p.rs.rightsizeFor(cmd, target, p.file, &p.sf.plain)
			if err != nil {
				return err
			}
			return askAnswer(cmd, out, output, rt, q, askq.FromRightsize(w, window))
		}
		if q.Kind == askq.KindSLO || q.Kind == askq.KindSLA {
			p.sf.db = p.dbPath
			return askSRE(cmd, out, output, cfg, rt, p.sf, q, target, p.period)
		}
	}
	if p.dbPath != "" {
		store, err := openExistingStore(p.dbPath, "k8g ask")
		if err != nil {
			return err
		}
		defer store.Close()
		rt.toolsEnv.cases, rt.toolsEnv.dbPath = store, p.dbPath
	}
	snap, err := loadSnapshot(cmd.Context(), p.file, collect)
	if err != nil {
		return err
	}
	rt.toolsEnv.snap = snap
	log := logx.From(cmd.Context()).Named("ask")
	if p.text != "" {
		routed := askq.Route(p.text, askq.NewIndex(snap.Bundle, snap.Report))
		q = routed.Question
		// Only the routed question and target are logged, never the text.
		log.Infof("%s routed a text to %s about %s", actor(), q.Name(), evidence.Safe(targetOrNone(routed.Target)))
		errOut := cmd.ErrOrStderr()
		fmt.Fprintf(errOut, "routed to %s", q.Name())
		if routed.Target.Name != "" {
			fmt.Fprintf(errOut, " about %s", evidence.Safe(targetText(routed.Target)))
		}
		fmt.Fprintf(errOut, " (%s)\n", routed.Reason)
		if q.Kind != askq.KindCoverage && routed.Target.Name == "" {
			if len(routed.Candidates) == 0 {
				return fail(2, "the text names no resource of this snapshot; name one with 'k8g ask "+q.Name()+" [namespace/]kind/name'")
			}
			fmt.Fprintln(errOut, "candidates:")
			for _, c := range routed.Candidates {
				fmt.Fprintf(errOut, "  k8g ask %s %s\n", q.Name(), evidence.Safe(targetText(c)))
			}
			return fail(2, "the text does not name one resource; pick one of the candidates above")
		}
		if err := needModel(q); err != nil {
			return err
		}
		if routed.Target.Name != "" {
			target = targetText(routed.Target)
		}
	}
	var (
		s   askq.Subject
		rep = snap.Report
		wd  *askq.WhyDown
	)
	switch q.Kind {
	case askq.KindSelection:
		if target != "" {
			return fail(2, "selection/correlation takes the selection flags and --with, not a target")
		}
		if s, err = selectionSubject(cmd, cfg, *p.all, p, snap); err != nil {
			return err
		}
	case askq.KindWorkload:
		w, subject, err := whyDownSubject(cmd.Context(), target, snap)
		if err != nil {
			return err
		}
		s, wd = subject, &w
	default:
		if s, rep, err = subjectFor(cmd.Context(), q, target, p.rule, snap); err != nil {
			return fail(2, err.Error())
		}
	}
	var a askq.Answer
	if wd != nil && (rt.model == nil || answersOff) {
		log.Infof("%s asked %s about %s; answered by K8G's rules, no model", actor(), q.Name(), evidence.Safe(s.Target))
		a = askq.WhyDownFallback(*wd, s, rt.opts)
	} else {
		if a, err = rt.ask(cmd.Context(), q, s, snap.Bundle, rep); err != nil {
			return fail(1, "the model did not answer: "+err.Error())
		}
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

// Uses of 'k8g ask' flags: a question's kind, workload/why-down and
// workload/rightsize apart, or --text.
const (
	useText      = "--text"
	useWhyDown   = "workload/why-down"
	useRightsize = "workload/rightsize"
)

// askUse is what the flags of a run are checked against: q's kind (its
// name for the two workload questions), or useText.
func askUse(q askq.Question, text bool) string {
	switch {
	case text:
		return useText
	case q.Kind == askq.KindWorkload && q.ID == "rightsize":
		return useRightsize
	case q.Kind == askq.KindWorkload:
		return useWhyDown
	}
	return string(q.Kind)
}

// askFlagScope says which uses a group of 'k8g ask' flags serves;
// withTools lists the uses they serve only when a model answers with AI
// tools on.
type askFlagScope struct {
	flags     []string
	what      string
	uses      []string
	withTools []string
	toolsWhat string
}

var (
	snapshotUses = []string{string(askq.KindFinding), string(askq.KindIncident), string(askq.KindInvestigation), string(askq.KindCoverage), string(askq.KindSelection), useWhyDown, useText}
	// askFlagScopes is the one table of which question uses which flag.
	// Flags not listed (model, AI tools, --language, output) serve every
	// question.
	askFlagScopes = []askFlagScope{
		{flags: []string{"rule"}, what: "finding questions (the finding's rule, when its resource has several)", uses: []string{string(askq.KindFinding)}},
		{flags: []string{"with", "selector", "owner", "node", "name", "status", "kind", "ref", "refs-file", "limit"}, what: "selection/correlation (the members and the other resource)", uses: []string{string(askq.KindSelection)}},
		{flags: []string{"sre-file", "prometheus-url", "header", "header-file", "at"}, what: "slo and sla questions (the declarations and their evaluation)", uses: []string{string(askq.KindSLO), string(askq.KindSLA)}},
		{flags: []string{"period"}, what: "sla questions (the SLA period)", uses: []string{string(askq.KindSLA)}},
		{flags: []string{"prometheus-endpoint", "prometheus-header", "prometheus-header-file"}, what: "workload/rightsize (its usage history)", uses: []string{useRightsize}},
		{flags: []string{plaintextCredentialsFlag}, what: "workload/rightsize, slo and sla questions (a credential header over plain http to Prometheus)", uses: []string{useRightsize, string(askq.KindSLO), string(askq.KindSLA)}},
		{flags: []string{"file"}, what: "questions about a snapshot (a saved evidence file instead of collecting)", uses: append([]string{useRightsize}, snapshotUses...)},
		{flags: []string{"db"}, what: "case, slo and sla questions", uses: []string{string(askq.KindCase), string(askq.KindSLO), string(askq.KindSLA)},
			withTools: snapshotUses, toolsWhat: "the AI's case tools, when a model answers with AI tools on (not with no model, ai.answers off or --ai-tools off)"},
	}
)

// checkAskFlags refuses, with exit 2, the first flag given for a use it
// does not serve, naming the flag, what it is for and what was asked
// (the question's name or --text). toolsRun says whether a model answers
// with AI tools on, which the withTools uses of a scope need.
func checkAskFlags(cmd *cobra.Command, use, asked string, toolsRun bool) error {
	for _, sc := range askFlagScopes {
		for _, f := range sc.flags {
			if !cmd.Flags().Changed(f) || slices.Contains(sc.uses, use) {
				continue
			}
			what := sc.what
			if slices.Contains(sc.withTools, use) {
				if toolsRun {
					continue
				}
				what += " and " + sc.toolsWhat
			}
			return fail(2, fmt.Sprintf("--%s is for %s, not for %s", f, what, asked))
		}
	}
	return nil
}

func targetOrNone(r domain.ResourceRef) string {
	if r.Name == "" {
		return "no single target"
	}
	return targetText(r)
}

// selectionSubject selects with the selection flags and correlates the
// selection with --with.
func selectionSubject(cmd *cobra.Command, cfg *config.Config, all bool, p *askParams, snap *console.Snapshot) (askq.Subject, error) {
	if p.with == "" {
		return askq.Subject{}, fail(2, "selection/correlation needs --with, the other resource: Kind/name or namespace/Kind/name")
	}
	ns := ""
	if cmd.Flag("namespace") != nil && cmd.Flag("namespace").Changed {
		ns = refNamespace(cmd, cfg, all, p.file)
	}
	with, err := correlate.ParseRef(p.with, ns)
	if err != nil {
		return askq.Subject{}, fail(2, "--with: "+err.Error())
	}
	p.sel.file = p.file
	qry, err := p.sel.query(cmd, cfg, all)
	if err != nil {
		return askq.Subject{}, err
	}
	b, r := snap.Bundle, snap.Report
	sel, err := correlate.Select(b, r, qry)
	if err != nil {
		return askq.Subject{}, selectError(err)
	}
	c, err := correlate.Correlate(b, r, sel, with)
	if err != nil {
		return askq.Subject{}, selectError(err)
	}
	return askq.FromSelection(sel, correlate.Summarize(b, r, sel), c, b), nil
}

// whyDownSubject investigates the workload of target and gathers
// workload/why-down's data.
func whyDownSubject(ctx context.Context, target string, snap *console.Snapshot) (askq.WhyDown, askq.Subject, error) {
	if target == "" {
		return askq.WhyDown{}, askq.Subject{}, fail(2, "workload/why-down needs a target: [namespace/]kind/name of a workload or Pod")
	}
	ns, kind, name, err := domain.ParseTarget(target)
	if err != nil {
		return askq.WhyDown{}, askq.Subject{}, fail(2, err.Error())
	}
	ref := domain.ResourceRef{Kind: kind, Namespace: ns, Name: name}
	if k, ok := correlate.CanonicalKind(kind); ok {
		ref.Kind = k
	}
	if ref.Namespace == "" && ref.Kind != "Node" {
		ref.Namespace = snap.Bundle.Namespace
		if ref.Namespace == "*" {
			ref.Namespace = ""
		}
	}
	workload, ok := correlate.Workload(snap.Bundle, ref)
	if !ok {
		return askq.WhyDown{}, askq.Subject{}, fail(2, "no "+evidence.Safe(target)+" in this snapshot; 'k8g select --kind deployment' or 'k8g scan' lists what is there")
	}
	var inv *domain.Investigation
	if rep, err := console.Investigate(ctx, snap, targetText(workload)); err == nil && rep.Investigation != nil {
		inv = rep.Investigation
	} else if err != nil && !errors.Is(err, context.Canceled) {
		logx.From(ctx).Named("ask").Warnf("why-down: the investigation of %s did not run: %s", evidence.Safe(targetText(workload)), evidence.Safe(err.Error()))
	}
	w, err := askq.NewWhyDown(snap.Bundle, snap.Report, ref, inv)
	if err != nil {
		return askq.WhyDown{}, askq.Subject{}, fail(2, "workload/why-down: "+err.Error())
	}
	return w, askq.FromWhyDown(w, snap.Bundle), nil
}

func whyCommand(out io.Writer, output *string, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	p := &askParams{mf: &modelFlags{}, sel: &selectionFlags{}, all: all}
	cmd := &cobra.Command{
		Use:   "why TEXT",
		Short: "Say what is wrong in your words: routed locally to one fixed question (k8g ask --text)",
		Long: `Takes a short sentence in Portuguese or English ("meu app web caiu",
"why is checkout failing", "o db esta lento"), routes it locally to one
question of 'k8g ask list' and one resource of the snapshot, and answers
that question. It is 'k8g ask --text'.

Routing is deterministic and never leaves this machine: fixed keywords
(accents, case and one typo ignored) pick the question; the resource
names in the sentence pick the target, with space, -, _, . and / the
same. When several resources match, or none, it lists up to seven
candidates and exits 2: it never guesses. The sentence itself is never
sent to a model, logged or saved; only the routed question and target
are logged.

workload/why-down answers without a model too: K8G's top ranked
hypothesis, its evidence, the related resources (shared Node, ConfigMap
change, a dependency with no ready endpoint) and one read-only check.
With a model, the model's answer is validated as every 'k8g ask' answer
is. See docs/ai/ask.md.`,
		Example: `# Why is my app down? No model needed
k8g why "meu app checkout caiu" -n shop
# From a saved snapshot, answered by a local model in Portuguese
k8g why "checkout esta falhando" --file snapshot.json --language pt-BR --model-config models.json`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p.text = strings.Join(args, " ")
			if strings.TrimSpace(p.text) == "" {
				return fail(2, "say what is wrong, e.g. k8g why \"my app checkout is down\"")
			}
			return runAsk(cmd, out, *output, cfg, collect, p, nil)
		},
	}
	p.register(cmd)
	return cmd
}
