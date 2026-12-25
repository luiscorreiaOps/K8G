// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"context"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// engineSource is the correlate fixture behind the real Engine: no fake
// selection engine, router or why-down.
type engineSource struct {
	*fakeSource
	*Engine
}

const correlateFile = "../../testdata/bundle-correlate.json"

func engineFixture(t *testing.T) *engineSource {
	t.Helper()
	b, err := evidence.Load(correlateFile)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSource{snap: Analyze(b, 0, nil), scope: b.Namespace}
	return &engineSource{f, &Engine{File: correlateFile, NamespaceScope: f.Scope}}
}

func TestEngineSelectsSummarizesComparesAndCorrelates(t *testing.T) {
	src := engineFixture(t)
	snap := src.snap
	e := src.Engine
	q, why := parseSelect([]string{"status:failing", "ns:shop"})
	if why != "" {
		t.Fatal(why)
	}
	refs, total, err := e.Select(context.Background(), snap, q)
	if err != nil || len(refs) == 0 || total != len(refs) {
		t.Fatalf("select: %d %d %v", len(refs), total, err)
	}
	for _, r := range refs {
		if r.Kind != "Pod" || r.Namespace != "shop" {
			t.Fatalf("default kind is Pod: %+v", r)
		}
	}
	if cli := e.SelectCLI("select", &q, refs, nil); cli != "k8g select --file "+correlateFile+" -n shop --status failing" {
		t.Fatalf("select CLI: %s", cli)
	}
	sum, err := e.Summary(context.Background(), snap, refs)
	if err != nil || len(sum.Sections) == 0 || !strings.Contains(strings.Join(sum.Sections[0].Lines, "\n"), "failing") {
		t.Fatalf("summary: %+v %v", sum, err)
	}
	cmp, err := e.Compare(context.Background(), snap, refs)
	if err != nil || len(cmp.Sections) != 1 || !strings.Contains(cmp.Sections[0].Lines[0], "within") {
		t.Fatalf("compare: %+v %v", cmp, err)
	}
	// What the failing Pods share is suggested: their Nodes first.
	sugg := e.Suggest(snap, refs)
	if len(sugg) == 0 {
		t.Fatal("no suggestion to correlate with")
	}
	var node *domain.ResourceRef
	for _, s := range sugg {
		if s.Ref.Kind == "Node" {
			n := s.Ref
			node = &n
			break
		}
	}
	if node == nil {
		t.Fatalf("no Node among %+v", sugg)
	}
	corr, err := e.Correlate(context.Background(), snap, refs, *node)
	if err != nil || !strings.HasPrefix(corr.Title, "Correlation with Node/") {
		t.Fatalf("correlate: %+v %v", corr, err)
	}
	var titles []string
	for _, s := range corr.Sections {
		titles = append(titles, s.Title)
	}
	if !strings.Contains(strings.Join(titles, "|"), "Relations (") || !strings.Contains(strings.Join(titles, "|"), "Checked") {
		t.Fatalf("correlation sections: %v", titles)
	}
	if cli := e.SelectCLI("correlate", &q, refs, node); !strings.HasSuffix(cli, " --with Node/"+node.Name) || !strings.HasPrefix(cli, "k8g correlate --file ") {
		t.Fatalf("correlate CLI: %s", cli)
	}
	// By hand, a few members are named; many go in a refs file.
	if cli := e.SelectCLI("compare", nil, refs[:2], nil); strings.Count(cli, "--ref shop/Pod/") != 2 || !strings.HasSuffix(cli, "--compare") {
		t.Fatalf("members CLI: %s", cli)
	}
	if len(refs) > maxCLIRefs {
		if cli := e.SelectCLI("select", nil, refs, nil); !strings.Contains(cli, "--refs-file <a file with the") {
			t.Fatalf("many members CLI: %s", cli)
		}
	}
	// The selection question is about a correlation only.
	if _, _, ok := e.AISubject(snap, refs, nil); ok {
		t.Fatal("a selection without a correlation has no question")
	}
	s, _, ok := e.AISubject(snap, refs, node)
	if !ok || s.Kind != ask.KindSelection {
		t.Fatalf("selection subject: %v %+v", ok, s.Kind)
	}
	// A severity is the console's own word; the engine refuses it.
	q, _ = parseSelect([]string{"status:critical"})
	if _, _, err := e.Select(context.Background(), snap, q); err == nil {
		t.Fatal("status:critical reached the engine")
	}
	if _, why := parseSelect([]string{"status:broken-ish"}); why == "" {
		t.Fatal("an unknown status was accepted")
	}
}

func TestEngineSelectionThroughTheConsole(t *testing.T) {
	src := engineFixture(t)
	for _, c := range caps {
		m := start(t, src, c, 120, 40)
		command("select status:failing")(t, m)
		if m.s.sel.len() == 0 || !strings.Contains(flash(m), "marked") {
			t.Fatalf("select: %d %q", m.s.sel.len(), flash(m))
		}
		command("selection")(t, m)
		if v := stripStyle(view(m)); !strings.Contains(v, "CLI  k8g select --file") || !strings.Contains(v, "--status failing") {
			t.Fatalf("selection page:\n%s", v)
		}
		command("selection summary")(t, m)
		if v := stripStyle(view(m)); screenName(m) != "Summary" || !strings.Contains(v, "restarts:") {
			t.Fatalf("summary: %s %q\n%s", screenName(m), flash(m), v)
		}
		checkFrame(t, m, 120, 40)
		drive(t, m, key("esc"))
		command("selection compare")(t, m)
		if screenName(m) != "Compared with the rest" {
			t.Fatalf("compare: %s %q", screenName(m), flash(m))
		}
		drive(t, m, key("esc"))
		command("correlate node-1")(t, m)
		v := stripStyle(view(m))
		if !strings.HasPrefix(screenName(m), "Correlation with Node/node-1") || !strings.Contains(v, "--with Node/node-1") {
			t.Fatalf("correlate: %s %q\n%s", screenName(m), flash(m), v)
		}
		checkFrame(t, m, 120, 40)
		// The picker suggests what the marked share.
		drive(t, m, key("esc"))
		command("correlate")(t, m)
		if v := stripStyle(view(m)); !strings.Contains(v, "suggested: node of failing members") {
			t.Fatalf("picker:\n%s", v)
		}
		// Enter picks the first suggestion at once.
		drive(t, m, key("enter"))
		if !strings.HasPrefix(screenName(m), "Correlation with Node/node-3") {
			t.Fatalf("Enter in the picker: %s %q", screenName(m), flash(m))
		}
	}
}

func TestEngineRoutesPortugueseAndEnglish(t *testing.T) {
	src := engineFixture(t)
	for text, want := range map[string]string{
		"meu app checkout caiu":           "Deployment/checkout",
		"o checkout esta falhando":        "Deployment/checkout",
		"por que o db parou?":             "Deployment/db",
		"why is checkout down":            "Deployment/checkout",
		"o checkout está lento":           "Deployment/checkout",
		"checkuot caiu":                   "Deployment/checkout",
		"meu app caiu, me fale por que":   "",
		"how is the coverage of the scan": "coverage",
	} {
		r := src.Route(src.snap, text)
		switch {
		case want == "coverage":
			if !r.NoTarget || r.Question != "coverage/gaps" {
				t.Errorf("%q: %+v", text, r)
			}
		case want == "":
			if r.Target != nil || len(r.Candidates) == 0 {
				t.Errorf("%q must list candidates: %+v", text, r)
			}
		case r.Target == nil || r.Target.Kind+"/"+r.Target.Name != want:
			t.Errorf("%q: %+v", text, r)
		}
	}
}

func TestEngineWhyDownWithoutAModelPointsAndNavigates(t *testing.T) {
	src := engineFixture(t)
	m := start(t, src, caps[0], 120, 40)
	command("meu app checkout caiu")(t, m)
	v := stripStyle(view(m))
	if screenName(m) != "Ask K8G" || !strings.Contains(v, "Target: shop/Deployment/checkout") || !strings.Contains(v, "k8g ask workload/why-down shop/Deployment/checkout --file") {
		t.Fatalf("confirmation:\n%s", v)
	}
	if !strings.Contains(v, "k8g ask --text 'meu app checkout caiu' --file") {
		t.Fatalf("the text CLI hint:\n%s", v)
	}
	drive(t, m, key("enter"))
	v = stripStyle(view(m))
	var rows []string
	for _, it := range m.s.current().items {
		rows = append(rows, it.l.plain())
	}
	all := strings.Join(rows, "\n")
	if screenName(m) != "Answer" || !strings.Contains(v, "K8G's own answer") || !strings.Contains(all, "POINTS TO") || !strings.Contains(all, "CHECK") || !strings.Contains(all, "kubectl -n shop logs checkout-7d9-00000 --previous") || !strings.Contains(all, "Strongest signal") {
		t.Fatalf("answer: %s %q\n%s", screenName(m), flash(m), all)
	}
	checkFrame(t, m, 120, 40)
	// The first pointer is a row: Enter opens it.
	p := m.s.current()
	at := -1
	for i, it := range p.items {
		if it.res != nil && it.act != nil {
			at = i
			break
		}
	}
	if at < 0 {
		t.Fatal("no pointer row")
	}
	ptr := *p.items[at].res
	m.s.setCursor(at)
	drive(t, m, key("enter"))
	if screenName(m) == "Answer" || !strings.Contains(stripStyle(view(m)), ptr.Name) {
		t.Fatalf("Enter on %s: %s %q", refLabel(ptr), screenName(m), flash(m))
	}
	// Questions other than why-down need a model.
	if _, err := src.Why(context.Background(), src.snap, "incident/summary", domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}); err == nil || !strings.Contains(err.Error(), "needs an AI model") {
		t.Fatalf("incident/summary without a model: %v", err)
	}
}

// A CLI hint quotes every word that is not plain, typed text that looks
// like a placeholder included; only the placeholder the console writes
// itself is shown unquoted.
func TestCLIHintQuotesTextThatLooksLikeAPlaceholder(t *testing.T) {
	got := shellLine([]string{"k8g", "ask", "--text", "<$(touch /tmp/x)>", "it's down"})
	if got != `k8g ask --text '<$(touch /tmp/x)>' 'it'\''s down'` {
		t.Fatalf("hint: %s", got)
	}
	if got := shellLineRaw([]string{"k8g", "select", "--refs-file", "<a file with the 600 marked>"}, 3); got != "k8g select --refs-file <a file with the 600 marked>" {
		t.Fatalf("placeholder: %s", got)
	}
}

// A Portuguese answer is split into its parts as an English one is: the
// check reaches the page's check section.
func TestWhyAnswerSplitsAPortugueseAnswer(t *testing.T) {
	w := whyAnswer(ask.Answer{Lines: []string{"Mais provável: OOMKilled em shop/checkout", "Alternativa (confiança 0.30): BackOff", "Também: Unhealthy em 2 de 3 pods", "Verifique: kubectl -n shop logs checkout --previous"}})
	if len(w.Cause) != 1 || len(w.Alternatives) != 2 || len(w.Checks) != 1 || w.Checks[0] != "kubectl -n shop logs checkout --previous" {
		t.Fatalf("parts: %+v %+v %+v", w.Cause, w.Alternatives, w.Checks)
	}
}
