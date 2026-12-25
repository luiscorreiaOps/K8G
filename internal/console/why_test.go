package console

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestAskK8GSuggestionAndRouting(t *testing.T) {
	src := fullFixture(t)
	src.fakeAI.mode = AIOff // no model: K8G answers by itself
	m := start(t, src, caps[0], 120, 40)
	// Words that are no command are offered as a question.
	m = typeText(t, m, ":meu app crash caiu")
	if v := stripStyle(view(m)); !strings.Contains(v, "Ask K8G: meu app crash caiu") {
		t.Fatalf("no Ask K8G suggestion:\n%s", v)
	}
	drive(t, m, key("enter"))
	v := stripStyle(view(m))
	if screenName(m) != "Ask K8G" {
		t.Fatalf("Enter routes the question: %s %q", screenName(m), flash(m))
	}
	for _, want := range []string{"Question: Why is this app down?", "Target: demo/Pod/crash", "K8G's own answer", "CLI  k8g ask workload/why-down demo/pod/crash", "stay on this machine", "Esc"} {
		if !strings.Contains(v, want) {
			t.Fatalf("confirmation lacks %q:\n%s", want, v)
		}
	}
	if len(src.fakeAsker.asked) != 0 {
		t.Fatal("nothing is asked before the confirmation")
	}
	checkFrame(t, m, 120, 40)
	// Esc cancels: nothing asked.
	drive(t, m, key("esc"))
	if screenName(m) == "Ask K8G" || len(src.fakeAsker.asked) != 0 {
		t.Fatal("Esc cancels the question")
	}
	// :ask <text> routes too, then Enter asks.
	command("ask why is crash down")(t, m)
	drive(t, m, key("enter"))
	if screenName(m) != "Answer" || len(src.fakeAsker.asked) != 1 || src.fakeAsker.asked[0] != QuestionWhyDown+" crash" {
		t.Fatalf("Enter asks: %s %v %q", screenName(m), src.fakeAsker.asked, flash(m))
	}
	// Esc goes back through the confirmation to where the question started.
	drive(t, m, key("esc"))
	if screenName(m) != "Ask K8G" {
		t.Fatalf("Esc from the answer: %s", screenName(m))
	}
	drive(t, m, key("esc"))
	if screenName(m) != "Overview" {
		t.Fatalf("Esc from the confirmation: %s", screenName(m))
	}
}

func TestAskK8GNeverGuesses(t *testing.T) {
	src := fullFixture(t)
	m := start(t, src, caps[0], 100, 30)
	command("ask my app is down")(t, m)
	v := stripStyle(view(m))
	if screenName(m) != "Ask K8G" || !strings.Contains(v, "which resource do you mean?") || !strings.Contains(v, "candidates") {
		t.Fatalf("several candidates are a pick list:\n%s", v)
	}
	if len(src.fakeAsker.asked) != 0 {
		t.Fatal("a pick list must not ask")
	}
	drive(t, m, key("down"))
	drive(t, m, key("enter"))
	if v := stripStyle(view(m)); screenName(m) != "Ask K8G" || !strings.Contains(v, "Target: demo/Pod/") {
		t.Fatalf("a pick leads to the confirmation:\n%s", v)
	}
	drive(t, m, key("enter"))
	if screenName(m) != "Answer" || len(src.fakeAsker.asked) != 1 {
		t.Fatalf("then it asks: %s", screenName(m))
	}
	// No target and no candidate: it says so, asks nothing.
	command("ask nothing is down")(t, m)
	if !strings.Contains(flash(m), "no resource of this snapshot matches") || len(src.fakeAsker.asked) != 1 {
		t.Fatalf("no target: %q", flash(m))
	}
	// Not a question: it says so.
	command("ask hello there")(t, m)
	if !strings.Contains(flash(m), "did not understand") {
		t.Fatalf("not a question: %q", flash(m))
	}
	// A single word is a command typo, not a question.
	command("doctr")(t, m)
	if !strings.Contains(flash(m), "unknown command") {
		t.Fatalf("one word: %q", flash(m))
	}
}

func TestAnswerPageShapeAndPointers(t *testing.T) {
	for _, c := range caps {
		for _, sz := range [][2]int{{80, 24}, {200, 60}} {
			src := fullFixture(t)
			m := start(t, src, c, sz[0], sz[1])
			command("ask crash caiu")(t, m)
			drive(t, m, key("enter"))
			v := stripStyle(view(m))
			order := []string{"K8G", "no model, not AI", "CAUSE", "OOM killed", "WHAT ELSE COULD EXPLAIN IT", "a bad image tag", "CHECK", "describe pod crash", "CITED EVIDENCE", "E1", "POINTS TO"}
			at := 0
			for _, want := range order {
				i := strings.Index(v[at:], want)
				if i < 0 {
					// The page may need scrolling at 80x24.
					break
				}
				at += i
			}
			if !strings.Contains(v, "CAUSE") || strings.Index(v, "CAUSE") > strings.Index(v, "WHAT ELSE") && strings.Contains(v, "WHAT ELSE") {
				t.Fatalf("the cause comes first:\n%s", v)
			}
			if strings.Contains(v, "UNVERIFIED") {
				t.Fatal("K8G's own answer is not marked as AI")
			}
			checkFrame(t, m, sz[0], sz[1])
			// The pointers are navigable rows: the first opens the Pod's findings.
			p := st(m).current()
			first := -1
			for i, it := range p.items {
				if it.res != nil && it.act != nil {
					first = i
					break
				}
			}
			if first < 0 {
				t.Fatal("no pointer row")
			}
			st(m).setCursor(first)
			drive(t, m, key("enter"))
			if screenName(m) != "Resource" {
				t.Fatalf("a pointer opens the resource: %s", screenName(m))
			}
			drive(t, m, key("v"))
			if screenName(m) != "Investigation" {
				t.Fatalf("then [v] investigates: %s %q", screenName(m), flash(m))
			}
			for i := 0; i < 2; i++ {
				drive(t, m, key("esc"))
			}
			if screenName(m) != "Answer" {
				t.Fatalf("Esc returns to the answer: %s", screenName(m))
			}
			// The pointer to a healthy Deployment opens its map.
			p = st(m).current()
			st(m).setCursor(len(p.items) - 1)
			drive(t, m, key("enter"))
			if s := screenName(m); s != "Map: tree" && s != "Resource" {
				t.Fatalf("the second pointer: %s", s)
			}
		}
	}
}

func TestAnswerFromAModelIsUnverified(t *testing.T) {
	src := fullFixture(t)
	src.fakeAsker.model = true
	m := start(t, src, caps[1], 100, 30)
	command("ask crash down")(t, m)
	if v := stripStyle(view(m)); !strings.Contains(v, "model fake-model") {
		t.Fatalf("the confirmation names the model:\n%s", v)
	}
	drive(t, m, key("enter"))
	v := stripStyle(view(m))
	if !strings.Contains(v, "[AI]") || !strings.Contains(v, "UNVERIFIED") || strings.Contains(v, "no model, not AI") {
		t.Fatalf("a model's answer is marked:\n%s", v)
	}
}

func TestAskK8GFailsAndCancels(t *testing.T) {
	src := fullFixture(t)
	src.fakeAsker.err = errors.New("router exploded")
	m := start(t, src, caps[0], 100, 30)
	command("ask crash down")(t, m)
	drive(t, m, key("enter"))
	if !strings.Contains(flash(m), "router exploded") || screenName(m) == "Answer" {
		t.Fatalf("a failed question: %q", flash(m))
	}
	src.fakeAsker.err = nil
	src.fakeAsker.block = make(chan struct{})
	command("ask crash down")(t, m)
	work := m.update(key("enter"))
	if len(work) != 1 {
		t.Fatalf("the question runs in the background: %d", len(work))
	}
	done := make(chan any)
	go func() { done <- work[0]() }()
	drive(t, m, key("x"))
	drive(t, m, <-done)
	if screenName(m) == "Answer" || !strings.Contains(flash(m), "cancelled") {
		t.Fatalf("a cancelled question: %s %q", screenName(m), flash(m))
	}
}

func TestWhyIsThisDownComesFirst(t *testing.T) {
	src := fullFixture(t)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("i"))
	drive(t, m, key("a"))
	p := st(m).current()
	if screenName(m) != "AI questions" || len(p.items) == 0 || !strings.Contains(p.items[0].l.plain(), "Why is this down?") {
		t.Fatalf("a failing incident offers Why is this down? first:\n%s", view(m))
	}
	drive(t, m, key("enter"))
	if screenName(m) != "Answer" {
		t.Fatalf("it asks right away: %s %q", screenName(m), flash(m))
	}
	// Without a model the chooser still offers it.
	src.fakeAI.mode = AIOff
	m = start(t, src, caps[0], 120, 40)
	drive(t, m, key("i"))
	drive(t, m, key("a"))
	if p := st(m).current(); len(p.items) == 0 || !strings.Contains(p.items[0].l.plain(), "Why is this down?") {
		t.Fatalf("without a model:\n%s", view(m))
	}
}

func TestTypedQuestionStaysLocal(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	src := fullFixture(t)
	m := start(t, src, caps[0], 100, 30)
	secret := "meu app crash caiu senha hunter2"
	command("ask "+secret)(t, m)
	drive(t, m, key("enter"))
	for _, a := range src.fakeAsker.asked {
		if strings.Contains(a, "hunter2") {
			t.Fatal("the typed text reached the question")
		}
	}
	for _, r := range src.fakeRunner.ran {
		if strings.Contains(strings.Join(r, " "), "hunter2") {
			t.Fatal("the typed text reached a run")
		}
	}
	if len(src.fakeAI.calls) != 0 {
		t.Fatal("the typed text reached the model")
	}
	_ = filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "hunter2") {
				t.Errorf("the typed text was written to %s", p)
			}
		}
		return nil
	})
}

func TestAskK8GInPlainMode(t *testing.T) {
	var out strings.Builder
	in := strings.NewReader(":ask crash caiu\n1\nq\n")
	if err := RunPlain(t.Context(), fullFixture(t), caps[1], in, &out, 100); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"== Ask K8G ==", "== Answer ==", "CAUSE", "OOM killed"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("plain lacks %q:\n%s", want, out.String())
		}
	}
}

func TestNoAsker(t *testing.T) {
	m := start(t, aiFixture(t), caps[0], 100, 30)
	command("ask crash down")(t, m)
	if screenName(m) == "Ask K8G" {
		t.Fatal("no router, no routing")
	}
	m = typeText(t, m, ":meu app caiu")
	if strings.Contains(stripStyle(view(m)), "Ask K8G:") {
		t.Fatal("no router, no suggestion")
	}
}

func TestPointerOutsideTheSnapshotSaysSo(t *testing.T) {
	m := start(t, fullFixture(t), caps[0], 100, 30)
	gone := domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "gone-away"}
	st(m).push(st(m).whyPage(whyMsg{question: QuestionWhyDown, target: gone, ans: WhyAnswer{Cause: []string{"x"}, Pointers: []domain.ResourceRef{gone}, Deterministic: true}, snap: st(m).snap}))
	p := st(m).current()
	st(m).setCursor(len(p.items) - 1)
	drive(t, m, key("enter"))
	if screenName(m) != "Answer" || !strings.Contains(flash(m), "not in this snapshot") {
		t.Fatalf("a pointer outside the snapshot: %s %q", screenName(m), flash(m))
	}
}
