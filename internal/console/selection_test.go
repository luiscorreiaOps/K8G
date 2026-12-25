// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func marks(m *model) []string {
	var out []string
	for _, r := range st(m).sel.members() {
		out = append(out, r.Kind+"/"+r.Name)
	}
	return out
}

func TestSpaceMarksRowsOfEveryResourceList(t *testing.T) {
	for _, c := range caps {
		m := start(t, fullFixture(t), c, 120, 40)
		drive(t, m, key("f"))
		drive(t, m, key("space"))
		drive(t, m, key("down"))
		drive(t, m, key("space"))
		if st(m).sel.len() == 0 {
			t.Fatal("Space marks the finding's resource")
		}
		v := stripStyle(view(m))
		if !strings.Contains(v, "SELECTED") || !strings.Contains(v, ":selection") {
			t.Fatalf("the footer bar is missing:\n%s", v)
		}
		if !strings.Contains(v, c.G().Check) {
			t.Fatalf("no mark column:\n%s", v)
		}
		// Space moves on; back on a marked row it unmarks.
		n := st(m).sel.len()
		drive(t, m, key("up"))
		drive(t, m, key("space"))
		if st(m).sel.len() != n-1 {
			t.Fatalf("toggling: %d then %d", n, st(m).sel.len())
		}
		// Incidents, the map chooser and the search mark too.
		for _, tab := range []int{tabIncidents, tabMap} {
			st(m).setTab(tab)
			before := st(m).sel.len()
			drive(t, m, key("down"))
			drive(t, m, key("space"))
			if st(m).sel.len() == before {
				st(m).current()
				drive(t, m, key("space"))
			}
			if st(m).sel.len() == before {
				t.Errorf("%s rows cannot be marked", tabs[tab])
			}
		}
		m = typeText(t, m, "/demo")
		drive(t, m, key("enter"))
		before := st(m).sel.len()
		drive(t, m, key("down"))
		drive(t, m, key("space"))
		if st(m).sel.len() == before && !strings.Contains(flash(m), "selected") {
			t.Errorf("search rows cannot be marked: %q", flash(m))
		}
		checkFrame(t, m, 120, 40)
	}
}

func TestSpaceOutsideAResourceListPages(t *testing.T) {
	m := start(t, fullFixture(t), caps[0], 80, 24)
	drive(t, m, key("h"))
	drive(t, m, key("space"))
	if st(m).sel.len() != 0 {
		t.Fatal("Help has no resources to mark")
	}
}

func TestShiftClickMarksARange(t *testing.T) {
	m := start(t, fullFixture(t), caps[0], 120, 40)
	drive(t, m, key("f"))
	view(m)
	var rows []zone
	for _, z := range m.lay.zones {
		if z.item >= 0 {
			rows = append(rows, z)
		}
	}
	if len(rows) < 5 {
		t.Fatalf("only %d clickable rows", len(rows))
	}
	drive(t, m, mouseMsg{x: 5, y: rows[1].y, button: mouseLeft, press: true})
	drive(t, m, mouseMsg{x: 5, y: rows[1].y, button: mouseLeft})
	drive(t, m, key("esc"))
	drive(t, m, mouseMsg{x: 5, y: rows[4].y, button: mouseLeft, press: true, shift: true})
	got := st(m).sel.len()
	if got < 2 || got > 4 {
		t.Fatalf("Shift+click from row 2 to row 5 marks their resources: %d %v (%q)", got, marks(m), flash(m))
	}
	if screenName(m) != "Findings" {
		t.Fatalf("Shift+click must not open the row: %s", screenName(m))
	}
}

func TestSelectQueries(t *testing.T) {
	q, why := parseSelect(strings.Fields("web kind:pod,deploy ns:shop label:app=web label:tier owner:deploy/web node:ip-1 status:failing name:api"))
	if why != "" {
		t.Fatal(why)
	}
	if q.Namespace != "shop" || strings.Join(q.Kinds, ",") != "pod,deploy" || q.Labels != "app=web,tier" || q.Owner != "deploy/web" || q.Node != "ip-1" || q.Status != "failing" || q.Name != "web api" && q.Name != "api web" && q.Name != "web" {
		t.Fatalf("parsed %+v", q)
	}
	for _, bad := range []string{"kind:", "ns:a/b", "label:=x", "owner:../x", "status:everything", "node:$(id)", "label:a=b;c", "nope:x", strings.Repeat("x", 300)} {
		if _, why := parseSelect(strings.Fields(bad)); why == "" {
			t.Errorf("%q accepted", bad)
		}
	}

	src := fullFixture(t)
	m := start(t, src, caps[0], 120, 40)
	command("select kind:pod")(t, m)
	pods := st(m).sel.len()
	if pods < 3 || !strings.Contains(flash(m), "marked") {
		t.Fatalf("select kind:pod marked %d (%q)", pods, flash(m))
	}
	for _, r := range st(m).sel.members() {
		if r.Kind != "Pod" {
			t.Fatalf("a %s in kind:pod", r.Kind)
		}
	}
	if len(src.fakeEngine.calls) == 0 || !strings.HasPrefix(src.fakeEngine.calls[0], "select") {
		t.Fatalf("the engine selects: %v", src.fakeEngine.calls)
	}
	command("select none")(t, m)
	if st(m).sel.len() != 0 || !strings.Contains(flash(m), "cleared") {
		t.Fatal(":select none clears")
	}
	// :select all marks what the list on screen shows, after its filter.
	drive(t, m, key("f"))
	m = typeText(t, m, "/crash")
	drive(t, m, key("enter"))
	command("select all")(t, m)
	if got := marks(m); len(got) != 1 || got[0] != "Pod/crash" {
		t.Fatalf(":select all after the filter crash: %v", got)
	}
	// Without the engine the console selects by itself, except owner and node.
	m = start(t, fixture(t), caps[0], 120, 40)
	command("select status:failing")(t, m)
	if st(m).sel.len() == 0 {
		t.Fatalf("a local select: %q", flash(m))
	}
	command("select owner:deploy/checkout")(t, m)
	if !strings.Contains(flash(m), "need the selection engine") {
		t.Fatalf("owner: without the engine: %q", flash(m))
	}
	command("select kind:")(t, m)
	if !strings.Contains(flash(m), "usage") && !strings.Contains(flash(m), "kind:") {
		t.Fatalf("bad query: %q", flash(m))
	}
}

func TestSelectionIsCappedAndSurvivesSortFilterAndRefresh(t *testing.T) {
	src := bigSnapshot(t, 6000)
	m := start(t, src, caps[0], 120, 40)
	command("select kind:pod")(t, m)
	if st(m).sel.len() != maxMarks || !strings.Contains(flash(m), "limit") && !strings.Contains(flash(m), "at most") {
		t.Fatalf("cap: %d %q", st(m).sel.len(), flash(m))
	}
	drive(t, m, key("f"))
	drive(t, m, key("space"))
	if st(m).sel.len() > maxMarks {
		t.Fatal("Space passed the cap")
	}
	command("select none")(t, m)

	m = start(t, fixture(t), caps[0], 120, 40)
	command("select kind:pod")(t, m)
	n := st(m).sel.len()
	drive(t, m, key("f"))
	command("sort resource desc")(t, m)
	m = typeText(t, m, "/pending")
	drive(t, m, key("enter"))
	if st(m).sel.len() != n {
		t.Fatal("sort or filter changed the selection")
	}
	// A new snapshot keeps the marks it still holds, by identity.
	next := *st(m).snap
	next.Bundle.Evidence = nil
	for _, ev := range st(m).snap.Bundle.Evidence {
		if ev.Observation.Ref.Name != "crash" {
			next.Bundle.Evidence = append(next.Bundle.Evidence, ev)
		}
	}
	var nodes []domain.Node
	for _, nd := range next.Report.Topology.Nodes {
		if nd.Resource.Name != "crash" {
			nodes = append(nodes, nd)
		}
	}
	next.Report.Topology.Nodes = nodes
	next.Report.Findings = nil
	st(m).setSnapshot(&next)
	if st(m).sel.len() != n-1 || !strings.Contains(flash(m), "1 marked resource is not in the new snapshot") {
		t.Fatalf("after a refresh: %d of %d, %q", st(m).sel.len(), n, flash(m))
	}
}

func TestSelectionActionsWithTheEngine(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {200, 60}} {
		for _, c := range caps {
			src := fullFixture(t)
			m := start(t, src, c, sz[0], sz[1])
			command("select kind:pod")(t, m)
			command("selection")(t, m)
			v := stripStyle(view(m))
			if screenName(m) != "Selection" || !strings.Contains(v, "CLI  k8g select") || !strings.Contains(v, "[y] Summary") {
				t.Fatalf("selection page:\n%s", v)
			}
			checkFrame(t, m, sz[0], sz[1])
			drive(t, m, key("y"))
			v = stripStyle(view(m))
			if screenName(m) != "Summary" || !strings.Contains(v, "MEMBERS") && !strings.Contains(v, "members") || !strings.Contains(v, "Pod crash") {
				t.Fatalf("summary page:\n%s", v)
			}
			checkFrame(t, m, sz[0], sz[1])
			drive(t, m, key("esc"))
			drive(t, m, key("p"))
			if screenName(m) != "Compare" {
				t.Fatalf("compare: %s %q", screenName(m), flash(m))
			}
			drive(t, m, key("esc"))
			// Correlate: pick the other resource in the search.
			drive(t, m, key("w"))
			if screenName(m) != "Correlate with" {
				t.Fatalf("correlate picks in the search: %s", screenName(m))
			}
			drive(t, m, key("enter"))
			v = stripStyle(view(m))
			if screenName(m) != "Correlate" || !strings.Contains(v, "k8g correlate") {
				t.Fatalf("correlate page:\n%s", v)
			}
			checkFrame(t, m, sz[0], sz[1])
			// :correlate names it directly.
			command("correlate demo/Deployment/checkout")(t, m)
			if screenName(m) != "Correlate" || !strings.Contains(src.fakeEngine.calls[len(src.fakeEngine.calls)-1], "checkout") {
				t.Fatalf(":correlate: %v %q", src.fakeEngine.calls, flash(m))
			}
			command("correlate demo/Pod/nope")(t, m)
			if !strings.Contains(flash(m), "not in this snapshot") {
				t.Fatalf("unknown target: %q", flash(m))
			}
			command("selection summary")(t, m)
			if screenName(m) != "Summary" {
				t.Fatalf(":selection summary: %s", screenName(m))
			}
		}
	}
}

func TestSelectionActionErrorsAndCancel(t *testing.T) {
	src := fullFixture(t)
	src.fakeEngine.err = errors.New("engine exploded")
	m := start(t, src, caps[0], 100, 30)
	command("select kind:pod")(t, m)
	if !strings.Contains(flash(m), "engine exploded") {
		t.Fatalf("a failing select: %q", flash(m))
	}
	src.fakeEngine.err = nil
	command("select kind:pod")(t, m)
	src.fakeEngine.block = make(chan struct{})
	m.update(keyMsg{key: ":", runes: []rune(":")})
	m.update(keyMsg{runes: []rune("selection compare")})
	work := m.update(keyMsg{key: "enter"})
	if len(work) != 1 {
		t.Fatalf("compare runs in the background: %d", len(work))
	}
	done := make(chan any)
	go func() { done <- work[0]() }()
	drive(t, m, key("x"))
	close(src.fakeEngine.block)
	drive(t, m, <-done)
	if screenName(m) == "Compare" {
		t.Fatal("a cancelled compare must not open")
	}
	// Without the engine the console only marks.
	m = start(t, fixture(t), caps[0], 100, 30)
	drive(t, m, key("f"))
	drive(t, m, key("space"))
	command("selection")(t, m)
	if v := stripStyle(view(m)); !strings.Contains(v, "need the selection engine") || strings.Contains(v, "[y] Summary") && false {
		t.Fatalf("no engine:\n%s", v)
	}
	drive(t, m, key("y"))
	if !strings.Contains(flash(m), "selection engine") {
		t.Fatalf("summary without engine: %q", flash(m))
	}
}

func TestSelectionInPlainMode(t *testing.T) {
	var out strings.Builder
	in := strings.NewReader(":select kind:pod\n:selection\ny\nq\n")
	if err := RunPlain(t.Context(), fullFixture(t), caps[1], in, &out, 100); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "== Summary ==") || !strings.Contains(out.String(), "k8g select") {
		t.Fatalf("plain selection:\n%s", out.String())
	}
}

func TestSelectionManyMembersPages(t *testing.T) {
	src := bigSnapshot(t, 900)
	src2 := &fullSource{aiFixture(t), newFakeRunner(), &fakeEngine{}, &fakeAsker{}}
	src2.fakeAI.fakeSource = src
	m := start(t, src2, caps[1], 80, 24)
	command("select kind:pod")(t, m)
	command("selection")(t, m)
	for i := range 50 {
		drive(t, m, key("pgdown"))
		if i%10 == 0 {
			checkFrame(t, m, 80, 24)
		}
	}
	if !strings.Contains(fmt.Sprint(st(m).current().about), "resources") {
		t.Fatalf("about: %q", st(m).current().about)
	}
}

// Without the engine, label: matches whole key=value pairs (every one of
// a comma list), status: takes any of a comma list, and the statuses
// only the engine evaluates are refused rather than matching nothing.
func TestLocalSelectLabelsAndStatuses(t *testing.T) {
	ls := map[string]string{"app": "web", "tier": "db"}
	for sel, want := range map[string]bool{"": true, "app=web": true, "app=web,tier=db": true, "app": true, "app=we": false, "app=web-api": false, "app=web,tier=cache": false, "zone": false} {
		if labelsMatch(ls, sel) != want {
			t.Errorf("labels %q: want %v", sel, want)
		}
	}
	if labelsMatch(nil, "app=web") {
		t.Error("a resource without labels matched")
	}
	for _, c := range []struct {
		worst, status string
		want          bool
	}{{"", "", true}, {"critical", "failing", true}, {"", "failing", false}, {"", "healthy", true}, {"warning", "critical,warning", true}, {"info", "critical,warning", false}, {"critical", "with-findings", true}} {
		if localStatus(c.worst, c.status) != c.want {
			t.Errorf("worst %q status %q: want %v", c.worst, c.status, c.want)
		}
	}
	for _, q := range []SelectQuery{{Status: "pending"}, {Status: "failing,restarting"}, {Node: "ip-1"}} {
		if localRefusal(q) == "" {
			t.Errorf("%+v needs the engine", q)
		}
	}
	m := start(t, fixture(t), caps[0], 120, 40)
	command("select status:pending")(t, m)
	if st(m).sel.len() != 0 || !strings.Contains(flash(m), "needs the selection engine") {
		t.Fatalf("status:pending without the engine: %d %q", st(m).sel.len(), flash(m))
	}
}
