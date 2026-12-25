// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package console

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

func TestSearchFoldsCaseAndSeparators(t *testing.T) {
	name := fold("Exemple-Pod_7.svc/x:y")
	for _, q := range []string{"exemple pod", "exemple_pod", "EXEMPLE-POD", "exemple.pod", "exemple/pod", "pod exemple", "  exemple   pod ", "svc x y", "7 svc"} {
		if !parseQuery(q).match(name) {
			t.Errorf("%q must match %q", q, name)
		}
	}
	for _, q := range []string{"exemplepod", "exemple-pods", "pod-exemple", "other"} {
		if parseQuery(q).match(name) {
			t.Errorf("%q must not match %q", q, name)
		}
	}
	if !parseQuery("").empty() || !parseQuery(" - _ ").empty() {
		t.Error("an empty or separator-only query matches everything")
	}
	if q := parseQuery(strings.Repeat("a ", 40)); len(q.words) != maxQueryWords {
		t.Errorf("a query keeps at most %d words: %d", maxQueryWords, len(q.words))
	}
}

func TestHighlightMarksOnlyTheMatch(t *testing.T) {
	l := txt(" ", tui.Kind, "Pod ", tui.Meta, "demo/", "exemple-pod-7")
	got := highlight(l, parseQuery("exemple_pod"))
	if got.plain() != l.plain() {
		t.Fatalf("highlight changed the text: %q", got.plain())
	}
	var marked string
	for _, sg := range got {
		if sg.r == tui.Match {
			marked += sg.s
		}
	}
	if marked != "exemple-pod" {
		t.Fatalf("marked %q", marked)
	}
	if h := highlight(l, parseQuery("zzz")); len(h) != len(l) {
		t.Fatal("no match must leave the line as it is")
	}
}

// bigSnapshot is the fixture with n more Pods, one of them named
// exemple-pod, half of them with a finding.
func bigSnapshot(t testing.TB, n int) *fakeSource {
	src := fixture(t.(*testing.T))
	base := src.snap.Report.Findings[0]
	for i := range n {
		name := fmt.Sprintf("app-%05d-pod", i)
		if i == n/2 {
			name = "exemple-pod"
		}
		r := domain.ResourceRef{Cluster: base.Resource.Cluster, APIVersion: "v1", Kind: "Pod", Namespace: fmt.Sprintf("ns-%02d", i%40), Name: name, UID: name}
		src.snap.Report.Topology.Nodes = append(src.snap.Report.Topology.Nodes, domain.Node{ID: r.Key(), Resource: r, Observed: true})
		if i%2 == 0 {
			f := base
			f.ID, f.Resource = "f-"+name, r
			src.snap.Report.Findings = append(src.snap.Report.Findings, f)
		}
	}
	return src
}

func TestFindAnyResourceAmongTenThousand(t *testing.T) {
	src := bigSnapshot(t, 10000)
	m := start(t, src, caps[0], 120, 40)
	started := time.Now()
	ix := st(m).resources()
	build := time.Since(started)
	t.Logf("index of %d resources built in %s", len(ix.all), build)
	if build > 2*time.Second {
		t.Fatalf("index build took %s", build)
	}
	if len(ix.all) < 10000 {
		t.Fatalf("index holds %d resources", len(ix.all))
	}
	// Per keystroke: the query folds and scans the folded text only.
	for _, q := range []string{"e", "ex", "exe", "exem", "exemple", "exemple ", "exemple p", "exemple po", "exemple pod", "ns 07 app 0"} {
		ix.lastIdx = nil
		started := time.Now()
		idx := ix.find(parseQuery(q))
		if took := time.Since(started); took > 30*time.Millisecond {
			t.Errorf("keystroke %q took %s over %d resources", q, took, len(ix.all))
		}
		if len(idx) == 0 {
			t.Errorf("%q found nothing", q)
		}
	}
	// The exact name ranks first, whatever the separators typed.
	for _, q := range []string{"exemple-pod", "exemple pod", "EXEMPLE_POD"} {
		idx := ix.find(parseQuery(q))
		if len(idx) == 0 || ix.all[idx[0]].ref.Name != "exemple-pod" {
			t.Fatalf("%q: first hit is not exemple-pod", q)
		}
	}
	// The whole flow, by keys, from Overview: / opens the search, typing
	// filters, Enter on a healthy Pod opens its map.
	m = typeText(t, m, "/exemple pod")
	if screenName(m) != "Find" || !strings.Contains(view(m), "of 10010 resources match 'exemple pod'") && !strings.Contains(view(m), "resources match 'exemple pod'") {
		t.Fatalf("search page:\n%s", view(m))
	}
	checkFrame(t, m, 120, 40)
	started = time.Now()
	drive(t, m, key("backspace"))
	drive(t, m, key("d"))
	if took := time.Since(started); took > 200*time.Millisecond {
		t.Errorf("two keystrokes with redraws took %s", took)
	}
	drive(t, m, key("enter"))
	p := st(m).current()
	if len(p.items) == 0 || !strings.Contains(p.items[0].l.plain(), "exemple-pod") {
		t.Fatalf("exemple-pod is not first:\n%s", view(m))
	}
}

func TestEnterOnAResourceWithAndWithoutFindings(t *testing.T) {
	m := start(t, fixture(t), caps[0], 100, 30)
	command("find crash")(t, m)
	if screenName(m) != "Find" {
		t.Fatalf("find from Overview opens the search: %s", screenName(m))
	}
	drive(t, m, key("enter"))
	if screenName(m) != "Resource" || !strings.Contains(stripStyle(view(m)), "[v] Investigate") || !strings.Contains(stripStyle(view(m)), "[l] Map (locate it)") {
		t.Fatalf("a resource with findings opens them with investigate and map:\n%s", view(m))
	}
	drive(t, m, key("v"))
	if screenName(m) != "Investigation" {
		t.Fatalf("[v] investigates: %s %q", screenName(m), flash(m))
	}
	m = start(t, fixture(t), caps[0], 100, 30)
	command("find healthy")(t, m)
	for i, it := range st(m).current().items {
		if strings.Contains(it.l.plain(), "Pod") && strings.Contains(it.l.plain(), "healthy") {
			st(m).setCursor(i)
		}
	}
	drive(t, m, key("enter"))
	if screenName(m) != "Map: tree" || !strings.Contains(flash(m), "no finding") {
		t.Fatalf("a healthy resource opens its map: %s %q", screenName(m), flash(m))
	}
}

func TestEveryListFilters(t *testing.T) {
	src := fullFixture(t)
	for _, c := range caps {
		m := start(t, src, c, 120, 40)
		count := func() int {
			n := 0
			for _, it := range st(m).current().items {
				if it.act != nil {
					n++
				}
			}
			return n
		}
		for _, tab := range []int{tabFindings, tabIncidents, tabCoverage, tabMap} {
			st(m).setTab(tab)
			all := count()
			m = typeText(t, m, "/zz-no-such-thing")
			if count() != 0 || !strings.Contains(view(m), "match 'zz-no-such-thing'") && !strings.Contains(view(m), "matches 'zz-no-such-thing'") {
				t.Fatalf("%s did not filter:\n%s", tabs[tab], view(m))
			}
			checkFrame(t, m, 120, 40)
			drive(t, m, key("esc"))
			if count() != all || st(m).filter != "" {
				t.Fatalf("%s: Esc must clear the filter (%d of %d)", tabs[tab], count(), all)
			}
		}
		// Findings: a filter that keeps some rows says so and marks them.
		st(m).setTab(tabFindings)
		m = typeText(t, m, "/crash")
		if !strings.Contains(stripStyle(view(m)), "3 of 11 findings match 'crash'") {
			t.Fatalf("count line:\n%s", stripStyle(view(m)))
		}
		if c.Color && !strings.Contains(view(m), tui.Caps{Color: true}.Paint(tui.Match, "crash")) {
			t.Errorf("matches are not highlighted")
		}
		drive(t, m, key("enter"))
		// The Map tree's linked list.
		command("map demo/pod/crash")(t, m)
		m = typeText(t, m, "/zz")
		if !strings.Contains(stripStyle(view(m)), "linked resources match 'zz'") {
			t.Fatalf("map tree filter:\n%s", stripStyle(view(m)))
		}
		drive(t, m, key("esc"))
		// A command's output and the selection filter their own lines.
		command("version")(t, m)
		m = typeText(t, m, "/nothing-here")
		if !strings.Contains(view(m), "no line matches") {
			t.Fatalf("command output filter:\n%s", view(m))
		}
		drive(t, m, key("esc"))
		if screenName(m) != "Command" {
			t.Fatalf("Esc while filtering a page clears its filter and keeps it: %s", screenName(m))
		}
	}
}

func TestFilteredListLeadsToEveryMatchingResource(t *testing.T) {
	m := start(t, fixture(t), caps[1], 100, 30)
	drive(t, m, key("f"))
	m = typeText(t, m, "/healthy")
	drive(t, m, key("enter"))
	v := view(m)
	if !strings.Contains(v, "also 3 resources match 'healthy'") {
		t.Fatalf("a filter with no finding must still lead to the resources:\n%s", v)
	}
	drive(t, m, key("1"))
	if screenName(m) != "Find" || !strings.Contains(view(m), "3 of") {
		t.Fatalf("the also row opens the search with the filter: %s\n%s", screenName(m), view(m))
	}
}

func TestSearchRendersAtEverySize(t *testing.T) {
	src := bigSnapshot(t, 300)
	for _, c := range caps {
		for _, sz := range [][2]int{{50, 12}, {80, 24}, {120, 40}, {200, 60}} {
			m := start(t, src, c, sz[0], sz[1])
			m = typeText(t, m, "/pod")
			checkFrame(t, m, sz[0], sz[1])
			drive(t, m, key("enter"))
			drive(t, m, key("pgdown"))
			checkFrame(t, m, sz[0], sz[1])
			if !c.Unicode && strings.ContainsAny(stripStyle(view(m)), "●○›…") {
				t.Fatalf("ASCII frame has Unicode glyphs:\n%s", view(m))
			}
			if !c.Color && strings.Contains(view(m), "\x1b[") {
				t.Fatal("a no-color frame has escapes")
			}
		}
	}
}

func TestCollectionFailedScreenAndBrandLight(t *testing.T) {
	src := fixture(t)
	src.scanErr = errors.New("Get \"https://10.0.0.1/api\": dial tcp: connection refused")
	for _, c := range caps {
		for _, sz := range [][2]int{{50, 12}, {80, 24}, {200, 60}} {
			m := start(t, src, c, sz[0], sz[1])
			checkFrame(t, m, sz[0], sz[1])
			if st(m).brandRole() != tui.Critical {
				t.Fatalf("a failed collection must light the brand red: %v", st(m).brandRole())
			}
			if c.Color && !strings.Contains(view(m), c.Badge(tui.Critical, "K8G")) {
				t.Fatal("the brand badge is not red on a failure")
			}
			if c.Color && strings.Contains(view(m), c.Badge(tui.OK, "K8G")) {
				t.Fatal("the brand badge is green on a failure")
			}
		}
		m := start(t, src, c, 100, 30)
		v := stripStyle(view(m))
		for _, want := range []string{"ERROR", "Collection failed", "connection refused", "WHAT TO DO", ":doctor", ":ns <namespace>", "--context, --kubeconfig"} {
			if !strings.Contains(v, want) {
				t.Errorf("failure screen lacks %q:\n%s", want, v)
			}
		}
	}
	// Loading: neutral; success without findings above info: green; with
	// warnings: the warning color.
	s := newState(fixture(t), caps[0])
	if s.brandRole() != tui.Strong {
		t.Fatalf("no snapshot yet must be neutral: %v", s.brandRole())
	}
	if p := s.screen(tabOverview); !strings.Contains(p.body[1].plain(), "COLLECTING") {
		t.Fatalf("loading page: %q", p.body[1].plain())
	}
	snap := *fixture(t).snap
	snap.Report.Findings = nil
	s.setSnapshot(&snap)
	if s.brandRole() != tui.OK {
		t.Fatalf("a clean snapshot must be green: %v", s.brandRole())
	}
	info := *fixture(t).snap
	info.Report.Findings = []domain.Finding{{Severity: "info"}}
	s.setSnapshot(&info)
	if s.brandRole() != tui.OK {
		t.Fatal("info findings keep it green")
	}
	s.setSnapshot(fixture(t).snap)
	if s.brandRole() != tui.Warning {
		t.Fatalf("warnings light it yellow: %v", s.brandRole())
	}
	s.err = "boom"
	if s.brandRole() != tui.Critical {
		t.Fatal("an error wins")
	}
}

func TestFailedInvestigationIsAPage(t *testing.T) {
	src := fixture(t)
	src.invErr = errors.New("context deadline exceeded")
	m := start(t, src, caps[1], 80, 24)
	command("investigate demo/pod/crash")(t, m)
	v := view(m)
	if screenName(m) != "Investigation failed" || !strings.Contains(v, "[ERROR]") || !strings.Contains(v, "deadline exceeded") || !strings.Contains(v, "WHAT TO DO") {
		t.Fatalf("investigation failure page:\n%s", v)
	}
	checkFrame(t, m, 80, 24)
	if strings.Contains(ansi.Strip(v), "\x00") {
		t.Fatal("NUL in frame")
	}
}
