package console

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// TestStressFullScreens fills every console screen far past one page and
// walks it at several terminal sizes: every frame keeps its size, no line
// is wider than the terminal, paging moves by whole pages without
// skipping or repeating a row, and long or wide text wraps without losing
// a character. K8G_CONSOLE_STRESS sets the number of findings (default
// 20000); it is skipped in -short runs.
func TestStressFullScreens(t *testing.T) {
	if testing.Short() {
		t.Skip("stress run")
	}
	n := 20000
	if v := os.Getenv("K8G_CONSOLE_STRESS"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 100 {
			t.Fatalf("K8G_CONSOLE_STRESS=%q: want a number of findings, at least 100", v)
		}
	}
	src := stressFixture(t, n)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("%d findings, %d incidents, %d coverage rows; heap %d MiB", len(src.snap.Report.Findings), len(src.snap.Report.Incidents), len(src.snap.Report.Coverage), ms.HeapAlloc>>20)

	for _, sz := range [][2]int{{minWidth, minHeight}, {80, 24}, {132, 43}, {240, 70}} {
		w, h := sz[0], sz[1]
		m := start(t, src, caps[0], w, h)
		for _, tab := range []int{tabFindings, tabIncidents, tabCoverage} {
			m = drive(t, m, key(strings.ToLower(tabs[tab][:1])))
			started := time.Now()
			pageThrough(t, m, w, h, tabs[tab])
			t.Logf("%dx%d %s paged in %s", w, h, tabs[tab], time.Since(started).Round(time.Millisecond))
			for _, k := range []string{">", "shift+down", "end", "home"} {
				m = drive(t, m, key(k))
				checkFrame(t, m, w, h)
			}
		}
		// A finding with very long, unbroken and double-width text.
		m = drive(t, m, key("f"))
		st(m).push(st(m).findingDetail(src.snap.Report.Findings[0]))
		checkWrapKeepsText(t, m, w, h)
		// An investigation whose scope holds thousands of findings.
		m = drive(t, m, key("esc"))
		m = drive(t, m, keyMsg{runes: []rune(":investigate stress/Deployment/hot\r")})
		if screenName(m) != "Investigation" {
			t.Fatalf("the investigation did not open: %s %q", screenName(m), st(m).flash)
		}
		started := time.Now()
		pageThrough(t, m, w, h, "Investigation")
		t.Logf("%dx%d investigation paged in %s", w, h, time.Since(started).Round(time.Millisecond))
	}
}

// position matches the scroll position the bottom rule carries.
var position = regexp.MustCompile(`(?:lines )?(\d+)-(\d+) of (\d+)`)

// pageThrough pages down from the top to the end and back, checking each
// frame and that each page starts right after the previous one.
func pageThrough(t *testing.T, m *model, w, h int, what string) {
	t.Helper()
	m = drive(t, m, key("home"))
	checkFrame(t, m, w, h)
	if m.lay.position == "" {
		t.Fatalf("%s at %dx%d fits one page; the fixture is too small", what, w, h)
	}
	first, last, total := parsePosition(t, m.lay.position)
	if first != 1 {
		t.Fatalf("%s at %dx%d starts at %d", what, w, h, first)
	}
	pages := 1
	for last < total {
		m = drive(t, m, key("pgdown"))
		checkFrame(t, m, w, h)
		f, l, tot := parsePosition(t, m.lay.position)
		if tot != total {
			t.Fatalf("%s: total changed from %d to %d while paging", what, total, tot)
		}
		// A page starts after the previous one, or ends at the last row
		// when what is left is shorter than a page.
		if f != last+1 && l != total {
			t.Fatalf("%s at %dx%d: page %d shows %d-%d after %d-%d", what, w, h, pages+1, f, l, first, last)
		}
		if l <= last {
			t.Fatalf("%s at %dx%d: PgDn did not move past row %d", what, w, h, last)
		}
		first, last = f, l
		pages++
		if pages > total+1 {
			t.Fatalf("%s: paging never reached the end", what)
		}
		if pages == 300 && last < total {
			// A very long list: End must show the last page, and PgUp
			// must walk back page by page from there.
			m = drive(t, m, key("end"))
			checkFrame(t, m, w, h)
			f, l, _ := parsePosition(t, m.lay.position)
			if l != total {
				t.Fatalf("%s: End shows %d-%d of %d", what, f, l, total)
			}
			for range 50 {
				m = drive(t, m, key("pgup"))
				checkFrame(t, m, w, h)
				pf, pl, _ := parsePosition(t, m.lay.position)
				if pl != f-1 && pf != 1 {
					t.Fatalf("%s: PgUp from %d-%d shows %d-%d", what, f, l, pf, pl)
				}
				f, l = pf, pl
			}
			break
		}
	}
	m = drive(t, m, key("home"))
	m.view()
	if f, _, _ := parsePosition(t, m.lay.position); f != 1 {
		t.Fatalf("%s: Home went to row %d", what, f)
	}
}

func parsePosition(t *testing.T, p string) (first, last, total int) {
	t.Helper()
	g := position.FindStringSubmatch(p)
	if g == nil {
		t.Fatalf("no position in %q", p)
	}
	first, _ = strconv.Atoi(g[1])
	last, _ = strconv.Atoi(g[2])
	total, _ = strconv.Atoi(g[3])
	return
}

// checkWrapKeepsText reads a finding detail page by page and checks that
// the observation comes back whole: wrapping may move text to the next
// line but never drops it.
func checkWrapKeepsText(t *testing.T, m *model, w, h int) {
	t.Helper()
	checkFrame(t, m, w, h)
	var text strings.Builder
	for range 10000 {
		lines := strings.Split(stripStyle(m.view()), "\n")
		for _, l := range lines {
			if ansi.StringWidth(l) > w {
				t.Fatalf("detail line wider than %d: %q", w, l)
			}
		}
		// Pages follow each other without overlap, so the text rows of
		// every page, in order, are the whole text.
		for _, l := range lines[m.lay.itemsTop:min(len(lines), m.lay.itemsTop+m.lay.visible)] {
			text.WriteString(strings.TrimSpace(l))
		}
		if m.lay.position == "" {
			break
		}
		_, last, total := parsePosition(t, m.lay.position)
		if last >= total {
			break
		}
		m = drive(t, m, key("pgdown"))
	}
	got := strings.Join(strings.Fields(text.String()), "")
	for _, part := range []string{stressWord, stressWide, "end-of-observation"} {
		if !strings.Contains(got, part) {
			t.Fatalf("at %dx%d the finding detail lost %q", w, h, part[:min(len(part), 40)])
		}
	}
}

const (
	// stressWord is one unbroken token longer than any terminal line.
	stressWord = "sha256-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	// stressWide is double-width text.
	stressWide = "容器因内存不足被终止容器因内存不足被终止容器因内存不足被终止容器因内存不足被终止容器因内存不足被终止容器因内存不足被终止"
)

// stressFixture is the replay fixture grown to n findings across many
// resources, with long names, wide text and one Deployment that owns
// thousands of findings.
func stressFixture(t *testing.T, n int) *fakeSource {
	t.Helper()
	src := fixture(t)
	base := src.snap.Report.Findings
	long := strings.Repeat("very-long-name-segment-", 6)
	explanation := "Container exited " + strings.Repeat("with a reason that keeps going ", 12) + stressWord + " " + stressWide + " end-of-observation"
	findings := make([]domain.Finding, 0, n)
	hot := domain.ResourceRef{Cluster: base[0].Resource.Cluster, Namespace: "stress", Kind: "Deployment", Name: "hot", UID: "hot"}
	var incidents []domain.Incident
	for i := range n {
		f := base[i%len(base)]
		f.ID = fmt.Sprintf("stress-%d", i)
		f.Severity = []string{"critical", "warning", "info"}[i%3]
		f.Resource.Namespace = fmt.Sprintf("ns-%03d", i%250)
		f.Resource.Name = fmt.Sprintf("%s%07d", long[:i%len(long)], i)
		f.Resource.UID = f.ID
		if i%5 == 0 {
			f.Resource = hot
		}
		if i == 0 {
			f.Explanation = explanation
		}
		findings = append(findings, f)
		if i%5 == 1 {
			incidents = append(incidents, domain.Incident{ID: f.ID, Resource: f.Resource, Severity: f.Severity, Rules: []string{f.Analyzer, "pod.missing-resource-requests", "service.no-endpoints"}, FindingRefs: []string{f.ID}})
		}
	}
	src.snap.Report.Findings = findings
	src.snap.Report.Incidents = incidents
	src.snap.Report.Topology.Nodes = append(src.snap.Report.Topology.Nodes, domain.Node{ID: hot.Key(), Resource: hot, Observed: true})
	cov := src.snap.Report.Coverage
	for i := range 400 {
		c := cov[i%len(cov)]
		c.Resource = fmt.Sprintf("example.com/v1, Resource=%s%03d", long[:i%len(long)], i)
		c.Objects = i * 37 % 1000
		src.snap.Report.Coverage = append(src.snap.Report.Coverage, c)
	}
	return src
}
