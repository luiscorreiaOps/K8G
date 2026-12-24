package cli

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"

	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// doctorView is what the text report needs besides the checks.
type doctorView struct {
	// Took is how long the checks ran; zero leaves it out.
	Took time.Duration
	// Width is the terminal's columns; zero (a pipe or a file) keeps every
	// detail whole.
	Width int
}

// doctorSections groups the checks the way people think of an install.
// A check not listed here goes to "Other".
var doctorSections = []struct {
	title string
	names []string
}{
	{"Cluster", []string{"cluster-connection", "versions", "cluster-proxy", "api-discovery", "networkpolicy-enforcement"}},
	{"AI model", []string{"model-endpoint", "model-egress"}},
	{"Telemetry", []string{"loki", "prometheus", "tempo", "elasticsearch", "jaeger"}},
	{"Analysis", []string{"local-rules", "learned-pack", "external-analyzers"}},
	{"Guardrails", []string{"guardian-webhook", "exec-gateway", "audit-chain"}},
	{"Data", []string{"incidents-db", "evidence-vault"}},
	{"Notifications", []string{"jira", "servicenow", "pagerduty"}},
}

func doctorSection(name string) int {
	if strings.HasPrefix(name, "external-analyzer/") {
		name = "external-analyzers"
	}
	if strings.HasPrefix(name, "learned-pack") {
		name = "learned-pack"
	}
	for i, s := range doctorSections {
		if slices.Contains(s.names, name) {
			return i
		}
	}
	return len(doctorSections)
}

// doctorWidth is stdout's width when it is a terminal, else 0.
func doctorWidth(out io.Writer) int {
	if tw, ok := out.(*tui.Writer); ok {
		out = tw.Underlying()
	}
	f, ok := out.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return 0
	}
	if cols, _, err := term.GetSize(int(f.Fd())); err == nil && cols > 0 {
		return cols
	}
	return console.Width(os.Getenv("COLUMNS"))
}

// renderDoctorText prints the report people read: checks grouped by
// section, working ones first, then what needs attention with its fix,
// what was not configured in one short list, and a one-line tally.
func renderDoctorText(out io.Writer, checks []doctorCheck, v doctorView) error {
	var caps tui.Caps
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	g := caps.G()
	skippedMark := "–"
	if !caps.Unicode {
		skippedMark = "-"
	}
	mark := func(status string) string {
		switch status {
		case doctorOK:
			return caps.Paint(tui.OK, g.Check)
		case doctorFail:
			return caps.Paint(tui.Critical, g.Cross)
		case doctorWarn:
			return caps.Paint(tui.Warning, "!")
		case doctorSkipped:
			return caps.Paint(tui.Meta, skippedMark)
		}
		return caps.Paint(tui.Meta, g.Empty)
	}
	var b strings.Builder
	b.WriteString("\n " + caps.Badge(tui.Fox, "K8G") + " " + caps.Paint(tui.Strong, "doctor") + caps.Paint(tui.Meta, "  installation and integration health") + "\n")

	var shown, notConfigured, attention []doctorCheck
	count := map[string]int{}
	nameWidth := 0
	for _, c := range checks {
		count[c.Status]++
		if c.Status == doctorNotConfigured {
			notConfigured = append(notConfigured, c)
			continue
		}
		shown = append(shown, c)
		nameWidth = max(nameWidth, len(c.Name))
		if c.Fix != "" {
			attention = append(attention, c)
		}
	}
	// Within a section: what works, then failures, warnings, skipped.
	slices.SortStableFunc(shown, func(a, b doctorCheck) int {
		if d := doctorSection(a.Name) - doctorSection(b.Name); d != 0 {
			return d
		}
		return doctorRank(a.Status) - doctorRank(b.Status)
	})
	slices.SortStableFunc(attention, func(a, b doctorCheck) int { return doctorRank(a.Status) - doctorRank(b.Status) })

	section := -1
	for _, c := range shown {
		if s := doctorSection(c.Name); s != section {
			section = s
			title := "Other"
			if s < len(doctorSections) {
				title = doctorSections[s].title
			}
			b.WriteString("\n" + doctorHeading(caps, title, v.Width) + "\n")
		}
		lead := "   " + mark(c.Status) + "  " + c.Name + strings.Repeat(" ", nameWidth-len(c.Name)) + "  "
		detail := evidence.Safe(c.Detail)
		if v.Width > 0 {
			detail = ansi.Truncate(detail, max(10, v.Width-ansi.StringWidth(lead)-1), g.Ellipsis)
		}
		// Working checks recede; problems keep full contrast.
		role := tui.Meta
		if c.Status == doctorFail || c.Status == doctorWarn {
			role = tui.Plain
		}
		b.WriteString(lead + caps.Paint(role, detail) + "\n")
	}

	if len(attention) > 0 {
		b.WriteString("\n" + doctorHeading(caps, fmt.Sprintf("Needs attention (%d)", len(attention)), v.Width) + "\n")
		for i, c := range attention {
			role := tui.Warning
			if c.Status == doctorFail {
				role = tui.Critical
			}
			fmt.Fprintf(&b, "\n   %s %s %s  %s\n", caps.Paint(tui.Meta, fmt.Sprintf("%d.", i+1)), mark(c.Status), caps.Paint(tui.Strong, c.Name), caps.Paint(role, c.Status))
			for _, l := range wrapWords(evidence.Safe(c.Detail), v.Width-8) {
				b.WriteString("      " + l + "\n")
			}
			for j, l := range wrapWords(evidence.Safe(c.Fix), v.Width-13) {
				if j == 0 {
					b.WriteString("      " + caps.Paint(tui.Keyword, "Fix:") + " " + l + "\n")
					continue
				}
				b.WriteString("           " + l + "\n")
			}
		}
	}

	if len(notConfigured) > 0 {
		slices.SortStableFunc(notConfigured, func(a, b doctorCheck) int {
			if d := doctorSection(a.Name) - doctorSection(b.Name); d != 0 {
				return d
			}
			return strings.Compare(a.Name, b.Name)
		})
		names := make([]string, len(notConfigured))
		for i, c := range notConfigured {
			names[i] = c.Name
		}
		b.WriteString("\n" + doctorHeading(caps, fmt.Sprintf("Not configured (%d)", len(names)), v.Width) + "\n")
		sep := " · "
		if !caps.Unicode {
			sep = ", "
		}
		for _, l := range wrapList(names, sep, v.Width-6) {
			b.WriteString("   " + caps.Paint(tui.Meta, l) + "\n")
		}
		b.WriteString("   " + caps.Paint(tui.Meta, "Pass a component's flags to check it; ") + caps.Paint(tui.Keyword, "k8g doctor --help") + caps.Paint(tui.Meta, " lists them.") + "\n")
	}

	b.WriteString("\n" + caps.Paint(tui.Meta, " "+strings.Repeat(g.Rule, doctorRuleWidth(v.Width))) + "\n")
	if len(attention) == 0 {
		b.WriteString(" " + caps.Paint(tui.OK, g.Check+" Everything configured is working.") + "\n")
	}
	// The tally names only the states that occurred, worst after ok.
	tally := []string{caps.Paint(tui.OK, fmt.Sprintf("%s %d ok", g.Check, count[doctorOK]))}
	for _, s := range []struct {
		status, mark, word string
		role               tui.Role
	}{
		{doctorWarn, "!", "warn", tui.Warning},
		{doctorFail, g.Cross, "fail", tui.Critical},
		{doctorSkipped, skippedMark, "skipped", tui.Meta},
		{doctorNotConfigured, g.Empty, "not configured", tui.Meta},
	} {
		if n := count[s.status]; n > 0 {
			tally = append(tally, caps.Paint(s.role, fmt.Sprintf("%s %d %s", s.mark, n, s.word)))
		}
	}
	took := fmt.Sprintf("%d checks", len(checks))
	if v.Took > 0 {
		took += " in " + v.Took.Round(10*time.Millisecond).String()
	}
	tally = append(tally, caps.Paint(tui.Meta, g.Dot+" "+took))
	for _, l := range wrapList(tally, "   ", v.Width-2) {
		b.WriteString(" " + l + "\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}

// wrapWords breaks s into lines of at most width cells; width below 20
// (a pipe, or a very narrow terminal) keeps s whole.
func wrapWords(s string, width int) []string {
	if width < 20 || ansi.StringWidth(s) <= width {
		return []string{s}
	}
	var lines []string
	cur := ""
	for _, w := range strings.Fields(s) {
		switch {
		case cur == "":
			cur = w
		case ansi.StringWidth(cur)+1+ansi.StringWidth(w) <= width:
			cur += " " + w
		default:
			lines = append(lines, cur)
			cur = w
		}
	}
	return append(lines, cur)
}

// wrapList joins names with sep into lines of at most width cells; width
// below 20 keeps one line.
func wrapList(names []string, sep string, width int) []string {
	var lines []string
	cur := ""
	for _, n := range names {
		switch {
		case cur == "":
			cur = n
		case width < 20 || ansi.StringWidth(cur+sep+n) <= width:
			cur += sep + n
		default:
			lines = append(lines, cur)
			cur = n
		}
	}
	return append(lines, cur)
}

// doctorRuleWidth is the width of section rules: the terminal's, capped so
// a wide window does not stretch them, or 64 for a pipe.
func doctorRuleWidth(width int) int {
	if width <= 0 {
		return 64
	}
	return max(20, min(width-2, 88))
}

// doctorHeading is a section title between a short rule in the brand
// color and a faint one.
func doctorHeading(caps tui.Caps, title string, width int) string {
	g := caps.G()
	rest := doctorRuleWidth(width) - ansi.StringWidth(title) - 4
	return " " + caps.Paint(tui.Fox, g.Rule+g.Rule) + " " + caps.Paint(tui.Strong, title) + " " + caps.Paint(tui.Meta, strings.Repeat(g.Rule, max(2, rest)))
}
