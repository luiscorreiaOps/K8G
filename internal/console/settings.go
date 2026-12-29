package console

import (
	"context"
	"fmt"
	"github.com/charmbracelet/x/ansi"
	"path/filepath"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// SettingsBackend is implemented by a Source whose console settings the
// Settings screen edits. Settings change only how this console behaves
// (its AI model and how it draws), never the cluster and never the CLI.
type SettingsBackend interface {
	// SettingsPath is the console-only settings file.
	SettingsPath() string
	// SettingsRows are every setting with its value and where it comes
	// from.
	SettingsRows() []SettingRow
	// SetSetting and UnsetSetting validate, save and audit one change,
	// and apply it. A locked setting (set by a flag) is refused.
	SetSetting(name, value string) (string, error)
	UnsetSetting(name string) (string, error)
	// ResetSettings returns every setting of the file to its default,
	// saved and audited; flags still declare what they declare.
	ResetSettings() (string, error)
	// Display is the effective display settings.
	Display() consolecfg.Display
	// TestAI sends the connectivity test of 'k8g models test' to the
	// configured model. It changes nothing, whatever the outcome.
	TestAI(ctx context.Context) (string, error)
	// PreviewAI shows, without sending, what a hosted model would
	// receive (the egress preview).
	PreviewAI(ctx context.Context) (string, error)
	// ExportBackup writes a backup of the user's settings to path.
	ExportBackup(ctx context.Context, path string) (string, error)
	// ImportConsole restores only the console settings from the backup at
	// path; replacing an existing file needs replace. It returns what was
	// (or, refused, would be) done, and the command that restores the
	// rest.
	ImportConsole(path string, replace bool) (summary, rest string, needsReplace bool, err error)
}

// SettingRow is one setting as the Settings screen shows it.
type SettingRow struct {
	Name, Label, Help string
	// Value is the effective value; Source says where it comes from:
	// "settings", "default" or a flag.
	Value, Source string
	Options       []string
	// Locked names the flag that set the value for this run; the row is
	// then not editable.
	Locked string
	// Choice marks a setting set only from Options; Empty says why none
	// is offered when Options is empty (no terminal AI CLI on PATH).
	Choice bool
	Empty  string
	// OptionNotes describe options that need consent first: a terminal
	// AI CLI, with the service it sends to.
	OptionNotes map[string]string
	// Default is the value in force while the setting is unset, short as
	// a value column shows it; DefaultNote is the full sentence.
	Default, DefaultNote string
	// Flag is the command-line flag that also declares the setting.
	Flag string
}

// settings returns the source's backend, when it has one.
func (s *state) settings() (SettingsBackend, bool) {
	b, ok := s.src.(SettingsBackend)
	return b, ok
}

// settingsPage is the Settings screen. Settings are grouped by what they
// decide (consolecfg.Groups): where answers come from, privacy, how the
// console answers, and display. Each row shows the effective value and
// where it comes from; the selected row's full description stays in a
// fixed box above the list, so the rows stay one short line each.
func (s *state) settingsPage() page {
	// settled: the cursor starts on the first setting, not a heading, so
	// the description box always describes something.
	p := page{title: tabs[tabSettings], settled: true}
	b, ok := s.settings()
	if !ok {
		p.head = []line{answer("PREFERENCES"), nil, note("this console has no preferences file")}
		return p
	}
	p.head = []line{answer("PREFERENCES", tui.Meta, safe(b.SettingsPath()))}
	p.foot = []line{footnote("console only: no other k8g command reads this file; the cluster is never changed")}
	if b.Display().Intro != "" {
		p.foot = append(p.foot, footnote(consolecfg.RemovedIntro+" (Intro animation) was removed: the intro always plays where it can; this file's value is ignored and dropped on the next change"))
	}
	rows := b.SettingsRows()
	byName := map[string]SettingRow{}
	values := map[string]string{}
	for _, r := range rows {
		byName[r.Name], values[r.Name] = r, r.Value
	}
	p.head = append(p.head, s.answersSummary(byName))

	// One alignment for every group, so a value sits in the same column
	// whichever section it is in.
	type shownRow struct {
		group int
		row   SettingRow
	}
	var shown []shownRow
	var cells [][]line
	now := time.Now()
	for gi, g := range consolecfg.Groups {
		for _, name := range g.Names {
			if r, ok := byName[name]; ok {
				shown = append(shown, shownRow{gi, r})
				def := r.Default
				if f, err := consolecfg.Lookup(name); err == nil {
					def = f.DefaultFor(values)
				}
				r.Default = def
				c := settingCells(r, consolecfg.NotUsed(name, values))
				if s.justSaved(name, now) {
					c[1], c[2] = s.savedMark(c[1], now)
				}
				cells = append(cells, c)
			}
		}
	}
	ell := s.caps.G().Ellipsis
	group := -1
	for i, l := range align(ell, "  ", []col{{max: 30}, {max: 34}, {}}, cells...) {
		r := shown[i].row
		if shown[i].group != group {
			group = shown[i].group
			g := consolecfg.Groups[group]
			p.items = append(p.items, item{l: s.section(g.Title, g.About)})
		}
		p.items = append(p.items, item{l: append(txt(" "), l...), act: func(st *state) *job { return st.editSetting(r) }, id: r.Name})
	}
	p.items = append(p.items, item{}, item{l: s.section("ACTIONS", "Enter runs the selected one")})
	run := "▸"
	if !s.caps.Unicode {
		run = ">"
	}
	actions := []struct {
		label, when string
		act         action
	}{
		{"Test the AI connection", "runs now: one short question, as 'k8g models test'", func(st *state) *job { return &job{kind: "test-ai"} }},
		{"Preview what a hosted model receives", "runs now: shows the request, sends nothing", func(st *state) *job { return st.previewAI() }},
		{"Export the settings", "asks for a file, then writes the backup", func(st *state) *job {
			return &job{kind: "input", target: "export"}
		}},
		{"Import the settings", "asks for a backup file; asks again before replacing yours", func(st *state) *job {
			return &job{kind: "input", target: "import"}
		}},
		{"Reset every setting to its default", "asks first: Enter again within 5 seconds; audited", func(st *state) *job { st.resetSettings(time.Now()); return nil }},
	}
	if _, ok := s.history(); ok {
		actions = append(actions, struct {
			label, when string
			act         action
		}{"Action log", "your last scans, investigations, commands and AI questions", func(st *state) *job { st.push(st.actionLog()); return nil }})
	}
	rowsOf := make([][]line, 0, len(actions))
	for _, a := range actions {
		rowsOf = append(rowsOf, []line{txt(tui.Keyword, run+" "+a.label), txt(tui.Meta, a.when)})
	}
	for i, l := range align(ell, "   ", []col{{max: 40}, {}}, rowsOf...) {
		p.items = append(p.items, item{l: append(txt(" "), l...), act: actions[i].act, id: "action:" + actions[i].label})
	}
	// A blank row parts what the settings add up to from the selected one.
	p.head = append(p.head, nil)
	p.head = append(p.head, s.settingDetail(p.items, byName)...)
	p.head = append(p.head, nil, s.keys([2]string{"Enter", "change"}, [2]string{"number", "change row n"}, [2]string{"u", "back to the default"}), nil)
	return p
}

// settingCells are one row's columns: the label, the effective value, and
// where it comes from. An unset setting shows its default dimmed, so no
// row reads "unset" while a value is in fact in force.
func settingCells(r SettingRow, notUsed string) []line {
	label := txt(tui.Strong, safe(r.Label))
	switch {
	case notUsed != "":
		return []line{txt(tui.Meta, safe(r.Label)), txt(tui.Meta, "-"), txt(tui.Meta, safe(notUsed))}
	case r.Locked != "":
		value := r.Value
		if value == "" {
			value = "-"
		}
		return []line{label, txt(tui.Keyword, safe(value)), txt(tui.Warning, "set by "+safe(r.Locked)+" (locked)")}
	case r.Value == "":
		def := r.Default
		if def == "" {
			def = "none"
		}
		return []line{label, txt(tui.Meta, safe(def)), txt(tui.Meta, "default")}
	default:
		return []line{label, txt(tui.Keyword, safe(r.Value)), txt(tui.Meta, "set here")}
	}
}

// answersSummary says in one line what the settings add up to: whether
// the console asks a model, which one, and what may leave this machine.
func (s *state) answersSummary(rows map[string]SettingRow) line {
	values := map[string]string{}
	for name, r := range rows {
		values[name] = r.Value
	}
	a := consolecfg.AnswersFrom(values)
	sep := "  ·  "
	if !s.caps.Unicode {
		sep = "  -  "
	}
	// A label as on the Overview, then the answer source in front and
	// what it is after: no second badge under the screen's own.
	l := txt(" ", tui.Meta, "AI answers  ")
	switch a.Kind {
	case "cli":
		l = append(l, txt(tui.Keyword, safe(a.Subject), tui.Meta, sep+"terminal AI CLI")...)
		if n, ok := rows["ai.cli"].OptionNotes[a.Subject]; ok {
			l = append(l, seg{tui.Meta, sep + safe(n)})
		}
	case "provider":
		l = append(l, txt(tui.Keyword, safe(a.Subject), tui.Meta, sep+"hosted provider, model "+safe(a.Model))...)
		if a.Blocked {
			l = append(l, txt(tui.Warning, sep+"blocked until ai.allow-external is on")...)
		}
	case "local":
		where := "model on this machine"
		if a.Endpoint != "" {
			where += " at " + a.Endpoint
		}
		l = append(l, txt(tui.Keyword, safe(a.Subject), tui.Meta, sep+safe(where))...)
	case "off":
		l = append(l, txt(tui.Plain, "off", tui.Meta, sep+"nothing is sent to a model")...)
	default:
		l = append(l, txt(tui.Plain, "off", tui.Meta, sep+"no model set: choose a terminal AI CLI (ai.cli) or an AI model (ai.model)")...)
	}
	return l
}

// settingDetailLines is how many lines the description box keeps inside
// its frame, whatever row is selected, so the list does not move as the
// cursor does.
const settingDetailLines = 3

// settingDetail describes the selected row in a framed box, its name in
// the top border: what it decides, its default and the flag that also
// declares it. The frame sets it apart from the status line above it and
// the keys below it.
func (s *state) settingDetail(items []item, rows map[string]SettingRow) []line {
	cursor := s.cursor[tabSettings]
	// The page is settled: a cursor on a heading moves to the next row
	// that opens, so describe that row (on the first frame the cursor has
	// not moved yet).
	for cursor >= 0 && cursor < len(items) && items[cursor].act == nil {
		cursor++
	}
	if cursor < 0 || cursor >= len(items) {
		return make([]line, settingDetailLines+2)
	}
	r, ok := rows[items[cursor].id]
	if !ok {
		return make([]line, settingDetailLines+2)
	}
	tl, tr, bl, br, h, v, sep := "╭", "╮", "╰", "╯", "─", "│", "  ·  "
	if !s.caps.Unicode {
		tl, tr, bl, br, h, v, sep = "+", "+", "+", "+", "-", "|", "  -  "
	}
	inner := 96
	if s.width > 0 {
		inner = min(110, max(30, s.width-6))
	}
	var tail []string
	if r.DefaultNote != "" {
		tail = append(tail, "default: "+safe(r.DefaultNote))
	}
	if r.Flag != "" {
		tail = append(tail, "flag "+safe(r.Flag))
	}
	// The tail is kept whole; the description gives way first.
	content := wrap(txt(tui.Plain, safe(r.Help)), inner, 0)
	if len(tail) > 0 && len(content) > settingDetailLines-1 {
		content = content[:settingDetailLines-1]
	}
	if len(tail) > 0 {
		content = append(content, wrap(txt(tui.Meta, strings.Join(tail, sep)), inner, 0)...)
	}
	if len(content) > settingDetailLines {
		content = content[:settingDetailLines]
	}
	for len(content) < settingDetailLines {
		content = append(content, nil)
	}
	widthOf := func(l line) int {
		n := 0
		for _, sg := range l {
			n += ansi.StringWidth(sg.s)
		}
		return n
	}
	title := trimTo(safe(r.Label), inner-2, s.caps.G().Ellipsis)
	out := []line{txt(" ", tui.Kind, tl+h+" ", tui.Strong, title, tui.Kind, " "+strings.Repeat(h, max(0, inner-1-ansi.StringWidth(title)))+tr)}
	for _, l := range content {
		row := append(txt(" ", tui.Kind, v, tui.Plain, " "), l...)
		row = append(row, txt(tui.Plain, strings.Repeat(" ", max(0, inner-widthOf(l)))+" ", tui.Kind, v)...)
		out = append(out, row)
	}
	return append(out, txt(" ", tui.Kind, bl+strings.Repeat(h, inner+2)+br))
}

// editSetting opens the editor of one setting: a chooser of its values,
// a confirmation for a hosted provider, or the input line.
func (s *state) editSetting(r SettingRow) *job {
	if r.Locked != "" {
		s.warn(safe(r.Label) + " is set by " + safe(r.Locked) + " for this run; change the flag to change it")
		return nil
	}
	if len(r.Options) == 0 && !r.Choice {
		return &job{kind: "input", target: "set:" + r.Name}
	}
	p := page{title: "Setting", about: safe(r.Label), head: []line{answer("SETTING", safe(r.Label)), txt(tui.Meta, "            "+safe(r.Help)), nil}}
	if len(r.Options) == 0 && r.Empty != "" {
		p.head = append(p.head, note(safe(r.Empty)), nil)
	}
	for _, o := range r.Options {
		o := o
		mark := ""
		if o == r.Value {
			mark = "  " + s.caps.G().Check + " current"
		}
		p.items = append(p.items, item{l: txt("  ", o, tui.Meta, mark), act: func(st *state) *job {
			if r.Name == "ai.allow-external" && o == "on" {
				st.back()
				st.push(st.externalConsent())
				return nil
			}
			if n, ok := r.OptionNotes[o]; ok {
				st.back()
				st.push(st.cliConsent(r.Name, o, n))
				return nil
			}
			st.back()
			st.applySetting(r.Name, o)
			return nil
		}})
	}
	p.items = append(p.items, item{l: txt("  ", tui.Meta, "unset (the default)"), act: func(st *state) *job {
		st.back()
		st.applySetting(r.Name, "")
		return nil
	}})
	s.push(p)
	return nil
}

// externalConsent explains what a hosted provider receives before it is
// allowed.
func (s *state) externalConsent() page {
	body := []line{answer("SETTING", "Allow a hosted provider"), nil}
	body = append(body, s.callout("what leaves this machine",
		"each question you ask sends one item's data to the provider:",
		"its findings, evidence excerpts, timeline and hypotheses;",
		"namespace and resource names are replaced by pseudonyms and",
		"secrets are removed first, by the egress guard. The key stays",
		"in its variable or file. Your egress policy file still applies.")...)
	body = append(body, nil, txt("   Press ", tui.Keyword, "1", " to allow it, ", tui.Keyword, "2", " to preview the requests first, Esc to keep it off."))
	return page{title: "Setting", about: "Allow a hosted provider", body: body, buttons: []button{
		{"1", "Allow", func(st *state) *job { st.back(); st.applySetting("ai.allow-external", "on"); return nil }},
		{"2", "Preview", func(st *state) *job { return st.previewAI() }},
	}}
}

// cliConsent explains what answering through a terminal AI CLI means
// before it is chosen. Choosing it also turns ai.allow-external on: the
// CLI sends each question to its own service.
func (s *state) cliConsent(name, preset, about string) page {
	body := []line{answer("SETTING", "Terminal AI CLI: "+safe(preset)), txt(tui.Meta, "            "+safe(about)), nil}
	body = append(body, s.callout("before you choose it",
		"questions are answered by your own signed-in AI CLI, so each one",
		"counts against your subscription to it and goes to its service,",
		"outside this machine; names are pseudonymized and secrets removed",
		"first, as for a hosted provider. K8G runs it in an OS sandbox",
		"(bubblewrap or Landlock) with no tools, in an empty directory.")...)
	body = append(body, nil, txt("   Press ", tui.Keyword, "1", " to use it (this also sets Allow a hosted provider on), Esc to keep it off."),
		txt("   Then ", tui.Keyword, "Test the AI connection", " sends one short question to check it."))
	return page{title: "Setting", about: "Terminal AI CLI", body: body, buttons: []button{
		{"1", "Use it", func(st *state) *job {
			st.back()
			if b, ok := st.settings(); ok {
				for _, r := range b.SettingsRows() {
					if r.Name == "ai.allow-external" && r.Value != "on" {
						st.applySetting("ai.allow-external", "on")
						if st.flashRole != tui.OK {
							return nil
						}
					}
				}
			}
			st.applySetting(name, preset)
			return nil
		}},
	}}
}

// previewAI shows the egress preview.
func (s *state) previewAI() *job {
	b, ok := s.settings()
	if !ok {
		return nil
	}
	text, err := b.PreviewAI(context.Background())
	if err != nil {
		s.fail("preview: " + safe(err.Error()))
		return nil
	}
	body := []line{answer("PREVIEW", "what a hosted model would receive; nothing was sent"), nil}
	for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		body = append(body, txt("   ", safeLong(l)))
	}
	s.push(page{title: "Preview", about: "egress", body: body})
	return nil
}

// applySetting saves one change ("" unsets) and applies it.
func (s *state) applySetting(name, value string) {
	b, ok := s.settings()
	if !ok {
		return
	}
	var msg string
	var err error
	if value == "" {
		msg, err = b.UnsetSetting(name)
	} else {
		msg, err = b.SetSetting(name, value)
	}
	if err != nil {
		s.fail(safe(err.Error()))
		return
	}
	s.applyDisplay()
	s.flash, s.flashRole = safe(msg), tui.OK
	s.saved, s.savedAt = name, time.Now()
}

// savedFor is how long a saved setting's row says so; for the first
// savedFlashFor the mark is a solid badge, then plain text, so the change
// catches the eye and then settles.
const (
	savedFor      = 4 * time.Second
	savedFlashFor = 1200 * time.Millisecond
)

// justSaved reports whether the row of setting name was saved within
// savedFor of now.
func (s *state) justSaved(name string, now time.Time) bool {
	return (s.saved == name || s.saved == "*") && s.saved != "" && now.Sub(s.savedAt) < savedFor && !now.Before(s.savedAt)
}

// savedMark is a saved row's value, in the OK colour, and its third
// column: a solid "SAVED" badge at first, then "saved" in text.
func (s *state) savedMark(value line, now time.Time) (line, line) {
	painted := make(line, len(value))
	for i, sg := range value {
		painted[i] = seg{tui.OK, sg.s}
	}
	check := s.caps.G().Check
	if now.Sub(s.savedAt) < savedFlashFor {
		return painted, line{badge(tui.OK, check+" SAVED")}
	}
	return painted, txt(tui.OK, check+" saved to "+filepath.Base(s.settingsFile()))
}

// settingsFile is the preferences file's path, or "" without one.
func (s *state) settingsFile() string {
	if b, ok := s.settings(); ok {
		return b.SettingsPath()
	}
	return ""
}

// applyDisplay applies the display settings to this console.
func (s *state) applyDisplay() {
	b, ok := s.settings()
	if !ok {
		return
	}
	d := b.Display()
	caps := s.baseCaps
	switch d.Color {
	case "always":
		caps.Color = true
	case "never":
		caps.Color = false
	}
	switch d.Glyphs {
	case "unicode":
		caps.Unicode = true
	case "ascii":
		caps.Unicode = false
	}
	loc := d.Location()
	if caps != s.caps || loc != s.zone() {
		s.caps, s.loc = caps, loc
		// Pages built before hold the old symbols or times.
		s.cache, s.tables = nil, nil
	}
	s.messageFor = time.Duration(d.MessageSeconds) * time.Second
}

// resetSettings returns every console setting to its default on a second
// Enter within clearConfirmFor; the first only says what it would do.
func (s *state) resetSettings(now time.Time) {
	b, ok := s.settings()
	if !ok {
		return
	}
	if s.resetAsked.IsZero() || now.Sub(s.resetAsked) > clearConfirmFor {
		s.resetAsked = now
		s.warn("press Enter again to reset every console setting to its default; flags still apply")
		return
	}
	s.resetAsked = time.Time{}
	msg, err := b.ResetSettings()
	if err != nil {
		s.fail("the settings were not reset: " + safe(err.Error()))
		return
	}
	s.applyDisplay()
	s.say(safe(msg))
	s.saved, s.savedAt = "*", time.Now()
}

// importConsole restores the console settings from a backup, asking
// before it replaces the current file.
func (s *state) importConsole(path string, replace bool) {
	b, ok := s.settings()
	if !ok {
		return
	}
	summary, rest, needsReplace, err := b.ImportConsole(path, replace)
	if err != nil {
		s.fail("import: " + safe(err.Error()))
		return
	}
	if needsReplace {
		body := []line{answer("IMPORT", "console settings"), nil, txt("   ", safeLong(summary)), nil}
		body = append(body, note("the current file is kept as a .bak copy; only the console settings are restored here"))
		if rest != "" {
			body = append(body, nil, txt("   The rest of the backup (CLI config, model profiles, rules, learned packs) is restored with:"), txt("   ", tui.Keyword, safeLong(rest)))
		}
		s.push(page{title: "Import", about: "console settings", body: body, buttons: []button{
			{"1", "Replace", func(st *state) *job { st.back(); st.importConsole(path, true); return nil }},
		}})
		return
	}
	s.applyDisplay()
	msg := summary
	if rest != "" {
		msg += "; the rest: " + rest
	}
	s.flash, s.flashRole = safe(msg), tui.OK
	s.saved, s.savedAt = "*", time.Now()
}

// inputPrompt names what the input line asks for.
func inputPrompt(target string) string {
	switch {
	case target == "export":
		return "export to file"
	case target == "import":
		return "import from file"
	case strings.HasPrefix(target, "set:"):
		return strings.TrimPrefix(target, "set:")
	case strings.HasPrefix(target, "sre:"):
		return strings.TrimPrefix(target, "sre:")
	}
	return target
}

// inputDone runs what the input line asked for.
func (s *state) inputDone(ctx context.Context, target, text string) *job {
	text = strings.TrimSpace(text)
	if strings.HasPrefix(target, "sre:") {
		// An SRE field takes an empty value: it clears an optional one.
		return s.sreInput(text)
	}
	if text == "" {
		s.say("nothing typed; nothing changed")
		return nil
	}
	b, ok := s.settings()
	if !ok {
		return nil
	}
	switch {
	case strings.HasPrefix(target, "set:"):
		s.applySetting(strings.TrimPrefix(target, "set:"), text)
	case target == "import":
		s.importConsole(text, false)
	case target == "export":
		msg, err := b.ExportBackup(ctx, text)
		if err != nil {
			s.fail("export: " + safe(err.Error()))
			return nil
		}
		s.flash, s.flashRole = safe(msg), tui.OK
	}
	return nil
}

// inputValue is what the input line starts with: a text setting's
// current value.
func (s *state) inputValue(target string) string {
	if strings.HasPrefix(target, "sre:") {
		if f := s.sre.field; f != nil && f.get != nil {
			return f.get()
		}
		return ""
	}
	b, ok := s.settings()
	if !ok || !strings.HasPrefix(target, "set:") {
		return ""
	}
	for _, r := range b.SettingsRows() {
		if "set:"+r.Name == target && r.Source == "settings" {
			return r.Value
		}
	}
	return ""
}

// unsetSelected unsets the setting of the selected row.
func (s *state) unsetSelected() {
	p := s.current()
	i := s.cursorPos()
	if s.tab != tabSettings || len(s.stack) > 0 || i >= len(p.items) || p.items[i].id == "" {
		s.say("select a setting on the Settings screen, then press u")
		return
	}
	for _, r := range s.settingsRows() {
		if r.Name == p.items[i].id && r.Locked != "" {
			s.warn(safe(r.Label) + " is set by " + safe(r.Locked) + " for this run; change the flag to change it")
			return
		}
	}
	s.applySetting(p.items[i].id, "")
}

func (s *state) settingsRows() []SettingRow {
	if b, ok := s.settings(); ok {
		return b.SettingsRows()
	}
	return nil
}

// testAIJob runs the connection test in the background.
func (m *model) testAIJob(now time.Time) []cmd {
	b, ok := m.s.settings()
	if !ok {
		return nil
	}
	for _, a := range m.s.running {
		if a.kind == "test-ai" {
			m.s.warn("the AI connection test is already running")
			return nil
		}
	}
	ctx, cancel := context.WithCancel(m.ctx)
	id := m.s.begin("test-ai", "", "testing the AI connection", now)
	m.s.running[len(m.s.running)-1].cancel = cancel
	return []cmd{func() any {
		defer cancel()
		started := time.Now()
		var text string
		err := guard(func() (err error) {
			text, err = b.TestAI(ctx)
			return err
		})
		return held(ctx, started, minBusy, testMsg{id: id, text: text, err: err})
	}}
}

type testMsg struct {
	id   int
	text string
	err  error
}

func (m *model) testDone(msg testMsg) {
	a, _ := m.s.finish(msg.id)
	took := elapsed(m.now().Sub(a.started))
	if msg.err != nil {
		m.s.record("test", "AI connection", "failed", since(a.started, m.now()), firstLine(msg.err))
		m.s.fail(fmt.Sprintf("AI connection test failed after %s: %s; nothing was changed", took, safe(msg.err.Error())))
		return
	}
	m.s.record("test", "AI connection", "ok", since(a.started, m.now()), "")
	m.s.flash, m.s.flashRole = safe(msg.text)+" ("+took+")", tui.OK
}
