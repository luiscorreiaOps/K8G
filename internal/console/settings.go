package console

import (
	"context"
	"fmt"
	"sort"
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
}

// settings returns the source's backend, when it has one.
func (s *state) settings() (SettingsBackend, bool) {
	b, ok := s.src.(SettingsBackend)
	return b, ok
}

// settingsPage is the Settings screen.
func (s *state) settingsPage() page {
	p := page{title: tabs[tabSettings]}
	b, ok := s.settings()
	if !ok {
		p.head = []line{answer("PREFERENCES"), nil, note("this console has no preferences file")}
		return p
	}
	p.head = []line{
		answer("PREFERENCES", tui.Meta, safe(b.SettingsPath())),
		note("console only: no other k8g command reads this file; the cluster is never changed"),
	}
	if b.Display().Intro != "" {
		p.head = append(p.head, note(consolecfg.RemovedIntro+" (Intro animation) was removed: the intro always plays where it can; this file's value is ignored and dropped on the next change"))
	}
	p.head = append(p.head,
		s.keys([2]string{"Enter", "change"}, [2]string{"number", "change row n"}, [2]string{"u", "unset the selected setting"}),
		nil,
	)
	// Settings show grouped (every AI setting, then the display ones),
	// whatever their order in the file format.
	rows := grouped(b.SettingsRows())
	var cells [][]line
	for _, r := range rows {
		value := txt(safe(r.Value))
		if r.Value == "" {
			value = txt(tui.Meta, "unset")
		}
		src := txt(tui.Meta, safe(r.Source))
		if r.Locked != "" {
			src = txt(tui.Warning, "set by "+safe(r.Locked)+" (locked)")
		}
		cells = append(cells, []line{txt(tui.Strong, safe(r.Label)), value, src})
	}
	ell := s.caps.G().Ellipsis
	section := ""
	for i, l := range align(ell, "  ", []col{{max: 30}, {max: 44}, {}}, cells...) {
		r := rows[i]
		if group := strings.SplitN(r.Name, ".", 2)[0]; group != section {
			section = group
			title := map[string]string{"ai": "AI", "display": "DISPLAY"}[group]
			if len(p.items) > 0 {
				p.items = append(p.items, item{})
			}
			p.items = append(p.items, item{l: s.section(title, map[string]string{"ai": "the model the console asks; keys are never stored here", "display": "how the console draws"}[group])})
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
	}
	rowsOf := make([][]line, 0, len(actions))
	for _, a := range actions {
		rowsOf = append(rowsOf, []line{txt(tui.Keyword, run+" "+a.label), txt(tui.Meta, a.when)})
	}
	for i, l := range align(ell, "   ", []col{{max: 40}, {}}, rowsOf...) {
		p.items = append(p.items, item{l: append(txt(" "), l...), act: actions[i].act})
	}
	return p
}

// grouped orders rows as the screen shows them: the AI settings, then
// the display ones, each group in the file format's order.
func grouped(rows []SettingRow) []SettingRow {
	sort.SliceStable(rows, func(i, j int) bool {
		return strings.HasPrefix(rows[i].Name, "ai.") && !strings.HasPrefix(rows[j].Name, "ai.")
	})
	return rows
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
	if caps != s.caps {
		s.caps = caps
		s.cache, s.tables = nil, nil
	}
	s.messageFor = time.Duration(d.MessageSeconds) * time.Second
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
		m.s.fail(fmt.Sprintf("AI connection test failed after %s: %s; nothing was changed", took, safe(msg.err.Error())))
		return
	}
	m.s.flash, m.s.flashRole = safe(msg.text)+" ("+took+")", tui.OK
}
