package console

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre/ask"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// fakeAI is the replay fixture with a model and console settings, both
// in memory. Its model answers reply through the real validation.
type fakeAI struct {
	*fakeSource
	mu       sync.Mutex
	mode     string
	model    string
	reply    string
	err      error
	block    chan struct{}
	started  chan struct{}
	calls    map[string]int
	settings consolecfg.Settings
	locked   map[string]string
	tested   int
	resets   int
}

func aiFixture(t *testing.T) *fakeAI {
	t.Helper()
	return &fakeAI{fakeSource: fixture(t), mode: AIOnDemand, model: "fake-model", reply: "It keeps restarting [E1].\nkubectl -n demo describe pod crash\nkubectl -n demo delete pod crash", calls: map[string]int{}, settings: consolecfg.Default(), locked: map[string]string{"ai.model": "--model"}}
}

func (f *fakeAI) AIMode() string   { f.mu.Lock(); defer f.mu.Unlock(); return f.mode }
func (f *fakeAI) AIModel() string  { f.mu.Lock(); defer f.mu.Unlock(); return f.model }
func (f *fakeAI) AIExternal() bool { return false }
func (f *fakeAI) AIHint() string   { return "set ai.model in Preferences" }

type replyModel struct{ f *fakeAI }

func (r replyModel) Answer(ctx context.Context, task, system, prompt string, maxTokens int) (string, error) {
	r.f.mu.Lock()
	block, started, reply, err := r.f.block, r.f.started, r.f.reply, r.f.err
	r.f.mu.Unlock()
	if started != nil {
		started <- struct{}{}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return reply, err
}

func (f *fakeAI) Ask(ctx context.Context, snap *Snapshot, q ask.Question, s ask.Subject, r domain.Report) (ask.Answer, error) {
	f.mu.Lock()
	f.calls[q.Name()+" "+s.Key]++
	f.mu.Unlock()
	return ask.Ask(ctx, replyModel{f}, f.AIModel(), false, q, s)
}

func (f *fakeAI) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

func (f *fakeAI) SettingsPath() string { return "/tmp/k8g-test/console.json" }
func (f *fakeAI) SettingsRows() []SettingRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []SettingRow
	for _, fl := range consolecfg.Fields {
		r := SettingRow{Name: fl.Name, Label: fl.Label, Help: fl.Help, Value: fl.Get(&f.settings), Source: "settings", Options: fl.Options, Locked: f.locked[fl.Name]}
		r.Default, r.DefaultNote, r.Flag = fl.ShortDefault(), fl.Default, fl.Flag
		if r.Value == "" {
			r.Source = "default"
		}
		rows = append(rows, r)
	}
	return rows
}
func (f *fakeAI) SetSetting(name, value string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.locked[name] != "" {
		return "", errors.New("locked")
	}
	if _, err := f.settings.Set(name, value); err != nil {
		return "", err
	}
	return "saved " + name, nil
}
func (f *fakeAI) UnsetSetting(name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err := f.settings.Unset(name)
	return "unset " + name, err
}
func (f *fakeAI) ResetSettings() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var was []string
	f.settings, was = consolecfg.Reset(f.settings)
	f.resets++
	return fmt.Sprintf("reset %d settings", len(was)), nil
}
func (f *fakeAI) Display() consolecfg.Display {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settings.Display
}
func (f *fakeAI) TestAI(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tested++
	return "OK: the model answered", f.err
}
func (f *fakeAI) PreviewAI(context.Context) (string, error) {
	return "POST https://api.example.test/v1/chat/completions\nNOT SENT", nil
}
func (f *fakeAI) ExportBackup(_ context.Context, path string) (string, error) {
	return "exported to " + path, nil
}
func (f *fakeAI) ImportConsole(path string, replace bool) (string, string, bool, error) {
	if !replace {
		return "would replace the console settings", "k8g config import " + path, true, nil
	}
	return "restored the console settings", "k8g config import " + path, false, nil
}

func flash(m *model) string { return m.s.flash }

func TestAIKeyWithoutAModelSendsNothing(t *testing.T) {
	src := aiFixture(t)
	src.model = ""
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	drive(t, m, key("a"))
	if !strings.Contains(flash(m), "no AI model") || !strings.Contains(flash(m), "Preferences") || m.s.flashRole != tui.Info || src.total() != 0 {
		t.Fatalf("flash %q, %d calls", flash(m), src.total())
	}
	if !strings.Contains(view(m), "INFO") {
		t.Fatalf("the footer must say INFO:\n%s", view(m))
	}
	plain := start(t, fixture(t), caps[1], 120, 40)
	drive(t, plain, key("f"))
	drive(t, plain, key("a"))
	if !strings.Contains(flash(plain), "no AI model") {
		t.Fatalf("a source without AI: %q", flash(plain))
	}
}

func TestAIAnswersOffSendNothing(t *testing.T) {
	src := aiFixture(t)
	src.mode = AIOff
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	drive(t, m, key("enter"))
	drive(t, m, key("a"))
	if !strings.Contains(flash(m), "off") || src.total() != 0 || screenName(m) != "Finding detail" {
		t.Fatalf("flash %q, %d calls, on %s", flash(m), src.total(), screenName(m))
	}
}

func TestAIOnDemandAsksOnceAndShowsAnUnverifiedAnswer(t *testing.T) {
	src := aiFixture(t)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	if !strings.Contains(view(m), "ask AI") {
		t.Fatalf("the keys line must offer a:\n%s", view(m))
	}
	drive(t, m, key("a"))
	if screenName(m) != "AI questions" || len(m.s.current().items) != 2 {
		t.Fatalf("chooser: %s\n%s", screenName(m), view(m))
	}
	drive(t, m, key("1"))
	if screenName(m) != "AI answer" || src.total() != 1 {
		t.Fatalf("answer: %s, %d calls\n%s", screenName(m), src.total(), view(m))
	}
	v := view(m)
	for _, want := range []string{"AI", "fake-model", "unverified", "K8G's rules decide", "CITED EVIDENCE", "check it yourself before you run it"} {
		if !strings.Contains(v, want) {
			t.Errorf("answer page lacks %q:\n%s", want, v)
		}
	}
	checkFrame(t, m, 120, 40)
	drive(t, m, key("esc"))
	drive(t, m, key("1"))
	if src.total() != 1 || screenName(m) != "AI answer" {
		t.Fatalf("the same question must come from the answers of this snapshot: %d calls", src.total())
	}
	drive(t, m, key("r"))
	drive(t, m, key("f"))
	drive(t, m, key("a"))
	drive(t, m, key("1"))
	if src.total() != 2 {
		t.Fatalf("a new snapshot asks again: %d calls", src.total())
	}
}

func TestAIAutoAsksOncePerItemAndQuestion(t *testing.T) {
	src := aiFixture(t)
	src.mode = AIAuto
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	drive(t, m, key("enter"))
	if src.total() != 1 {
		t.Fatalf("auto must ask the finding's first question: %d", src.total())
	}
	for range 5 {
		_ = view(m)
		drive(t, m, tickMsg{})
		drive(t, m, key("down"))
	}
	if src.total() != 1 {
		t.Fatalf("a redraw or a key asked again: %d", src.total())
	}
	var body strings.Builder
	for _, l := range m.s.current().body {
		body.WriteString(l.plain() + "\n")
	}
	if b := body.String(); !strings.Contains(b, "▌ AI") || !strings.Contains(b, "unverified") || !strings.Contains(b, "keeps restarting") {
		t.Fatalf("no AI section:\n%s", b)
	}
	drive(t, m, key("esc"))
	drive(t, m, key("enter"))
	drive(t, m, key("esc"))
	drive(t, m, key("down"))
	drive(t, m, key("enter"))
	if src.total() != 2 {
		t.Fatalf("one request per item: %d %v", src.total(), src.calls)
	}
	for k, n := range src.calls {
		if n != 1 || !strings.HasPrefix(k, "finding/explain ") {
			t.Fatalf("calls: %v", src.calls)
		}
	}
	command("investigate demo/deployment/checkout")(t, m)
	if src.total() != 3 {
		t.Fatalf("an investigation page asks its question: %v", src.calls)
	}
}

// background starts the AI question the key k starts, without waiting:
// the returned channel gets its result message.
func background(t *testing.T, m *model, k keyMsg) chan any {
	t.Helper()
	cmds := m.update(k)
	if len(cmds) != 1 {
		t.Fatalf("expected one background job, got %d", len(cmds))
	}
	out := make(chan any, 1)
	go func() { out <- cmds[0]() }()
	return out
}

func TestAIAnswerOfAnOlderSnapshotIsDropped(t *testing.T) {
	src := aiFixture(t)
	src.block, src.started = make(chan struct{}), make(chan struct{}, 1)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	drive(t, m, key("a"))
	done := background(t, m, key("1"))
	<-src.started
	if v := view(m); !strings.Contains(v, "asking AI") {
		t.Fatalf("the header must show the question running:\n%s", v)
	}
	drive(t, m, key("r"))
	close(src.block)
	drive(t, m, <-done)
	if screenName(m) == "AI answer" || !strings.Contains(flash(m), "older snapshot") || len(m.s.answers) != 0 {
		t.Fatalf("stale answer shown or kept: %s %q", screenName(m), flash(m))
	}
}

func TestAIQuestionsCanBeCancelledAndFailClearly(t *testing.T) {
	src := aiFixture(t)
	src.block, src.started = make(chan struct{}), make(chan struct{}, 1)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("f"))
	drive(t, m, key("a"))
	done := background(t, m, key("1"))
	<-src.started
	drive(t, m, key("x"))
	drive(t, m, <-done)
	if !strings.Contains(flash(m), "cancelled") || len(m.s.running) != 0 {
		t.Fatalf("cancel: %q %v", flash(m), m.s.running)
	}
	src.block, src.started = nil, nil
	src.err = errors.New("model request timed out after 1s")
	drive(t, m, key("1"))
	if !strings.Contains(flash(m), "AI question failed") || !strings.Contains(flash(m), "timed out") || m.s.flashRole != tui.Critical {
		t.Fatalf("error: %q", flash(m))
	}
	src.err = nil
	src.reply = "See https://attacker.example.net/x"
	drive(t, m, key("1"))
	if v := view(m); screenName(m) != "AI answer" || !strings.Contains(v, "refused") || strings.Contains(v, "attacker") {
		t.Fatalf("refused answer:\n%s", v)
	}
}

func TestAIQuestionsForIncidentsInvestigationsAndCoverage(t *testing.T) {
	src := aiFixture(t)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key("i"))
	drive(t, m, key("a"))
	if p := m.s.current(); screenName(m) != "AI questions" || !strings.Contains(p.items[0].l.plain(), "incident/summary") {
		t.Fatalf("incident chooser: %s", view(m))
	}
	drive(t, m, key("esc"))
	drive(t, m, key("c"))
	drive(t, m, key("a"))
	if p := m.s.current(); !strings.Contains(p.items[0].l.plain(), "coverage/gaps") {
		t.Fatalf("coverage chooser: %s", view(m))
	}
	command("investigate demo/deployment/checkout")(t, m)
	command("ask")(t, m)
	if p := m.s.current(); !strings.Contains(p.items[0].l.plain(), "investigation/hypotheses") {
		t.Fatalf("investigation chooser: %s", view(m))
	}
	drive(t, m, key("o"))
	drive(t, m, key("m"))
	drive(t, m, key("a"))
	if !strings.Contains(flash(m), "select a finding") {
		t.Fatalf("map: %q", flash(m))
	}
}

func TestSettingsScreenEditsLocksAndAppliesDisplay(t *testing.T) {
	src := aiFixture(t)
	for _, c := range caps {
		m := start(t, src, c, 120, 60)
		drive(t, m, key(","))
		if screenName(m) != "Preferences" {
			t.Fatalf("',' must open Preferences: %s", screenName(m))
		}
		v := stripStyle(view(m))
		// The description box describes the first setting from the first
		// frame on.
		for _, want := range []string{"AI model", "set by --model (locked)", "console only", "Test the AI connection",
			"WHERE ANSWERS COME FROM", "PRIVACY", "HOW IT ANSWERS", "DISPLAY", "AI answers", "answer through your own signed-in AI CLI"} {
			if !strings.Contains(v, want) {
				t.Errorf("settings lack %q:\n%s", want, v)
			}
		}
		if strings.Contains(v, "≡") || strings.Contains(v, "\u2699") || strings.Contains(stripStyle(v), "= Preferences") {
			t.Errorf("the Settings tab carries no mark: %+v", c)
		}
		checkFrame(t, m, 120, 60)
	}
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key(","))
	command("open "+settingRowNumber(t, "ai.model"))(t, m)
	if !strings.Contains(flash(m), "locked") && !strings.Contains(flash(m), "--model") {
		t.Fatalf("a locked row must not be editable: %q", flash(m))
	}
	// display.glyphs: pick ascii.
	command("open "+settingRowNumber(t, "display.glyphs"))(t, m)
	if screenName(m) != "Setting" {
		t.Fatalf("option chooser: %s\n%s", screenName(m), view(m))
	}
	drive(t, m, key("2"))
	if src.settings.Display.Glyphs != "ascii" || m.s.caps.Unicode || strings.Contains(view(m), "·") {
		t.Fatalf("ascii not applied: %+v %+v", src.settings.Display, m.s.caps)
	}
	drive(t, m, key("u"))
	if src.settings.Display.Glyphs != "" || !m.s.caps.Unicode {
		t.Fatalf("u must unset the selected setting: %+v", src.settings.Display)
	}
	// A text setting through the input line.
	command("open "+settingRowNumber(t, "ai.endpoint"))(t, m)
	if m.mode != "input" {
		t.Fatalf("endpoint must open the input line: %q", m.mode)
	}
	typeText(t, m, "http://127.0.0.1:11434")
	drive(t, m, key("enter"))
	if src.settings.AI.Endpoint != "http://127.0.0.1:11434" {
		t.Fatalf("endpoint: %+v", src.settings.AI)
	}
	command("open "+settingRowNumber(t, "ai.key-env"))(t, m)
	typeText(t, m, "sk-not-a-name")
	drive(t, m, key("enter"))
	if src.settings.AI.APIKeyEnv != "" || m.s.flashRole != tui.Critical {
		t.Fatalf("a key typed as a variable name was accepted: %+v", src.settings.AI)
	}
	// Turning a hosted provider on asks first.
	command("open "+settingRowNumber(t, "ai.allow-external"))(t, m)
	drive(t, m, key("1"))
	if screenName(m) != "Setting" || !strings.Contains(view(m), "what leaves this machine") {
		t.Fatalf("consent: %s\n%s", screenName(m), view(m))
	}
	drive(t, m, key("2"))
	if screenName(m) != "Preview" || !strings.Contains(view(m), "NOT SENT") {
		t.Fatalf("preview: %s", view(m))
	}
	drive(t, m, key("esc"))
	drive(t, m, key("1"))
	if src.settings.AI.AllowExternal != "on" {
		t.Fatalf("allow external: %+v", src.settings.AI)
	}
}

func TestSettingsActionsTestExportAndImport(t *testing.T) {
	src := aiFixture(t)
	m := start(t, src, caps[0], 120, 40)
	drive(t, m, key(","))
	n := len(src.SettingsRows())
	command("open "+strconv.Itoa(n+1))(t, m)
	if src.tested != 1 || !strings.Contains(flash(m), "OK") {
		t.Fatalf("test: %d %q", src.tested, flash(m))
	}
	src.err = errors.New("connection refused")
	command("open "+strconv.Itoa(n+1))(t, m)
	if !strings.Contains(flash(m), "nothing was changed") {
		t.Fatalf("failed test: %q", flash(m))
	}
	src.err = nil
	command("open "+strconv.Itoa(n+3))(t, m)
	typeText(t, m, "~/backup.tgz")
	drive(t, m, key("enter"))
	if !strings.Contains(flash(m), "exported") {
		t.Fatalf("export: %q", flash(m))
	}
	command("open "+strconv.Itoa(n+4))(t, m)
	typeText(t, m, "/tmp/b.tgz")
	drive(t, m, key("enter"))
	if screenName(m) != "Import" || !strings.Contains(view(m), "k8g config import") {
		t.Fatalf("import asks first: %s\n%s", screenName(m), view(m))
	}
	drive(t, m, key("1"))
	if !strings.Contains(flash(m), "restored") {
		t.Fatalf("import: %q", flash(m))
	}
}

func TestMessageTimeFromSettings(t *testing.T) {
	src := aiFixture(t)
	src.settings.Display.MessageSeconds = 2
	m := start(t, src, caps[0], 120, 40)
	now := time.Now()
	m.now = func() time.Time { return now }
	m.s.say("hello")
	drive(t, m, tickMsg{})
	now = now.Add(2500 * time.Millisecond)
	drive(t, m, tickMsg{})
	if m.s.flash != "" {
		t.Fatalf("the message must go after 2s: %q", m.s.flash)
	}
}

// settingRowNumber is the number the Preferences screen gives a setting:
// rows are numbered in the order of consolecfg.Groups.
func settingRowNumber(t *testing.T, name string) string {
	t.Helper()
	n := 0
	for _, g := range consolecfg.Groups {
		for _, field := range g.Names {
			n++
			if field == name {
				return strconv.Itoa(n)
			}
		}
	}
	t.Fatalf("no setting %s in any group", name)
	return ""
}
