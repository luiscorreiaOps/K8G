package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/aitools"
	"github.com/luiscorreiaOps/K8G/internal/backup"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	askq "github.com/luiscorreiaOps/K8G/internal/sre/ask"
)

// connectionFields are the console settings that name the model; model
// flags on the command line replace them all.
var connectionFields = []string{"ai.provider", "ai.endpoint", "ai.model", "ai.key-env", "ai.key-file", "ai.allow-external", "ai.cli", "ai.structured-output", "ai.deep-review"}

// consoleAI wraps the console's source with the AI questions and the
// console settings: the model comes from the model flags or, without
// them, from the settings file, and can be rebuilt from the Settings
// screen. It never writes to the terminal: the console owns it, so the
// questions are recorded in the console's audit log instead.
type consoleAI struct {
	console.Source
	// db is the console's --db, read for its incidents' history.
	db string
	// Engine selects, correlates and routes questions with
	// internal/sre/correlate and internal/sre/ask (console.Engine).
	*console.Engine
	path string
	// flags are the model flags of the command line; fromFlags is set
	// when they name a model, which then locks the connection settings.
	flags     *modelFlags
	fromFlags bool
	// locked maps a setting to what set it for this run; lockedValue is
	// the value it set.
	locked      map[string]string
	lockedValue map[string]string
	// declaredMode is ai.answers of --ai-answers or --config, "" when
	// neither declared it.
	declaredMode string
	colorFlag    string
	// language is --language.
	language string
	// tools are --ai-tools and --ai-tools-max-calls; toolsMax is the
	// resolved budget of one question.
	tools    *aiToolsFlags
	toolsMax int
	// cliConfig is the --config file, for the console's backup.
	cliConfig string

	// changeMu serializes changes from the Preferences screen.
	changeMu sync.Mutex
	mu       sync.Mutex
	settings consolecfg.Settings
	rt       *askRuntime
	rtErr    error
	last     *console.Snapshot
	// runs runs the console's k8g commands (consolerun.go).
	runs *consoleRun
	// sreBackend reads and changes the console's --sre-file for the SRE
	// screen (consolesre.go).
	sreBackend *consoleSRE
}

// quiet is ctx without a logger: nothing reaches the full-screen
// terminal.
func quiet(ctx context.Context) context.Context { return logx.WithLogger(ctx, nil) }

// flagValues are the values the command line gives the settings that
// have a flag, by setting name; only flags actually given are included.
func (c *consoleAI) flagValues(cmd *cobra.Command) map[string]string {
	out := map[string]string{}
	f := c.flags
	add := func(setting, flag, value string) {
		if cmd.Flags().Changed(flag) {
			// An option is compared as the settings store it (pt-BR).
			if field, err := consolecfg.Lookup(setting); err == nil && len(field.Options) > 0 {
				if n, err := field.Normalize(value); err == nil {
					value = n
				}
			}
			out[setting] = value
		}
	}
	add("ai.provider", "model-provider", f.conn.provider)
	add("ai.endpoint", "model-endpoint", f.endpoint)
	add("ai.model", "model", f.model)
	add("ai.key-env", "model-api-key-env", f.conn.apiKeyEnv)
	add("ai.key-file", "model-api-key-file", f.conn.apiKeyFile)
	add("ai.allow-external", "model-allow-external", onOff(f.conn.allowExternal))
	add("ai.cli", "model-cli", f.cliFlags.name)
	add("ai.structured-output", "model-structured-output", onOff(f.conn.structuredOutput))
	add("ai.deep-review", "model-deep-review", onOff(f.conn.deepReview))
	add("ai.language", "language", c.language)
	if c.tools != nil {
		add("ai.tools", aiToolsFlag, c.tools.mode)
	}
	add("display.color", "color", c.colorFlag)
	return out
}

func onOff(b bool) string { return map[bool]string{true: "on", false: "off"}[b] }

// newConsoleAI loads the settings at path and checks them against the
// command line: a setting the file and a flag (or --config) both declare
// with different values stops the console, naming both.
func newConsoleAI(cmd *cobra.Command, src console.Source, path string, mf *modelFlags, cfg *config.Config, answersFlag, colorFlag, language string, tf *aiToolsFlags) (*consoleAI, error) {
	if mf.setup.dryRun {
		return nil, fail(2, "--model-egress-dry-run prints to the terminal the console draws on; preview requests with 'k8g models egress-preview' or the console's Preferences screen instead")
	}
	settings, _, err := consolecfg.Load(path)
	if err != nil {
		return nil, fail(2, "console settings "+path+": "+err.Error())
	}
	c := &consoleAI{Source: src, path: path, flags: mf, settings: settings, colorFlag: colorFlag, language: language, locked: map[string]string{}, lockedValue: map[string]string{}}
	// --language and ai.language of --config, as for 'k8g ask': both
	// declared and different stops the console.
	lang, err := resolveLanguage(language, cmd.Flags().Changed("language"), cfg)
	if err != nil {
		return nil, err
	}
	c.language = string(lang)
	// --ai-tools and ai.tools of --config, as for 'k8g ask': both declared
	// and different stops the console. Undeclared, tools are on.
	c.tools = tf
	if tf != nil {
		if _, c.toolsMax, err = tf.resolve(cfg); err != nil {
			return nil, err
		}
	}
	if c.toolsMax == 0 {
		c.toolsMax = aitools.DefaultMaxCalls
	}
	if cfg != nil {
		c.cliConfig = cfg.Source
	}
	c.fromFlags = mf.configured() || mf.conn.set()
	fromFlags := c.flagValues(cmd)
	for name, value := range fromFlags {
		field, _ := consolecfg.Lookup(name)
		if v := field.Get(&settings); v != "" && v != value {
			return nil, fail(2, fmt.Sprintf("%s %s conflicts with %s = %s in %s: neither overrides the other, so change one of them (k8g console settings unset %s)", field.Flag, value, name, v, path, name))
		}
		c.locked[name], c.lockedValue[name] = field.Flag, value
	}
	if c.fromFlags {
		for _, name := range connectionFields {
			field, _ := consolecfg.Lookup(name)
			if _, ok := c.locked[name]; ok {
				continue
			}
			if v := field.Get(&settings); v != "" {
				return nil, fail(2, fmt.Sprintf("the model flags name the model, but %s sets %s = %s: neither overrides the other, so unset it (k8g console settings unset %s) or drop the model flags", path, name, v, name))
			}
			c.locked[name] = "the model flags"
		}
	}
	// ai.answers: --ai-answers, ai.answers of --config and the settings.
	flagSet := cmd.Flags().Changed(aiAnswersFlag)
	if _, err := resolveAIAnswers(answersFlag, flagSet, cfg, true); err != nil {
		return nil, err
	}
	switch {
	case flagSet:
		c.declaredMode, c.locked["ai.answers"] = answersFlag, "--"+aiAnswersFlag
	case cfg != nil && cfg.AI != nil && cfg.AI.Answers != "":
		c.declaredMode, c.locked["ai.answers"] = cfg.AI.Answers, "ai.answers of "+cfg.Source
	}
	// ai.language of --config locks the setting as --language does.
	if !cmd.Flags().Changed("language") && lang != "" {
		by := "ai.language of " + cfg.Source
		if v := settings.AI.Language; v != "" && v != string(lang) {
			return nil, fail(2, fmt.Sprintf("%s %s conflicts with ai.language = %s in %s: neither overrides the other, so change one of them (k8g console settings unset ai.language)", by, lang, v, path))
		}
		c.locked["ai.language"], c.lockedValue["ai.language"] = by, string(lang)
	}
	// ai.tools of --config locks the setting as --ai-tools does.
	if (tf == nil || !cmd.Flags().Changed(aiToolsFlag)) && cfg != nil && cfg.AI != nil && cfg.AI.Tools != "" {
		by := "ai.tools of " + cfg.Source
		if v := settings.AI.Tools; v != "" && v != cfg.AI.Tools {
			return nil, fail(2, fmt.Sprintf("%s %s conflicts with ai.tools = %s in %s: neither overrides the other, so change one of them (k8g console settings unset ai.tools)", by, cfg.AI.Tools, v, path))
		}
		c.locked["ai.tools"], c.lockedValue["ai.tools"] = by, cfg.AI.Tools
	}
	if c.declaredMode != "" {
		c.lockedValue["ai.answers"] = c.declaredMode
		if v := settings.AI.Answers; v != "" && v != c.declaredMode {
			return nil, fail(2, fmt.Sprintf("%s %s conflicts with ai.answers = %s in %s: neither overrides the other, so change one of them", c.locked["ai.answers"], c.declaredMode, v, path))
		}
	}
	if c.fromFlags {
		// The flags were checked like every other command's: a model flag
		// error stops the console.
		mf.setup.cmd = nil
		rt, err := newAskRuntime(mf)
		if err != nil {
			return nil, fail(2, err.Error())
		}
		c.rt = rt
	} else {
		// The model comes from the settings, but the egress choices of
		// the command line still hold, checked as for any command.
		if err := checkEgressFlags(mf); err != nil {
			return nil, fail(2, err.Error())
		}
		c.rt, c.rtErr = settingsRuntime(settings.AI, mf)
	}
	return c, nil
}

// egressFrom is a new model setup holding the egress choices of the
// command line: --model-egress-policy, --model-egress-audit and
// --model-send-identifiers. The console settings have no such fields, so
// they only ever come from flags.
func egressFrom(base *modelFlags) *modelSetup {
	if base == nil || base.setup == nil {
		return &modelSetup{}
	}
	b := base.setup
	return &modelSetup{policyFile: b.policyFile, auditFile: b.auditFile, sendIdentifiers: b.sendIdentifiers}
}

// checkEgressFlags checks the egress flags and --model-timeout as a
// command with model flags would: the policy loads, allows the
// identifier choice, and the audit file opens.
func checkEgressFlags(mf *modelFlags) error {
	if mf.timeout != 0 {
		if err := checkRequestTimeout("--model-timeout", mf.timeout); err != nil {
			return err
		}
	}
	s := egressFrom(mf)
	defer s.close()
	_, err := s.egressGuard()
	return err
}

// settingsModelFlags turns the AI settings into model flags, with the
// egress choices and --model-timeout of base, the command line. A
// non-loopback endpoint with ai.allow-external on is allowed exactly as
// --model-allow-nonloopback with --model-allowed-host naming its host.
func settingsModelFlags(a consolecfg.AI, base *modelFlags) (*modelFlags, error) {
	if a.Model == "" && a.CLI == "" {
		return nil, nil
	}
	timeout := local.DefaultRequestTimeout
	if base != nil && base.timeout != 0 {
		timeout = base.timeout
	}
	mf := &modelFlags{setup: egressFrom(base), endpoint: a.Endpoint, model: a.Model,
		circuitCooldown: 30 * time.Second, rateWindow: time.Minute, tokenWindow: time.Minute, timeWindow: time.Hour, timeout: timeout}
	mf.conn = connFlags{prefix: "model", provider: a.Provider, apiKeyEnv: a.APIKeyEnv, apiKeyFile: a.APIKeyFile, allowExternal: a.AllowExternal == "on",
		structuredOutput: a.StructuredOutput == "on", deepReview: a.DeepReview == "on"}
	// The terminal AI CLI the Settings name is checked against ai.cli of
	// --config and the --model-cli-path and --model-cli-sandbox flags as
	// --model-cli would be: a value both declare differently is an error
	// shown on the Preferences screen, and ai.cli.default off locks it off.
	mf.cliFlags = cliFlags{name: a.CLI, nameFrom: "Settings ai.cli", consentOff: a.AllowExternal == "off"}
	if base != nil {
		mf.cliFlags.path, mf.cliFlags.sandbox, mf.cliFlags.decl = base.cliFlags.path, base.cliFlags.sandbox, base.cliDecl()
	}
	if a.Endpoint != "" && mf.conn.allowExternal && local.NeedsEgressGuard(a.Endpoint) {
		u, err := url.Parse(a.Endpoint)
		if err != nil || u.Host == "" {
			return nil, errors.New("ai.endpoint is not a URL")
		}
		mf.allowNonLoopback, mf.allowedHosts = true, []string{u.Host}
	}
	return mf, nil
}

// settingsRuntime builds the runtime from the AI settings and the
// command line's egress flags; without a model it has none.
func settingsRuntime(a consolecfg.AI, base *modelFlags) (*askRuntime, error) {
	mf, err := settingsModelFlags(a, base)
	if err != nil || mf == nil {
		return nil, err
	}
	rt, err := newAskRuntime(mf)
	if err != nil {
		return nil, fmt.Errorf("the AI settings do not work yet: %s", strings.ReplaceAll(err.Error(), "--model-allow-external", "ai.allow-external on"))
	}
	return rt, nil
}

func (c *consoleAI) runtime() (*askRuntime, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rt, c.rtErr
}

// close flushes the egress audit of the runtimes built.
func (c *consoleAI) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rt != nil {
		c.rt.setup.close()
	}
}

func (c *consoleAI) Snapshot(ctx context.Context) (*console.Snapshot, error) {
	snap, err := c.Source.Snapshot(ctx)
	if err == nil && c.db != "" {
		if h, herr := incidentHistory(ctx, c.db, snap.Report.Incidents); herr != nil {
			snap.Notes = append(snap.Notes, "incident history from --db unavailable: "+herr.Error())
		} else {
			snap.History = h
		}
	}
	if err == nil {
		c.mu.Lock()
		c.last = snap
		c.mu.Unlock()
	}
	return snap, err
}

func (c *consoleAI) AIModel() string {
	rt, _ := c.runtime()
	if rt == nil || rt.model == nil {
		return ""
	}
	return rt.name
}

func (c *consoleAI) AIMode() string {
	if c.declaredMode != "" {
		return c.declaredMode
	}
	c.mu.Lock()
	mode := c.settings.AI.Answers
	c.mu.Unlock()
	if mode != "" {
		return mode
	}
	if c.AIModel() != "" {
		return aiOnDemand
	}
	return aiOff
}

func (c *consoleAI) AIExternal() bool {
	rt, _ := c.runtime()
	return rt != nil && rt.model != nil && rt.external()
}

func (c *consoleAI) AIHint() string {
	if _, err := c.runtime(); err != nil {
		return err.Error() + "; fix it on the Preferences screen (p)"
	}
	return "set the AI provider, endpoint and model on the Preferences screen (p), or start the console with " + strings.TrimPrefix(noModelHelp, "configure a model with ")
}

// Ask asks with the current runtime and records the question, never its
// content, in the console's audit log.
func (c *consoleAI) Ask(ctx context.Context, snap *console.Snapshot, q askq.Question, s askq.Subject, r domain.Report) (askq.Answer, error) {
	rt, err := c.runtime()
	if err != nil {
		return askq.Answer{}, err
	}
	// With tools on, the model may run K8G's read-only tools over this
	// question's snapshot; each question gets its own broker.
	var tools *aitools.Broker
	if rt != nil && rt.model != nil && c.AITools() {
		env := askToolsEnv{snap: snap}
		// With the console's --db, the case tools read it too: opened
		// read-only for this question, never created, closed after it.
		if c.runs != nil && c.runs.db != "" {
			store, err := openExistingStore(c.runs.db, "the console's AI tools")
			if err != nil {
				return askq.Answer{}, err
			}
			defer store.Close()
			env.cases, env.dbPath = store, c.runs.db
		}
		tools = rt.newAskBroker(quiet(ctx), q, s.Target, env, c.toolsMax)
	}
	a, err := rt.askWithTools(quiet(ctx), q, s, snap.Bundle, r, tools, askq.Options{Language: askq.Language(c.AILanguage())})
	left := rt != nil && rt.model != nil && rt.external()
	status := a.Status
	if err != nil {
		status = "error"
	}
	entry := consolecfg.Entry{Actor: actor(), Event: "ask", Question: q.Name(), Target: evidence.Safe(s.Target), Status: status, DataLeftMachine: &left, Via: "console"}
	if rt != nil {
		entry.Model = rt.name
	}
	if aerr := consolecfg.Append(consolecfg.AuditPath(c.path), entry); aerr != nil && err == nil {
		// An unrecorded question is still answered; the failure shows.
		a.Reason = strings.TrimSpace(a.Reason + "; not recorded in the console audit log: " + aerr.Error())
	}
	return a, err
}

// Fix is what 'k8g doctor' says to do about a connection error, for the
// console's failed-collection page.
func (c *consoleAI) Fix(err string) string { return connectionFix(err) }

// AITools reports whether the model may run K8G's read-only AI tools:
// --ai-tools or ai.tools of --config, else ai.tools of the settings,
// else on, as for 'k8g ask'.
func (c *consoleAI) AITools() bool {
	if v, ok := c.lockedValue["ai.tools"]; ok && v != "" {
		return v != aiToolsOff
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settings.AI.Tools != aiToolsOff
}

// AILanguage is the language K8G answers in: --language or ai.language
// of --config, else ai.language of the settings, else none (the model's
// own default, English in practice).
func (c *consoleAI) AILanguage() string {
	if v, ok := c.lockedValue["ai.language"]; ok && v != "" {
		return v
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.settings.AI.Language
}

// SettingsPath is the console settings file.
func (c *consoleAI) SettingsPath() string { return c.path }

// HistoryPath is the console's action log, next to its settings file.
func (c *consoleAI) HistoryPath() string { return consolecfg.HistoryPath(c.path) }

// RecordAction appends one action to the console's action log.
func (c *consoleAI) RecordAction(a consolecfg.Action) error {
	return consolecfg.RecordAction(c.HistoryPath(), a)
}

// Actions are the action log's kept actions, oldest first.
func (c *consoleAI) Actions() ([]consolecfg.Action, int, error) {
	return consolecfg.ReadActions(c.HistoryPath())
}

// ClearActions empties the action log and audits it.
func (c *consoleAI) ClearActions() error { return clearConsoleHistory(c.path, "console") }

// SettingsRows are the settings with their effective values.
func (c *consoleAI) SettingsRows() []console.SettingRow {
	c.mu.Lock()
	defer c.mu.Unlock()
	var rows []console.SettingRow
	for _, f := range consolecfg.Fields {
		r := console.SettingRow{Name: f.Name, Label: f.Label, Help: f.Help, Options: f.Options, Value: f.Get(&c.settings), Source: "settings", Locked: c.locked[f.Name],
			Default: f.ShortDefault(), DefaultNote: f.Default, Flag: f.Flag}
		if f.Name == "ai.cli" {
			// Only the presets whose program is on PATH are offered, each
			// after a consent note naming the service it sends to.
			r.Options, r.Choice, r.OptionNotes = local.AvailableCLIPresets(), true, map[string]string{}
			for _, name := range r.Options {
				if p, ok := local.LookupCLIPreset(name); ok {
					r.OptionNotes[name] = fmt.Sprintf("%s (the %s program on PATH), which sends to %s", p.Title, p.Binary, p.Host)
				}
			}
			if len(r.Options) == 0 {
				var bins []string
				for _, p := range local.CLIPresets() {
					bins = append(bins, p.Binary+" ("+p.Name+")")
				}
				r.Empty = "no terminal AI CLI found on PATH: install and sign in to " + strings.Join(bins, " or ") + ", then open Preferences again"
			}
		}
		switch {
		case r.Locked != "":
			r.Value, r.Source = c.lockedValue[f.Name], r.Locked
		case r.Value == "":
			r.Source = "default: " + f.Default
		}
		rows = append(rows, r)
	}
	return rows
}

// SetSetting validates, saves and audits one change, then applies it.
func (c *consoleAI) SetSetting(name, value string) (string, error) {
	return c.change(name, value, false)
}

// UnsetSetting returns one setting to its default.
func (c *consoleAI) UnsetSetting(name string) (string, error) {
	return c.change(name, "", true)
}

// ResetSettings returns every setting of the file to its default, saved
// and audited. Flags keep declaring what they declare for this run.
func (c *consoleAI) ResetSettings() (string, error) {
	c.changeMu.Lock()
	defer c.changeMu.Unlock()
	next, msg, err := resetSettings(c.path, "console")
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	before := c.settings.AI
	c.settings = next
	c.mu.Unlock()
	if !c.fromFlags && before != next.AI {
		msg += c.rebuild(next.AI)
	}
	return msg, nil
}

// resetSettings returns every setting of the file at path to its
// default, saved atomically and audited with the settings it cleared.
func resetSettings(path, via string) (consolecfg.Settings, string, error) {
	cur, _, err := consolecfg.Load(path)
	if err != nil {
		return cur, "", fmt.Errorf("console settings %s: %w", path, err)
	}
	next, was := consolecfg.Reset(cur)
	if len(was) == 0 {
		return next, "every setting is already at its default", nil
	}
	if err := consolecfg.Save(path, next); err != nil {
		return cur, "", err
	}
	if err := consolecfg.Append(consolecfg.AuditPath(path), consolecfg.Entry{Actor: actor(), Event: "reset", Setting: strings.Join(was, ","), Via: via}); err != nil {
		return next, "", fmt.Errorf("reset, but not recorded in the audit log: %w", err)
	}
	return next, fmt.Sprintf("reset %d %s to the default: %s", len(was), pluralWord(len(was), "setting", "settings"), strings.Join(was, ", ")), nil
}

func (c *consoleAI) change(name, value string, unset bool) (string, error) {
	field, err := consolecfg.Lookup(name)
	if err != nil {
		return "", err
	}
	if by := c.locked[field.Name]; by != "" {
		return "", fmt.Errorf("%s is set by %s for this run", field.Name, by)
	}
	// Apply the change on top of the file as it is now, not as it was
	// when the console started: a 'k8g console settings set' made while
	// the console runs is kept, not reverted.
	c.changeMu.Lock()
	defer c.changeMu.Unlock()
	next, _, err := consolecfg.Load(c.path)
	if err != nil {
		return "", fmt.Errorf("console settings %s: %w", c.path, err)
	}
	if err := c.checkLocked(next); err != nil {
		return "", err
	}
	c.mu.Lock()
	before := c.settings.AI
	c.mu.Unlock()
	msg, err := changeSetting(c.path, &next, field.Name, value, unset, "console")
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.settings = next
	c.mu.Unlock()
	after := next.AI
	before.Answers, after.Answers = "", ""
	if (strings.HasPrefix(field.Name, "ai.") && field.Name != "ai.answers") || (!c.fromFlags && before != after) {
		msg += c.rebuild(next.AI)
	}
	return msg, nil
}

// checkLocked refuses settings read from the file that now contradict
// what the command line set for this run: neither overrides the other.
func (c *consoleAI) checkLocked(s consolecfg.Settings) error {
	for name, by := range c.locked {
		field, _ := consolecfg.Lookup(name)
		v := field.Get(&s)
		if v == "" {
			continue
		}
		if want := c.lockedValue[name]; want == "" || v != want {
			return fmt.Errorf("%s now sets %s = %s, but %s sets it for this run: neither overrides the other, so unset it (k8g console settings unset %s) or restart without the flag", c.path, name, v, by, name)
		}
	}
	return nil
}

// rebuild replaces the runtime after an AI setting changed; questions
// already running finish with the old one.
func (c *consoleAI) rebuild(a consolecfg.AI) string {
	rt, err := settingsRuntime(a, c.flags)
	c.mu.Lock()
	old := c.rt
	c.rt, c.rtErr = rt, err
	c.mu.Unlock()
	if old != nil {
		old.setup.close()
	}
	switch {
	case err != nil:
		return "; AI unavailable: " + err.Error()
	case rt == nil:
		return "; no AI model set"
	}
	return "; AI model " + rt.name + " ready"
}

// changeSetting sets (or unsets) one setting of the file at path,
// validated, saved atomically and audited with the old and new values.
func changeSetting(path string, s *consolecfg.Settings, name, value string, unset bool, via string) (string, error) {
	var old string
	var err error
	if unset {
		old, err = s.Unset(name)
	} else {
		old, err = s.Set(name, value)
	}
	if err != nil {
		return "", err
	}
	field, _ := consolecfg.Lookup(name)
	now := field.Get(s)
	if err := consolecfg.Save(path, *s); err != nil {
		return "", err
	}
	event := "set"
	if unset {
		event = "unset"
	}
	if err := consolecfg.Append(consolecfg.AuditPath(path), consolecfg.Entry{Actor: actor(), Event: event, Setting: name, Old: old, New: now, Via: via}); err != nil {
		return "", fmt.Errorf("saved, but not recorded in the audit log: %w", err)
	}
	if unset {
		return "unset " + name, nil
	}
	return "saved " + name + " = " + now, nil
}

// Display is the effective display settings: the file's, with --color.
func (c *consoleAI) Display() consolecfg.Display {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.settings.Display
	if v := c.lockedValue["display.color"]; v != "" {
		d.Color = v
	}
	return d
}

// connectionFlags are the model flags the connection test and the
// preview use: the command line's, or the settings'.
func (c *consoleAI) connectionFlags() (*modelFlags, error) {
	if c.fromFlags {
		return c.flags, nil
	}
	c.mu.Lock()
	a := c.settings.AI
	c.mu.Unlock()
	mf, err := settingsModelFlags(a, c.flags)
	if err == nil && mf == nil {
		err = errors.New("no AI model is set")
	}
	return mf, err
}

// TestAI sends the connectivity question of 'k8g models test'.
func (c *consoleAI) TestAI(ctx context.Context) (string, error) {
	mf, err := c.connectionFlags()
	if err != nil {
		return "", err
	}
	if !c.fromFlags {
		defer mf.setup.close()
	}
	text, failed, err := modelTest(quiet(ctx), mf, 15*time.Second, "--timeout")
	if err != nil {
		return "", err
	}
	if failed {
		return "", errors.New(strings.Join(strings.Fields(text), " "))
	}
	return strings.TrimSpace(text), nil
}

// PreviewAI prints, without sending, the request the default question
// about the coverage of the last snapshot would make to a hosted model,
// as with ai.allow-external on.
func (c *consoleAI) PreviewAI(ctx context.Context) (string, error) {
	c.mu.Lock()
	a, snap := c.settings.AI, c.last
	c.mu.Unlock()
	var mf *modelFlags
	if c.fromFlags {
		mf = &modelFlags{setup: egressFrom(c.flags), endpoint: c.flags.endpoint, model: c.flags.model, conn: c.flags.conn, cliFlags: c.flags.cliFlags, allowNonLoopback: c.flags.allowNonLoopback, allowedHosts: c.flags.allowedHosts, timeout: c.flags.timeout, circuitCooldown: time.Second, rateWindow: time.Minute, tokenWindow: time.Minute, timeWindow: time.Hour}
		if c.flags.setup.configFile != "" {
			return "", errors.New("preview a profiles file with 'k8g models egress-preview --model-config FILE'")
		}
	} else {
		a.AllowExternal = "on"
		var err error
		if mf, err = settingsModelFlags(a, c.flags); err != nil {
			return "", err
		}
		if mf == nil {
			return "", errors.New("set the AI provider and model first")
		}
	}
	mf.conn.allowExternal = true
	var out strings.Builder
	// A preview sends nothing, so it has nothing to audit; the policy and
	// the identifier choice of the command line still shape it.
	mf.setup.auditFile = ""
	mf.setup.dryRun, mf.setup.dryRunOut = true, &out
	rt, err := newAskRuntime(mf)
	if err != nil {
		return "", err
	}
	defer rt.setup.close()
	if !rt.external() {
		return "this model runs on this machine: nothing leaves it, nothing to preview", nil
	}
	if snap == nil {
		return "", errors.New("no snapshot yet")
	}
	q, _ := askq.Default(askq.KindCoverage)
	_, _ = rt.ask(quiet(ctx), q, askq.FromCoverage(snap.Report, snap.Notes), snap.Bundle, snap.Report)
	if out.Len() == 0 {
		return "", errors.New("nothing was built to preview")
	}
	// The console cleans each line it shows.
	return out.String(), nil
}

// ExportBackup writes a backup of what this console run knows: the
// console settings, the --config file and the model profiles file.
func (c *consoleAI) ExportBackup(ctx context.Context, path string) (string, error) {
	out, err := consolecfg.ExpandHome(path)
	if err != nil {
		return "", err
	}
	src := backupSources{console: c.path, cli: c.cliConfig}
	if c.flags.setup != nil {
		src.models = c.flags.setup.configFile
	}
	files, err := collectBackup(src, time.Now())
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", errors.New("nothing to back up yet: no console settings, --config or --model-config")
	}
	m, err := writeBackup(out, files, nil)
	if err != nil {
		return "", err
	}
	if err := auditBackup(filepath.Dir(c.path), "export", out, m.Entries); err != nil {
		return "", fmt.Errorf("backup written, but not recorded in the audit log: %w", err)
	}
	kinds := make([]string, 0, len(m.Entries))
	for _, e := range m.Entries {
		kinds = append(kinds, string(e.Kind))
	}
	return fmt.Sprintf("wrote %s (%s; mode 0600, no keys; keep it private). Learned packs, rules and the incidents database: k8g config export", out, strings.Join(kinds, ", ")), nil
}

// ImportConsole restores only the console settings from a backup. It
// refuses settings that this run's flags contradict, and asks before it
// replaces the current file, which it keeps as a .bak copy.
func (c *consoleAI) ImportConsole(path string, replace bool) (string, string, bool, error) {
	in, err := consolecfg.ExpandHome(path)
	if err != nil {
		return "", "", false, err
	}
	rest := "k8g config import " + shellQuote(in) + " --only cli,models,rules,learned,db --dry-run"
	_, files, err := readBackup(in, "")
	if err != nil {
		if strings.Contains(err.Error(), "encrypted") {
			err = fmt.Errorf("%w; restore it from the shell: k8g config import %s --key-file KEY --only console", err, shellQuote(in))
		}
		return "", "", false, err
	}
	now := time.Now()
	items, secrets, err := importPlan(files, []backup.Kind{backup.KindConsole}, defaultRestorePlaces(c.path), now)
	if err != nil {
		return "", "", false, err
	}
	if len(items) == 0 {
		return "", rest, false, errors.New("the backup holds no console settings")
	}
	it := items[0]
	next, err := consolecfg.Decode(it.Data)
	if err != nil {
		return "", "", false, err
	}
	for name, by := range c.locked {
		field, _ := consolecfg.Lookup(name)
		if v := field.Get(&next); v != "" && v != c.lockedValue[name] {
			return "", "", false, fmt.Errorf("the backup sets %s = %s, but %s sets it for this run: restart without it, or import from the shell", name, v, by)
		}
	}
	switch it.action {
	case "unchanged":
		return "the console settings already match the backup", rest, false, nil
	case "replace":
		if !replace {
			return fmt.Sprintf("the backup's console settings differ from %s (%s)", c.path, it.summary), rest, true, nil
		}
	}
	if err := applyPlan(items, now); err != nil {
		return "", "", false, err
	}
	it.Origin = toOrigin(it.target)
	if err := auditBackup(filepath.Dir(c.path), "import", in, []backup.Entry{it.Entry}); err != nil {
		return "", "", false, fmt.Errorf("restored, but not recorded in the audit log: %w", err)
	}
	c.mu.Lock()
	c.settings = next
	c.mu.Unlock()
	msg := "restored the console settings"
	if !c.fromFlags {
		msg += c.rebuild(next.AI)
	}
	if len(secrets) > 0 {
		msg += "; provide again: " + strings.Join(secrets, "; ")
	}
	return msg, rest, false, nil
}

// shellQuote quotes s for a POSIX shell when it needs it, for commands
// shown to be copied.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./~:@%+=,") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// maxHistoryLookups bounds the --db reads of one snapshot.
const maxHistoryLookups = 2000

// incidentHistory reads what db recorded about each incident: one lookup
// by ID through a read-only connection, so the console never creates,
// migrates or writes the file.
func incidentHistory(ctx context.Context, db string, incidents []domain.Incident) (map[string]console.IncidentSeen, error) {
	store, err := incidentstore.OpenReadOnly(db)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	out := make(map[string]console.IncidentSeen, len(incidents))
	for i, inc := range incidents {
		if i == maxHistoryLookups {
			break
		}
		r, err := store.Get(ctx, inc.ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[inc.ID] = console.IncidentSeen{FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Occurrences: r.Occurrences, Lifecycle: r.Lifecycle}
	}
	return out, nil
}
