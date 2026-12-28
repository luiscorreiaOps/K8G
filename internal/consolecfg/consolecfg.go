// Package consolecfg is the interactive console's own settings file: the
// AI model it asks and how it draws. Only 'k8g console' and 'k8g console
// settings' read or write it; every other command ignores it, so the
// console can never change what the CLI does.
//
// The file holds no secret: a model's key source is the name of an
// environment variable or the path of a private key file, never the key.
// It is written atomically with mode 0600, refused on load when it is a
// link, owned by another account or writable by group or others, and
// every change is appended to an audit log next to it.
package consolecfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	// The zone database is built in, so a time zone resolves on a
	// machine or container without one.
	_ "time/tzdata"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// APIVersion is the settings file format.
const APIVersion = "k8g.console/v1"

// maxFileBytes bounds the settings file.
const maxFileBytes = 16 << 10

// Settings is the console settings file.
type Settings struct {
	APIVersion string  `json:"apiVersion"`
	AI         AI      `json:"ai"`
	Display    Display `json:"display"`
}

// AI is the model the console asks. Empty fields are unset.
type AI struct {
	Provider      string `json:"provider,omitempty"`
	Endpoint      string `json:"endpoint,omitempty"`
	Model         string `json:"model,omitempty"`
	APIKeyEnv     string `json:"apiKeyEnv,omitempty"`
	APIKeyFile    string `json:"apiKeyFile,omitempty"`
	AllowExternal string `json:"allowExternal,omitempty"`
	Answers       string `json:"answers,omitempty"`
	// CLI is a terminal AI CLI preset name (never a path or an argv):
	// the person's own signed-in CLI, found by its fixed name on PATH.
	CLI string `json:"cli,omitempty"`
	// Language is the language of K8G's answers: en or pt-br.
	Language string `json:"language,omitempty"`
	// Tools is on (the model may run K8G's read-only AI tools while it
	// answers, every call bounded and logged) or off.
	Tools string `json:"tools,omitempty"`
	// StructuredOutput is on (the provider is asked for a JSON answer
	// matching the question's schema, which K8G validates itself) or off.
	StructuredOutput string `json:"structuredOutput,omitempty"`
	// DeepReview is on (one extra request after the tool rounds, asking
	// the model to check its answer against the tool results) or off.
	DeepReview string `json:"deepReview,omitempty"`
}

// RemovedIntro is the name of the removed intro setting.
const RemovedIntro = "display.intro"

// Display is how the console draws.
type Display struct {
	Color  string `json:"color,omitempty"`
	Glyphs string `json:"glyphs,omitempty"`
	// Intro is a removed setting: a file that still has it loads, the
	// value is ignored (the intro always plays where it can), and the
	// Settings screen says so.
	Intro          string `json:"intro,omitempty"`
	MessageSeconds int    `json:"messageSeconds,omitempty"`
	// Timezone is the zone the console shows times in: local (this
	// machine's, the default), UTC or an IANA name such as
	// America/Sao_Paulo (Brasília time).
	Timezone string `json:"timezone,omitempty"`
}

// Timezones are the zones the console offers; America/Sao_Paulo is
// Brasília time.
var Timezones = []string{"local", "UTC", "America/Sao_Paulo"}

// Location is the zone the console shows times in: this machine's when
// unset or local.
func (d Display) Location() *time.Location {
	switch d.Timezone {
	case "", "local":
		return time.Local
	}
	if loc, err := time.LoadLocation(d.Timezone); err == nil {
		return loc
	}
	return time.Local
}

// Reset returns every setting of s to its default and names the ones
// that were set, for the audit log.
func Reset(s Settings) (Settings, []string) {
	var was []string
	for _, f := range Fields {
		if f.get(&s) != "" {
			was = append(was, f.Name)
		}
	}
	return Default(), was
}

// Field is one setting: its name ("ai.model"), what it means, the values
// it takes (Options; empty for free text) and the console flag that also
// declares it, if any.
type Field struct {
	Name, Label, Help string
	Options           []string
	// Flag is the command-line flag that declares the same choice; a
	// value given there locks the setting for that run.
	Flag string
	// Default describes the value when unset.
	Default string
	get     func(*Settings) string
	set     func(*Settings, string)
}

// Providers are the model provider presets the console offers; "" is a
// model server on this machine.
var Providers = []string{"openai", "anthropic", "azure-openai", "bedrock", "gemini", "openrouter", "groq", "mistral", "openai-compatible"}

// CLIPresets are the terminal AI CLI presets the console offers (the
// shipped presets of internal/llm/local; a test keeps them equal). The
// Settings screen lists those whose program is on PATH.
var CLIPresets = []string{"claude-code", "codex"}

// Fields are every setting, in display order.
var Fields = []Field{
	{Name: "ai.provider", Label: "AI provider", Help: "a hosted provider preset, or unset for a model server on this machine", Options: Providers, Flag: "--model-provider", Default: "a model on this machine",
		get: func(s *Settings) string { return s.AI.Provider }, set: func(s *Settings, v string) { s.AI.Provider = v }},
	{Name: "ai.endpoint", Label: "AI endpoint", Help: "the model server URL; a loopback origin such as http://127.0.0.1:11434, or a provider base URL", Flag: "--model-endpoint", Default: "the provider's own",
		get: func(s *Settings) string { return s.AI.Endpoint }, set: func(s *Settings, v string) { s.AI.Endpoint = v }},
	{Name: "ai.model", Label: "AI model", Help: "the model name the endpoint or provider serves; optional for a terminal AI CLI", Flag: "--model", Default: "none: AI answers off (a terminal AI CLI uses its own default)",
		get: func(s *Settings) string { return s.AI.Model }, set: func(s *Settings, v string) { s.AI.Model = v }},
	{Name: "ai.key-env", Label: "API key: environment variable", Help: "the NAME of the variable that holds the key, never the key", Flag: "--model-api-key-env", Default: "none",
		get: func(s *Settings) string { return s.AI.APIKeyEnv }, set: func(s *Settings, v string) { s.AI.APIKeyEnv = v }},
	{Name: "ai.key-file", Label: "API key: private file", Help: "the path of a file (mode 0600, yours) that holds the key", Flag: "--model-api-key-file", Default: "none",
		get: func(s *Settings) string { return s.AI.APIKeyFile }, set: func(s *Settings, v string) { s.AI.APIKeyFile = v }},
	{Name: "ai.allow-external", Label: "Allow a hosted provider", Help: "on sends questions outside this machine, names pseudonymized", Options: []string{"on", "off"}, Flag: "--model-allow-external", Default: "off",
		get: func(s *Settings) string { return s.AI.AllowExternal }, set: func(s *Settings, v string) { s.AI.AllowExternal = v }},
	{Name: "ai.answers", Label: "AI answers", Help: "on-demand: a key asks; auto: opening a finding or investigation asks; off: nothing is sent", Options: []string{"on-demand", "auto", "off"}, Flag: "--ai-answers", Default: "on-demand with a model, off without",
		get: func(s *Settings) string { return s.AI.Answers }, set: func(s *Settings, v string) { s.AI.Answers = v }},
	{Name: "ai.language", Label: "Answer language", Help: "the language K8G answers questions in: en or pt-BR", Options: []string{"en", "pt-BR"}, Flag: "--language", Default: "none (the model's own, English in practice)",
		get: func(s *Settings) string { return s.AI.Language }, set: func(s *Settings, v string) { s.AI.Language = v }},
	{Name: "ai.tools", Label: "AI tools", Help: "on lets the model run K8G's read-only tools (select, correlate, findings, ...) while it answers; every call is bounded, logged and listed in the answer", Options: []string{"on", "off"}, Flag: "--ai-tools", Default: "on",
		get: func(s *Settings) string { return s.AI.Tools }, set: func(s *Settings, v string) { s.AI.Tools = v }},
	{Name: "display.color", Label: "Color", Help: "auto follows the terminal and NO_COLOR", Options: []string{"auto", "always", "never"}, Flag: "--color", Default: "auto",
		get: func(s *Settings) string { return s.Display.Color }, set: func(s *Settings, v string) { s.Display.Color = v }},
	{Name: "display.glyphs", Label: "Symbols", Help: "unicode, or ascii for terminals and fonts without them", Options: []string{"unicode", "ascii"}, Default: "detected from the terminal",
		get: func(s *Settings) string { return s.Display.Glyphs }, set: func(s *Settings, v string) { s.Display.Glyphs = v }},
	{Name: "display.message-seconds", Label: "Message time (seconds)", Help: "how long footer messages stay, 2 to 30; errors stay a little longer", Default: "5",
		get: func(s *Settings) string {
			if s.Display.MessageSeconds == 0 {
				return ""
			}
			return strconv.Itoa(s.Display.MessageSeconds)
		}, set: func(s *Settings, v string) { s.Display.MessageSeconds, _ = strconv.Atoi(v) }},
	{Name: "display.timezone", Label: "Time zone", Help: "the zone the console shows times in; America/Sao_Paulo is Brasília time", Options: Timezones, Default: "local: this machine's",
		get: func(s *Settings) string { return s.Display.Timezone }, set: func(s *Settings, v string) { s.Display.Timezone = v }},
	// Last, so the positions of the settings before it do not move.
	{Name: "ai.cli", Label: "Terminal AI CLI", Help: "answer through your own signed-in AI CLI (its subscription), run in a sandbox; needs ai.allow-external on", Options: CLIPresets, Flag: "--model-cli", Default: "none",
		get: func(s *Settings) string { return s.AI.CLI }, set: func(s *Settings, v string) { s.AI.CLI = v }},
	{Name: "ai.structured-output", Label: "AI structured output", Help: "on asks an OpenAI-compatible or Azure provider for a JSON answer matching the question's schema, when it answers without K8G's tools; K8G validates it against the same schema", Options: []string{"on", "off"}, Flag: "--model-structured-output", Default: "off",
		get: func(s *Settings) string { return s.AI.StructuredOutput }, set: func(s *Settings, v string) { s.AI.StructuredOutput = v }},
	{Name: "ai.deep-review", Label: "AI deep review", Help: "on spends one extra request, after the model ran K8G's tools, asking it to check its answer against their results", Options: []string{"on", "off"}, Flag: "--model-deep-review", Default: "off",
		get: func(s *Settings) string { return s.AI.DeepReview }, set: func(s *Settings, v string) { s.AI.DeepReview = v }},
}

// structuredProviders are the provider presets whose wire format defines
// structured output (OpenAI-compatible and Azure OpenAI). As on the
// command line, it needs a named provider: a model server on this machine
// names its format with ai.provider openai-compatible.
var structuredProviders = map[string]bool{"openai": true, "azure-openai": true, "gemini": true, "openrouter": true, "groq": true, "mistral": true, "openai-compatible": true}

// Lookup returns the field named name, in any case.
func Lookup(name string) (Field, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == RemovedIntro {
		return Field{}, fmt.Errorf("%s was removed: the intro always plays where it can (a terminal, not --plain, large enough); a settings file that still has it loads and ignores it", RemovedIntro)
	}
	for _, f := range Fields {
		if f.Name == name {
			return f, nil
		}
	}
	var names []string
	for _, f := range Fields {
		names = append(names, f.Name)
	}
	return Field{}, fmt.Errorf("unknown setting %q; settings: %s", name, strings.Join(names, ", "))
}

// Get is the field's value in s, "" when unset.
func (f Field) Get(s *Settings) string { return f.get(s) }

var (
	envName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	modelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,255}$`)
)

// Normalize validates value for f and returns it as stored: options
// lower-cased, a key file's ~ expanded to an absolute path.
func (f Field) Normalize(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("%s: empty value; use unset to clear it", f.Name)
	}
	if len(f.Options) > 0 {
		// Options match case-insensitively and are kept as spelled here
		// (pt-BR).
		for _, o := range f.Options {
			if strings.EqualFold(o, value) {
				return o, nil
			}
		}
		return "", fmt.Errorf("%s must be one of %s", f.Name, strings.Join(f.Options, ", "))
	}
	switch f.Name {
	case "ai.endpoint":
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(value) > 512 {
			return "", errors.New("ai.endpoint must be an http or https URL without credentials, query or fragment")
		}
		return value, nil
	case "ai.model":
		if !modelName.MatchString(value) {
			return "", errors.New("ai.model must be a model name (letters, digits and . _ : / @ + -, at most 256)")
		}
		return value, nil
	case "ai.key-env":
		if !envName.MatchString(value) || looksLikeKey(value) {
			return "", errors.New("ai.key-env must be the NAME of an environment variable (letters, digits and _), never the key itself")
		}
		return value, nil
	case "ai.key-file":
		path, err := ExpandHome(value)
		if err != nil {
			return "", err
		}
		if err := CheckKeyFile(path); err != nil {
			return "", fmt.Errorf("ai.key-file: %w", err)
		}
		return path, nil
	case "display.message-seconds":
		n, err := strconv.Atoi(value)
		if err != nil || n < 2 || n > 30 {
			return "", errors.New("display.message-seconds must be a whole number from 2 to 30")
		}
		return strconv.Itoa(n), nil
	}
	return "", fmt.Errorf("%s cannot be set", f.Name)
}

// looksLikeKey reports whether a would-be variable name is a key
// itself: text the secret scanner recognizes (ghp_..., AKIA..., AIza...),
// or a long run that mixes lower case, upper case and digits the way
// generated keys do and variable names (API_KEY, GEMINI_API_KEY) do not.
func looksLikeKey(v string) bool {
	if evidence.RedactLine(v) != v || evidence.RedactLine("key="+v) != "key="+v {
		return true
	}
	if len(v) < 20 {
		return false
	}
	var lower, upper, digit int
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z':
			lower++
		case r >= 'A' && r <= 'Z':
			upper++
		case r >= '0' && r <= '9':
			digit++
		}
	}
	return lower > 0 && upper > 0 && digit >= 4
}

// ExpandHome expands a leading ~ to the home directory and makes path
// absolute. Nothing else is interpreted: no variables, no globs.
func ExpandHome(path string) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	return filepath.Abs(path)
}

// CheckKeyFile accepts a key file only when it is a regular file (not a
// link) of the current user, readable by its owner alone. It reads
// nothing: the key is read only when a question is sent.
func CheckKeyFile(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("the key file must be a regular file, not a link")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return errors.New("the key file must not be readable by group or others (chmod 600)")
	}
	return ownedByUser(st, "the key file")
}

// Set validates value and stores it, returning the old value.
func (s *Settings) Set(name, value string) (string, error) {
	f, err := Lookup(name)
	if err != nil {
		return "", err
	}
	v, err := f.Normalize(value)
	if err != nil {
		return "", err
	}
	old := f.get(s)
	f.set(s, v)
	return old, s.Validate()
}

// Unset clears a setting, returning the old value.
func (s *Settings) Unset(name string) (string, error) {
	f, err := Lookup(name)
	if err != nil {
		return "", err
	}
	old := f.get(s)
	f.set(s, "")
	if f.Name == "display.message-seconds" {
		s.Display.MessageSeconds = 0
	}
	return old, nil
}

// Validate checks every field, naming the first invalid one.
func (s *Settings) Validate() error {
	if s.APIVersion != APIVersion {
		return fmt.Errorf("apiVersion must be %s", APIVersion)
	}
	for _, f := range Fields {
		v := f.get(s)
		if v == "" {
			continue
		}
		if f.Name == "ai.key-file" {
			// Checked again when it is used; a key file may be created
			// after the settings.
			if !filepath.IsAbs(v) {
				return errors.New("ai.key-file must be an absolute path")
			}
			continue
		}
		if _, err := f.Normalize(v); err != nil {
			return err
		}
	}
	if s.AI.APIKeyEnv != "" && s.AI.APIKeyFile != "" {
		return errors.New("ai.key-env and ai.key-file are two key sources: set only one")
	}
	if s.AI.CLI != "" && (s.AI.Provider != "" || s.AI.Endpoint != "" || s.AI.APIKeyEnv != "" || s.AI.APIKeyFile != "") {
		return errors.New("ai.cli runs your terminal AI CLI, which uses its own sign-in: unset ai.provider, ai.endpoint, ai.key-env and ai.key-file, or unset ai.cli")
	}
	// Both talk to a model server or hosted provider: a terminal AI CLI
	// runs its own loop, so neither would apply and must not look set.
	if s.AI.CLI != "" && (s.AI.StructuredOutput == "on" || s.AI.DeepReview == "on") {
		return errors.New("ai.structured-output and ai.deep-review apply to a model server or hosted provider, not to a terminal AI CLI: turn them off or unset ai.cli")
	}
	if s.AI.StructuredOutput == "on" && s.AI.CLI == "" && !structuredProviders[s.AI.Provider] {
		if s.AI.Provider == "" {
			return errors.New("ai.structured-output needs ai.provider, an OpenAI-compatible one or azure-openai (openai-compatible for a model server on this machine): set it, or turn ai.structured-output off")
		}
		return fmt.Errorf("ai.structured-output is only defined by OpenAI-compatible and Azure OpenAI providers, not %s: turn it off or change ai.provider", s.AI.Provider)
	}
	return nil
}

// Default returns empty settings of the current version.
func Default() Settings { return Settings{APIVersion: APIVersion} }

// DefaultPath is <user config dir>/k8g/console.json.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "k8g", "console.json"), nil
}

// AuditPath is the audit log next to the settings file at path.
func AuditPath(path string) string {
	return filepath.Join(filepath.Dir(path), "console-audit.log")
}

// Load reads the settings at path; a missing file is the defaults with
// exists false. It refuses a link, a file another account owns, a file
// group or others can write, an oversize file, duplicate or unknown
// fields and invalid values, and says why.
func Load(path string) (Settings, bool, error) {
	s := Default()
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, false, nil
	}
	if err != nil {
		return s, false, err
	}
	raw, err := readTrusted(path, st)
	if err != nil {
		return s, true, err
	}
	s, err = Decode(raw)
	return s, true, err
}

// Decode parses and validates settings file content.
func Decode(raw []byte) (Settings, error) {
	s := Settings{}
	if len(raw) > maxFileBytes {
		return Default(), fmt.Errorf("console settings exceed %d KiB", maxFileBytes>>10)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Default(), fmt.Errorf("invalid console settings: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return Default(), errors.New("invalid console settings: more than one JSON value, or text after it")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return Default(), fmt.Errorf("invalid console settings: %w", err)
	}
	if err := s.Validate(); err != nil {
		return Default(), fmt.Errorf("invalid console settings: %w", err)
	}
	// Options are kept as spelled in Fields (pt-BR), whatever case the
	// file has, so a file and a flag naming the same value agree.
	for _, f := range Fields {
		if v := f.get(&s); v != "" && len(f.Options) > 0 {
			if n, err := f.Normalize(v); err == nil {
				f.set(&s, n)
			}
		}
	}
	return s, nil
}

func readTrusted(path string, st os.FileInfo) ([]byte, error) {
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("console settings file is a symbolic link; K8G reads only a regular file")
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("console settings file must be a regular file")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("console settings file is writable by group or others; run chmod 600 on it")
	}
	if err := ownedByUser(st, "console settings file"); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("console settings file changed while it was being opened")
	}
	return io.ReadAll(io.LimitReader(f, maxFileBytes+1))
}

// Encode is the file content of s.
func Encode(s Settings) ([]byte, error) {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Save writes s to path atomically (a private temporary file renamed over
// it), mode 0600, creating the directory with mode 0700.
func Save(path string, s Settings) error {
	// The removed intro setting is dropped on the first save.
	s.Display.Intro = ""
	if err := s.Validate(); err != nil {
		return err
	}
	raw, err := Encode(s)
	if err != nil {
		return err
	}
	return WriteAtomic(path, raw)
}

// WriteAtomic writes raw to path through a temporary file in the same
// directory, mode 0600, then renames it; a link at path is refused.
func WriteAtomic(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symbolic link; refusing to replace it", path)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}
