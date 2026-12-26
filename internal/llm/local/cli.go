package local

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/aisandbox"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// CLIPreset is a terminal AI command-line tool K8G knows how to run in
// one-shot mode with its tools disabled or contained: the person's own
// installed and signed-in CLI, run as them. K8G never reads the CLI's
// credential files and never calls an API with them; it only runs the
// CLI, inside the operating system sandbox (internal/aisandbox).
type CLIPreset struct {
	// Name is the preset's name in flags, --config and the console.
	Name string
	// Binary is the command looked up on PATH.
	Binary string
	// Title names the product in messages.
	Title string
	// Host is the service the CLI normally sends to, declared for the
	// egress policy and audit; the CLI's own configuration decides the
	// real destination.
	Host string
	// NoTools is true when the CLI's flags remove every tool (it can only
	// answer): only such a preset may run with the sandbox declared off.
	NoTools bool
	// ConfigPaths are the CLI's own sign-in and configuration paths,
	// relative to the home directory: the only home entries the sandbox
	// mounts, read-write so a sign-in can refresh.
	ConfigPaths []string
	// SignIn says how to sign in, for the not-signed-in error.
	SignIn string
	format cliFormat
}

type cliFormat int

const (
	formatClaudeJSON cliFormat = iota
	formatLastMessageFile
	formatText
)

// cliPresets are the shipped presets. Each flag was checked against the
// CLI's own --help on a workstation (docs/ai/providers.md lists them);
// a CLI whose tool-disabling options cannot be verified is not a preset.
var cliPresets = []CLIPreset{
	{Name: "claude-code", Binary: "claude", Title: "Claude Code", Host: "api.anthropic.com", NoTools: true,
		ConfigPaths: []string{".claude", ".claude.json"}, SignIn: "run `claude` once in a terminal and sign in, then try again", format: formatClaudeJSON},
	{Name: "codex", Binary: "codex", Title: "Codex CLI", Host: "chatgpt.com",
		ConfigPaths: []string{".codex"}, SignIn: "run `codex login` in a terminal, then try again", format: formatLastMessageFile},
}

// CLIPresets returns the shipped presets.
func CLIPresets() []CLIPreset { return append([]CLIPreset(nil), cliPresets...) }

// CLIPresetNames lists the preset names.
func CLIPresetNames() []string {
	out := make([]string, len(cliPresets))
	for i, p := range cliPresets {
		out[i] = p.Name
	}
	return out
}

// LookupCLIPreset finds a preset by name.
func LookupCLIPreset(name string) (CLIPreset, bool) {
	for _, p := range cliPresets {
		if p.Name == name {
			return p, true
		}
	}
	return CLIPreset{}, false
}

// AvailableCLIPresets are the presets whose binary is on PATH, for the
// console's Settings choices.
func AvailableCLIPresets() []string {
	var out []string
	for _, p := range cliPresets {
		if _, err := exec.LookPath(p.Binary); err == nil {
			out = append(out, p.Name)
		}
	}
	return out
}

// CLIModelPlaceholder is the only placeholder of a custom argv: an element
// equal to it becomes the model name, or is dropped without one.
const CLIModelPlaceholder = "{model}"

// CLICustom is a terminal AI CLI declared in --config as an argv array
// (never a shell string). The prompt always goes on stdin and its whole
// stdout is the answer. It is always treated as able to use tools, so it
// runs only inside the sandbox.
type CLICustom struct {
	Name string
	Argv []string
	// Host is the service it sends to, for the egress policy and audit.
	Host string
	// ConfigPaths are its sign-in paths, relative to the home directory.
	ConfigPaths []string
	// ReadOnlyPaths are extra absolute install paths it needs.
	ReadOnlyPaths []string
}

var (
	cliNamePattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	cliModelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+\[\]-]{0,127}$`)
	cliHostPattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// CheckHomePath validates a sign-in path relative to the home directory
// by its shape (aisandbox.CheckSignInPath): one dot-entry at the top of the
// home, .config/NAME or .local/share/NAME, never credentials, K8G's state,
// a shared directory or a file another program runs at start-up.
func CheckHomePath(rel string) error { return aisandbox.CheckSignInPath(rel) }

// readOnlyPath checks a declared extra read-only path of the custom CLI
// whose program is bin and returns it with symbolic links resolved: the
// resolved path must pass aisandbox.CheckReadOnlyPath, and one in the home
// directory must be the CLI's own install tree (hold its program).
func readOnlyPath(home, p, bin string) (string, error) {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return "", errors.New("readOnlyPaths must be absolute and clean")
	}
	real := p
	if r, err := filepath.EvalSymlinks(p); err == nil {
		real = r
	}
	if err := aisandbox.CheckReadOnlyPath(home, real); err != nil {
		return "", err
	}
	if rh, err := filepath.EvalSymlinks(home); err == nil {
		if rel, err := filepath.Rel(rh, real); err == nil && !strings.HasPrefix(rel, "..") {
			if rb, err := filepath.EvalSymlinks(bin); err != nil || !strings.HasPrefix(rb, real+"/") {
				return "", fmt.Errorf("readOnlyPaths entry %s is in the home directory but does not hold the CLI's program %s: only its own install tree may be named there", p, bin)
			}
		}
	}
	return real, nil
}

// Validate checks a custom CLI declaration.
func (c CLICustom) Validate() error {
	if !cliNamePattern.MatchString(c.Name) {
		return fmt.Errorf("custom CLI name %q must be lower-case letters, digits and -", c.Name)
	}
	if _, ok := LookupCLIPreset(c.Name); ok {
		return fmt.Errorf("custom CLI name %q is a preset's name", c.Name)
	}
	if len(c.Argv) < 1 || len(c.Argv) > 32 {
		return fmt.Errorf("custom CLI %s: argv needs 1 to 32 elements", c.Name)
	}
	if !filepath.IsAbs(c.Argv[0]) || filepath.Clean(c.Argv[0]) != c.Argv[0] || strings.ContainsAny(c.Argv[0], " \t'\"`$;|&<>*?") {
		return fmt.Errorf("custom CLI %s: argv[0] must be the program's absolute path (an argv array, never a shell command line)", c.Name)
	}
	models := 0
	for _, a := range c.Argv {
		if len(a) > 1024 || strings.ContainsAny(a, "\x00\n\r") {
			return fmt.Errorf("custom CLI %s: argv elements must be single lines of at most 1024 bytes", c.Name)
		}
		if a == CLIModelPlaceholder {
			models++
		} else if strings.Contains(a, "{") && strings.Contains(a, "}") && strings.Contains(a, "model") {
			return fmt.Errorf("custom CLI %s: %s must be a whole argv element", c.Name, CLIModelPlaceholder)
		}
	}
	if models > 1 {
		return fmt.Errorf("custom CLI %s: %s may appear once", c.Name, CLIModelPlaceholder)
	}
	if !cliHostPattern.MatchString(c.Host) {
		return fmt.Errorf("custom CLI %s: host must name the service it sends to (a DNS name)", c.Name)
	}
	if len(c.ConfigPaths) > 8 || len(c.ReadOnlyPaths) > 8 {
		return fmt.Errorf("custom CLI %s: at most 8 configPaths and 8 readOnlyPaths", c.Name)
	}
	home, _ := os.UserHomeDir()
	for _, p := range c.ConfigPaths {
		if err := CheckHomePath(p); err != nil {
			return fmt.Errorf("custom CLI %s: %w", c.Name, err)
		}
		if home != "" {
			if _, err := aisandbox.SignInPath(home, p); err != nil {
				return fmt.Errorf("custom CLI %s: %w", c.Name, err)
			}
		}
	}
	for _, p := range c.ReadOnlyPaths {
		if home == "" {
			return fmt.Errorf("custom CLI %s: readOnlyPaths need a known home directory", c.Name)
		}
		if _, err := readOnlyPath(home, p, c.Argv[0]); err != nil {
			return fmt.Errorf("custom CLI %s: %w", c.Name, err)
		}
	}
	return nil
}

// CLI defaults: a CLI starts a runtime and signs in before it answers, so
// its per-request timeout is longer than an HTTP model's, and at most
// CLIMaxParallel copies of one CLI run at once.
const (
	CLIDefaultTimeout = 90 * time.Second
	CLIMaxParallel    = 2
	maxCLIOutputBytes = 256 << 10
	maxCLIStderrBytes = 4 << 10
	maxCLIAnswerBytes = 32 << 10
)

// CLIAdvisor answers K8G's fixed questions through a terminal AI CLI. It
// is always a hosted provider: it needs consent (AllowExternal) and an
// EgressGuard, so pseudonymization, DLP, the egress policy, byte limits,
// dry run and audit apply exactly as to an HTTP provider.
type CLIAdvisor struct {
	// Preset names a CLIPreset; Custom, when set, replaces it.
	Preset string
	Custom *CLICustom
	// Path is an optional absolute path of the preset's binary; empty
	// finds Binary on PATH.
	Path           string
	Model          string
	Timeout        time.Duration
	TimeoutSetting string
	Sandbox        aisandbox.Mode
	AllowExternal  bool
	Guard          *EgressGuard
	// Actor names who asks, for the log.
	Actor string
}

// cliTarget is a resolved CLIAdvisor.
type cliTarget struct {
	name, title, host, signIn string
	noTools                   bool
	format                    cliFormat
	binary                    string
	argv                      []string // custom template
	configPaths, readOnly     []string
	mode                      aisandbox.Mode
}

// Label is the provider name in logs, the egress audit and the policy.
func (a CLIAdvisor) Label() string {
	if a.Custom != nil {
		return a.Custom.Name
	}
	return a.Preset
}

// CacheScope identifies the CLI and model for response caches.
func (a CLIAdvisor) CacheScope() string { return "cli\x00" + a.Label() + "\x00" + a.Model }

// errCLIConsent refuses a CLI without consent.
func errCLIConsent(name, host string) error {
	return fmt.Errorf("terminal AI CLI %s sends prompts to its own service (%s), outside this machine and cluster: pass --model-allow-external (allowExternal: true in --config, ai.allow-external on in the console) to consent", name, host)
}

// Validate checks the configuration and that the CLI can run here, without
// running it.
func (a CLIAdvisor) Validate() error {
	_, err := a.resolve()
	return err
}

func (a CLIAdvisor) resolve() (cliTarget, error) {
	var t cliTarget
	if a.Custom != nil {
		if a.Preset != "" || a.Path != "" {
			return t, errors.New("a custom terminal AI CLI takes no preset or path")
		}
		if err := a.Custom.Validate(); err != nil {
			return t, err
		}
		t = cliTarget{name: a.Custom.Name, title: a.Custom.Name, host: a.Custom.Host, format: formatText, argv: a.Custom.Argv,
			configPaths: a.Custom.ConfigPaths, readOnly: append([]string(nil), a.Custom.ReadOnlyPaths...), signIn: "sign in to the CLI in a terminal, then try again"}
	} else {
		p, ok := LookupCLIPreset(a.Preset)
		if !ok {
			return t, fmt.Errorf("unknown terminal AI CLI %q (one of %s)", a.Preset, strings.Join(CLIPresetNames(), ", "))
		}
		t = cliTarget{name: p.Name, title: p.Title, host: p.Host, noTools: p.NoTools, format: p.format, configPaths: p.ConfigPaths, signIn: p.SignIn}
	}
	if a.Model != "" && !cliModelPattern.MatchString(a.Model) {
		return t, errors.New("invalid model name for a terminal AI CLI: letters, digits and . _ : / @ + [ ] -, not starting with -")
	}
	if !a.AllowExternal {
		return t, errCLIConsent(t.name, t.host)
	}
	if a.Guard == nil {
		return t, errGuardRequired
	}
	if aisandbox.InCluster() {
		return t, aisandbox.ErrInCluster
	}
	mode, err := aisandbox.Resolve(a.Sandbox)
	if err != nil {
		return t, err
	}
	if mode == aisandbox.ModeOff && !t.noTools {
		return t, fmt.Errorf("terminal AI CLI %s can use tools (read files, run commands), so it runs only inside the operating system sandbox; the sandbox is declared off", t.name)
	}
	t.mode = mode
	bin, err := a.binary(t)
	if err != nil {
		return t, err
	}
	t.binary = bin
	if mode != aisandbox.ModeOff {
		home, err := os.UserHomeDir()
		if err != nil {
			return t, errors.New("terminal AI CLI: the home directory is unknown")
		}
		if _, err := aisandbox.ResolveSignIn(home, t.configPaths); err != nil {
			return t, fmt.Errorf("terminal AI CLI %s: %w", t.name, err)
		}
		for i, p := range t.readOnly {
			if t.readOnly[i], err = readOnlyPath(home, p, t.binary); err != nil {
				return t, fmt.Errorf("terminal AI CLI %s: %w", t.name, err)
			}
		}
		if _, _, err := aisandbox.InstallRoots(home, t.binary, lookOnPath); err != nil {
			return t, fmt.Errorf("terminal AI CLI %s: %w", t.name, err)
		}
	}
	return t, nil
}

// binary finds and checks the CLI executable: a regular, executable file
// that group and others cannot write, symlinks resolved.
func (a CLIAdvisor) binary(t cliTarget) (string, error) {
	path := a.Path
	switch {
	case a.Custom != nil:
		path = t.argv[0]
	case path != "" && t.mode == aisandbox.ModeOff:
		return "", fmt.Errorf("with the sandbox declared off, terminal AI CLI %s runs only the %s program found on PATH: drop --model-cli-path (path of ai.cli.clis in --config), or run it in the sandbox", t.name, t.title)
	case path != "":
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return "", errors.New("the terminal AI CLI path must be absolute and clean")
		}
	default:
		p, _ := LookupCLIPreset(a.Preset)
		found, err := exec.LookPath(p.Binary)
		if err != nil {
			return "", fmt.Errorf("terminal AI CLI %s: the %s command is not on PATH; install %s and %s (or name it with --model-cli-path)", t.name, p.Binary, t.title, t.signIn)
		}
		path = found
	}
	real, err := filepath.EvalSymlinks(path)
	if err == nil {
		real, err = filepath.Abs(real)
	}
	if err != nil {
		return "", fmt.Errorf("terminal AI CLI %s: %s does not exist", t.name, path)
	}
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("terminal AI CLI %s: %s is not an executable file", t.name, path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("terminal AI CLI %s: %s is writable by group or others; fix its permissions", t.name, path)
	}
	// Unsandboxed, only Claude Code as its own installers put it may run
	// under the preset's name: when in doubt, refuse.
	if t.mode == aisandbox.ModeOff && !aisandbox.LooksLikeClaudeInstall(real) {
		return "", fmt.Errorf("with the sandbox declared off, terminal AI CLI %s runs only %s as its own installer puts it (npm @anthropic-ai/claude-code or the native installer); %s is not, so run it in the sandbox", t.name, t.title, real)
	}
	return real, nil
}

// cliSemaphores bound the copies of one CLI running at once, across every
// CLIAdvisor of the process (the console rebuilds them).
var cliSemaphores sync.Map

func cliSemaphore(name string) chan struct{} {
	s, _ := cliSemaphores.LoadOrStore(name, make(chan struct{}, CLIMaxParallel))
	return s.(chan struct{})
}

// Choose implements Chooser, as Advisor.Choose.
func (a CLIAdvisor) Choose(ctx context.Context, prompt string, labels []string) (string, error) {
	if !validLabels(labels) {
		return "", errors.New("choose requires 2 to 4 distinct candidate labels from A to D in ascending order")
	}
	if len(prompt) > maxChoosePromptBytes {
		return "", fmt.Errorf("choose prompt is %d bytes, above the %d-byte limit", len(prompt), maxChoosePromptBytes)
	}
	content, err := a.call(ctx, "choose", knowledge.ChooseSystemPrompt(labels), prompt)
	if err != nil {
		return "", err
	}
	return Parse(StripReasoning(content), labels)
}

// Explain implements Explainer, as Advisor.Explain: sanitized and grounded.
func (a CLIAdvisor) Explain(ctx context.Context, prompt string) (string, error) {
	if len(prompt) > maxExplainPromptChars {
		return "", fmt.Errorf("explain prompt is %d bytes, above the %d-byte limit", len(prompt), maxExplainPromptChars)
	}
	system := knowledge.ExplainSystemPrompt()
	content, err := a.call(ctx, "explain", system, prompt)
	if err != nil {
		return "", err
	}
	note, reason := GroundExplanation(SanitizeExplanation(content), system+"\n"+prompt)
	if reason != "" {
		logx.From(ctx).Named("advisor").WarnEvery("explain-grounding:"+reason, "model note dropped by the grounding check (%s); reported without a note", reason)
	}
	return note, nil
}

// Answer implements Answerer, as Advisor.Answer: the answer comes back
// with pseudonyms restored and is validated by the caller.
func (a CLIAdvisor) Answer(ctx context.Context, task, system, prompt string, _ int) (string, error) {
	if len(prompt) > MaxAnswerPromptBytes {
		return "", fmt.Errorf("%s prompt is %d bytes, above the %d-byte limit", task, len(prompt), MaxAnswerPromptBytes)
	}
	return a.call(ctx, task, system, prompt)
}

// call runs the CLI once for task and returns its answer with reasoning
// stripped and pseudonyms restored.
func (a CLIAdvisor) call(ctx context.Context, task, system, prompt string) (string, error) {
	t, err := a.resolve()
	if err != nil {
		return "", err
	}
	if err := a.Guard.admit(t.name, t.host, task, true); err != nil {
		return "", a.Guard.logged(err)
	}
	out, err := a.Guard.prepare(task, []string{prompt})
	if err != nil {
		return "", a.Guard.logged(err)
	}
	sem := cliSemaphore(t.name)
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return "", fmt.Errorf("model request canceled: %w", ctx.Err())
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = CLIDefaultTimeout
	}
	timeout = clampTimeout(ctx, timeout, a.TimeoutSetting)
	ctx, cancel := withRequestTimeout(ctx, timeout)
	defer cancel()
	content, err := a.run(ctx, t, task, system, out, timeout)
	if err != nil {
		return "", err
	}
	content = StripReasoning(content)
	if a.Guard.Mapper != nil {
		content = a.Guard.Mapper.Restore(content)
	}
	return content, nil
}

// argv builds the CLI arguments and stdin. The data (the user prompt)
// always goes on stdin, never in argv, which other local users can read.
func (t cliTarget) build(system, model, prompt, outFile string) ([]string, string) {
	switch t.format {
	case formatClaudeJSON:
		// -p one-shot; JSON result; --tools "" removes every built-in
		// tool; no MCP server but --mcp-config's (none); no user, project
		// or local settings; nothing saved; no skills or commands; no
		// browser integration; K8G's system prompt instead of the
		// coding-agent one.
		args := []string{"-p", "--output-format", "json", "--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence", "--disable-slash-commands", "--no-chrome", "--system-prompt", system}
		if model != "" {
			args = append(args, "--model", model)
		}
		return args, prompt
	case formatLastMessageFile:
		// Never ask for approval; shell commands in its read-only
		// sandbox; no git repository needed; nothing saved; no
		// config.toml (so no MCP servers, profiles or hooks) and no
		// execpolicy rules; the last message to a file; prompt on stdin.
		args := []string{"-a", "never", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules", "--color", "never", "-o", outFile}
		if model != "" {
			args = append(args, "-m", model)
		}
		return append(args, "-"), system + "\n\n" + prompt
	}
	args := make([]string, 0, len(t.argv))
	for _, el := range t.argv[1:] {
		if el == CLIModelPlaceholder {
			if model != "" {
				args = append(args, model)
			}
			continue
		}
		args = append(args, el)
	}
	return args, system + "\n\n" + prompt
}

// cappedBuffer keeps at most max bytes and records that more came.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.over = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.over = true
	}
	return len(p), nil
}

var envValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,64}$`)

// cliEnv is the CLI's whole environment: nothing of k8g's own (cluster
// credentials, KUBECONFIG, cloud or API keys, K8G_*) is passed.
func cliEnv(home, work string, pathDirs []string) []string {
	path := strings.Join(append(append([]string(nil), pathDirs...), "/usr/local/bin", "/usr/bin", "/bin"), ":")
	lang := os.Getenv("LANG")
	if !envValuePattern.MatchString(lang) {
		lang = "C.UTF-8"
	}
	env := []string{"PATH=" + path, "HOME=" + home, "LANG=" + lang, "TERM=dumb", "NO_COLOR=1", "TMPDIR=" + work}
	for _, k := range []string{"USER", "LOGNAME"} {
		if v := os.Getenv(k); envValuePattern.MatchString(v) {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func lookOnPath(name string) string {
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

// run executes the CLI in a fresh temporary directory, inside the
// sandbox, with the guard's preview and audit around it.
func (a CLIAdvisor) run(ctx context.Context, t cliTarget, task, system string, out outbound, timeout time.Duration) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) || home == "/" {
		return "", errors.New("terminal AI CLI: the home directory is unknown")
	}
	work, err := os.MkdirTemp("", "k8g-ai-cli-")
	if err != nil {
		return "", fmt.Errorf("terminal AI CLI: cannot create its work directory: %w", err)
	}
	defer os.RemoveAll(work)
	if work, err = filepath.EvalSymlinks(work); err != nil {
		return "", errors.New("terminal AI CLI: cannot resolve its work directory")
	}
	if err := os.Chmod(work, 0o700); err != nil { // #nosec G302 -- a directory needs x; owner only
		return "", err
	}
	outFile := filepath.Join(work, "answer.txt")
	args, stdin := t.build(system, a.Model, out.texts[0], outFile)

	model := a.Model
	if model == "" {
		model = "(CLI default)"
	}
	shown := make([]string, len(args))
	for i, s := range args {
		if s == system && system != "" {
			s = fmt.Sprintf("<K8G system prompt, %d bytes, in the body below>", len(system))
		}
		shown[i] = fmt.Sprintf("%q", s)
	}
	body, err := json.Marshal(map[string]string{"system": system, "stdin": stdin})
	if err != nil {
		return "", errors.New("invalid model request")
	}
	rec := egressRecord{provider: t.name, host: t.host, model: model, task: task, out: out, exec: true,
		req: wireRequest{url: t.binary + " " + strings.Join(shown, " ") + " (sandbox " + string(t.mode) + ")", body: body}}
	if err := a.Guard.beforeSend(rec); err != nil {
		return "", a.Guard.logged(err)
	}

	var rw []string
	cliHome := home
	if t.mode == aisandbox.ModeLandlock {
		// Landlock cannot hide the real home, only refuse it: the CLI gets
		// a writable home of its own whose sign-in entries link to the
		// resolved real ones, as bubblewrap's tmpfs home holds only those.
		if cliHome, err = landlockHome(home, t.configPaths); err != nil {
			a.Guard.afterSend(rec, 1, -1, err)
			return "", err
		}
		defer os.RemoveAll(cliHome)
		rw = append(rw, cliHome)
	}
	ro, pathDirs, err := aisandbox.InstallRoots(home, t.binary, lookOnPath)
	if err != nil {
		a.Guard.afterSend(rec, 1, -1, err)
		return "", fmt.Errorf("terminal AI CLI %s: %w", t.name, err)
	}
	ro = append(ro, t.readOnly...)
	cmd, mode, err := aisandbox.Command(ctx, aisandbox.Spec{Mode: t.mode, Binary: t.binary, Args: args, Env: cliEnv(cliHome, work, pathDirs),
		Home: home, WorkDir: work, ReadOnly: ro, SignIn: t.configPaths, ReadWrite: rw, NetPorts: []uint16{443}})
	if err != nil {
		a.Guard.afterSend(rec, 1, -1, err)
		return "", err
	}
	stdout := &cappedBuffer{max: maxCLIOutputBytes}
	stderr := &cappedBuffer{max: maxCLIStderrBytes}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), stdout, stderr
	start := time.Now()
	runErr := cmd.Run()
	_ = aisandbox.KillGroup(cmd)
	elapsed := time.Since(start)
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	answer, err := a.result(ctx, t, runErr, code, stdout, stderr, outFile, timeout)
	a.Guard.afterSend(rec, 1, code, err)
	log := logx.From(ctx).Named("advisor")
	outcome := "answered"
	if err != nil {
		outcome = "failed"
	}
	log.Infof("terminal AI CLI %s %s %s for %s (sandbox %s): exit %d in %s", t.name, outcome, task, a.actor(), mode, code, elapsed.Round(time.Millisecond))
	if sink, ok := telemetry.GenAIUsageSink(ctx); ok {
		sink.RequestModel = a.Model
		sink.ProviderName = "cli." + t.name
		sink.Reported = true
	}
	return answer, err
}

// landlockHome creates the CLI's home for a Landlock run: an empty private
// directory with a link to each sign-in path that exists, to its resolved
// real path (aisandbox.ResolveSignIn), which is all Landlock allows.
func landlockHome(home string, configPaths []string) (string, error) {
	mounts, err := aisandbox.ResolveSignIn(home, configPaths)
	if err != nil {
		return "", fmt.Errorf("terminal AI CLI: %w", err)
	}
	dir, err := os.MkdirTemp("", "k8g-ai-cli-home-")
	if err != nil {
		return "", fmt.Errorf("terminal AI CLI: cannot create its home: %w", err)
	}
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return "", err
	}
	for _, m := range mounts {
		real := m.Source
		link := filepath.Join(dir, m.Rel)
		if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return "", err
		}
		if err := os.Symlink(real, link); err != nil {
			_ = os.RemoveAll(dir)
			return "", err
		}
	}
	return dir, os.Chmod(dir, 0o700) // #nosec G302 -- a directory needs x; owner only
}

func (a CLIAdvisor) actor() string {
	if a.Actor == "" {
		return "unknown"
	}
	return a.Actor
}

// ErrCLINotSignedIn is wrapped by the error of a CLI that is not signed in.
var ErrCLINotSignedIn = errors.New("terminal AI CLI is not signed in")

var signInPattern = regexp.MustCompile(`(?i)not logged in|please run /login|log ?in|sign ?in|signed in|unauthori[sz]ed|authenticat|oauth|credential|api key|\b401\b`)

// result turns a finished run into the answer or a safe error: the
// stdout envelope is parsed strictly, stderr is only classified and
// quoted as a short sanitized excerpt.
func (a CLIAdvisor) result(ctx context.Context, t cliTarget, runErr error, code int, stdout, stderr *cappedBuffer, outFile string, timeout time.Duration) (string, error) {
	switch {
	case errors.Is(context.Cause(ctx), errRequestTimeout):
		return "", fmt.Errorf("terminal AI CLI %s gave no answer within %s (%s): %w", t.name, timeout, timeoutSetting(a.TimeoutSetting), ErrModelTimeout)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "", fmt.Errorf("terminal AI CLI %s gave no answer before the overall deadline of the run: %w", t.name, context.DeadlineExceeded)
	case errors.Is(ctx.Err(), context.Canceled):
		return "", fmt.Errorf("model request canceled: %w", context.Canceled)
	}
	if stdout.over {
		return "", fmt.Errorf("terminal AI CLI %s wrote more than the %d-byte output limit", t.name, maxCLIOutputBytes)
	}
	excerpt := SanitizeCLIText(stderr.buf.String(), 160)
	notSignedIn := func(text string) error {
		if signInPattern.MatchString(text) {
			return fmt.Errorf("%w: %s is not signed in or its sign-in expired; %s", ErrCLINotSignedIn, t.name, t.signIn)
		}
		return nil
	}
	var text string
	switch t.format {
	case formatClaudeJSON:
		var r struct {
			Type    string  `json:"type"`
			Subtype string  `json:"subtype"`
			IsError bool    `json:"is_error"`
			Result  *string `json:"result"`
		}
		if err := lastJSONLine(stdout.buf.Bytes(), &r); err != nil || r.Type != "result" {
			if err := notSignedIn(excerpt); err != nil {
				return "", err
			}
			return "", a.failure(t, code, runErr, excerpt, "its output is not a result envelope")
		}
		if r.IsError || r.Subtype != "success" || r.Result == nil {
			msg := ""
			if r.Result != nil {
				msg = SanitizeCLIText(*r.Result, 160)
			}
			if err := notSignedIn(msg + " " + excerpt); err != nil {
				return "", err
			}
			return "", fmt.Errorf("terminal AI CLI %s reported an error (%s)", t.name, safeWord(r.Subtype))
		}
		text = *r.Result
	case formatLastMessageFile:
		if runErr != nil || code != 0 {
			if err := notSignedIn(excerpt); err != nil {
				return "", err
			}
			return "", a.failure(t, code, runErr, excerpt, "")
		}
		raw, err := readCapped(outFile, maxCLIAnswerBytes)
		if err != nil {
			return "", fmt.Errorf("terminal AI CLI %s left no answer: %w", t.name, err)
		}
		text = string(raw)
	default:
		if runErr != nil || code != 0 {
			if err := notSignedIn(excerpt); err != nil {
				return "", err
			}
			return "", a.failure(t, code, runErr, excerpt, "")
		}
		text = stdout.buf.String()
	}
	if runErr != nil && t.format == formatClaudeJSON {
		return "", a.failure(t, code, runErr, excerpt, "")
	}
	if len(text) > maxCLIAnswerBytes {
		return "", fmt.Errorf("terminal AI CLI %s answered with more than %d bytes", t.name, maxCLIAnswerBytes)
	}
	if strings.TrimSpace(text) == "" {
		return "", &InvalidOutputError{msg: "terminal AI CLI " + t.name + " gave an empty answer"}
	}
	return text, nil
}

// lastJSONLine decodes the whole output as one JSON value or, when a CLI
// printed a notice first, its last non-empty line.
func lastJSONLine(out []byte, v any) error {
	out = bytes.TrimSpace(out)
	if err := json.Unmarshal(out, v); err == nil {
		return nil
	}
	if i := bytes.LastIndexByte(out, '\n'); i >= 0 {
		return json.Unmarshal(bytes.TrimSpace(out[i+1:]), v)
	}
	return errors.New("not JSON")
}

// failure is a safe error for a run that did not answer.
func (a CLIAdvisor) failure(t cliTarget, code int, runErr error, excerpt, why string) error {
	var notFound *exec.Error
	if errors.As(runErr, &notFound) {
		return fmt.Errorf("terminal AI CLI %s could not be started", t.name)
	}
	msg := fmt.Sprintf("terminal AI CLI %s failed (exit %d)", t.name, code)
	if why != "" {
		msg += ": " + why
	}
	if excerpt != "" {
		msg += "; stderr: " + excerpt
	}
	return errors.New(msg)
}

// readCapped reads the answer file the CLI wrote: opened without
// following a symbolic link (or blocking on a FIFO), checked as a regular
// file on the open descriptor, and read up to max bytes.
func readCapped(path string, max int) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, errors.New("no answer file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("no answer file")
	}
	if st.Size() > int64(max) {
		return nil, fmt.Errorf("answer larger than %d bytes", max)
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, errors.New("no answer file")
	}
	if len(raw) > max {
		return nil, fmt.Errorf("answer larger than %d bytes", max)
	}
	return raw, nil
}

var (
	ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)?|\x1b[PX^_][^\x1b]*(\x1b\\)?|\x1b[@-Z\\-_]`)
	wordPattern = regexp.MustCompile(`^[a-z_]{1,40}$`)
)

// SanitizeCLIText makes CLI output safe to show in one line: escape
// sequences and control characters removed, secret-like values redacted
// (the egress DLP), whitespace collapsed and at most max runes kept.
func SanitizeCLIText(s string, max int) string {
	s = ansiPattern.ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.Is(unicode.Bidi_Control, r) || r == '\u200b' || r == '\ufeff' {
			return -1
		}
		return r
	}, s)
	s = dlp(s, map[string]int{})
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "..."
	}
	return s
}

func safeWord(s string) string {
	if wordPattern.MatchString(s) {
		return s
	}
	return "unknown"
}
