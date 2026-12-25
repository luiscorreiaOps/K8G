package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"k8s.io/apimachinery/pkg/util/validation"
)

type Config struct {
	APIVersion string `json:"apiVersion"`
	Context    string `json:"context"`
	Namespace  string `json:"namespace"`
	Timeout    string `json:"timeout"`
	PageSize   int64  `json:"pageSize"`
	MaxObjects int    `json:"maxObjects"`
	LLM        string `json:"llm"`
	// Learned declares how this machine signs and checks learned packs.
	// It is this machine's own declaration: a cluster's Helm values make
	// their own, and neither inherits from the other.
	Learned *Learned `json:"learned,omitempty"`
	// ExternalAnalyzers declares how far this machine trusts advisory
	// findings (external analyzers and local rules).
	ExternalAnalyzers *ExternalAnalyzers `json:"externalAnalyzers,omitempty"`
	// Remediation declares this machine's choices for 'lab-remediate'.
	Remediation *Remediation `json:"remediation,omitempty"`
	// Ranking declares how this machine guards the learned ranking state
	// of --db files (docs/ai/ranking.md).
	Ranking *Ranking `json:"ranking,omitempty"`
	// Serve declares how this machine's servers may listen; like Learned,
	// it is this machine's own declaration.
	Serve *Serve `json:"serve,omitempty"`
	// Query declares what 'k8g query' may send over plain http; like
	// Serve, it is this machine's own declaration.
	Query *Query `json:"query,omitempty"`
	// AI declares how this machine's console asks the focused AI
	// questions (docs/ai/ask.md).
	AI *AI `json:"ai,omitempty"`
	// SRE declares SLOs, SLAs and where Prometheus SLIs are read
	// (docs/sre.md); a --sre-file may declare them instead, never both.
	SRE *sre.Declarations `json:"sre,omitempty"`
	// Rightsize declares the Prometheus names and the policy of 'k8g
	// rightsize'.
	Rightsize *Rightsize `json:"rightsize,omitempty"`
	// Source is the file the configuration was loaded from, for messages.
	Source string `json:"-"`
}

// Learned is the learned pack signing declaration of a config file.
type Learned struct {
	// Signing is "on" (sign new generations with SignKey) or "off" (an
	// explicit declaration not to sign them).
	Signing string `json:"signing,omitempty"`
	SignKey string `json:"signKey,omitempty"`
	// Verify is "required" (use only generations signed by one of
	// TrustedKeys) or "off" (an explicit declaration not to check).
	Verify      string   `json:"verify,omitempty"`
	TrustedKeys []string `json:"trustedKeys,omitempty"`
}

// ExternalAnalyzers is the externalAnalyzers section of a config file.
type ExternalAnalyzers struct {
	// MaxSeverity is --external-analyzer-max-severity: the highest severity
	// an external finding may have and that advisory findings may give an
	// incident (info, warning or critical). Empty declares nothing: external
	// findings keep their severity and count at most as warning.
	MaxSeverity string `json:"maxSeverity,omitempty"`
}

// Validate checks the declared values.
func (e *ExternalAnalyzers) Validate() error {
	if e == nil {
		return nil
	}
	switch e.MaxSeverity {
	case "", "info", "warning", "critical":
		return nil
	}
	return errors.New(`externalAnalyzers.maxSeverity must be "info", "warning" or "critical"`)
}

// Remediation is the lab-remediate declaration of a config file.
type Remediation struct {
	// RequireAuditSink is "on" (always require an external audit sink) or
	// "off" (an explicit declaration that the local audit log is enough,
	// even for a non-loopback cluster). Unset requires a sink only when
	// remediation reaches a non-loopback API server.
	RequireAuditSink string `json:"requireAuditSink,omitempty"`
	// RequireClusterGuard is "on" (always check that the policy's cluster
	// guard is applied before acting) or "off" (an explicit declaration
	// not to check, even for a non-loopback cluster). Unset checks only
	// when remediation reaches a non-loopback API server.
	RequireClusterGuard string `json:"requireClusterGuard,omitempty"`
}

// Validate checks the declaration.
func (r *Remediation) Validate() error {
	if r == nil {
		return nil
	}
	switch r.RequireAuditSink {
	case "", "on", "off":
	default:
		return errors.New(`remediation.requireAuditSink must be "on" or "off"`)
	}
	switch r.RequireClusterGuard {
	case "", "on", "off":
		return nil
	}
	return errors.New(`remediation.requireClusterGuard must be "on" or "off"`)
}

// Ranking is the learned ranking declaration of a config file. An empty
// field declares nothing; "off" is an explicit declaration to turn a
// defense off. A flag that declares something else is an error, never a
// silent override.
type Ranking struct {
	// EventKey is "off" or the absolute path of the HMAC key file (0600)
	// that authenticates the ranking event log.
	EventKey string `json:"eventKey,omitempty"`
	// ActorShare is "off" or the per-actor and new-actor weight cap, a
	// fraction (a JSON number).
	ActorShare Share `json:"actorShare,omitempty"`
	// BurstWindow is "off" or a duration such as "24h".
	BurstWindow string `json:"burstWindow,omitempty"`
	// MinActors and MinSources are the provenance gates; 0 declares
	// nothing.
	MinActors  int `json:"minActors,omitempty"`
	MinSources int `json:"minSources,omitempty"`
}

// Share is a fraction written as a JSON number, or the string "off". It
// holds the number's shortest decimal text, or "off".
type Share string

// UnmarshalJSON accepts a number or "off".
func (s *Share) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) == nil {
		if text != "off" {
			return errors.New(`must be a number or "off"`)
		}
		*s = "off"
		return nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return errors.New(`must be a number or "off"`)
	}
	*s = Share(strconv.FormatFloat(f, 'g', -1, 64))
	return nil
}

// MarshalJSON writes a number, or "off".
func (s Share) MarshalJSON() ([]byte, error) {
	if s == "" || s == "off" {
		return json.Marshal(string(s))
	}
	return []byte(s), nil
}

// Validate checks the form of each declaration; the ranking package
// checks the ranges when they are used.
func (r *Ranking) Validate() error {
	if r == nil {
		return nil
	}
	if r.EventKey != "" && r.EventKey != "off" && !filepath.IsAbs(r.EventKey) {
		return errors.New(`ranking.eventKey must be "off" or an absolute path`)
	}
	if r.BurstWindow != "" && r.BurstWindow != "off" {
		if _, err := time.ParseDuration(r.BurstWindow); err != nil {
			return errors.New(`ranking.burstWindow must be "off" or a duration such as "24h"`)
		}
	}
	if r.MinActors < 0 || r.MinSources < 0 {
		return errors.New("ranking.minActors and ranking.minSources must be positive")
	}
	return nil
}

// Serve is the server declaration of a config file.
type Serve struct {
	// PlaintextListen is "allowed" (a server whose --listen is not
	// loopback may serve plain HTTP, for a mesh sidecar or a proxy that
	// terminates TLS in front of it) or "off" (an explicit declaration that
	// it may not: such a server needs TLS).
	PlaintextListen string `json:"plaintextListen,omitempty"`
}

// Validate checks the declaration.
func (s *Serve) Validate() error {
	if s == nil {
		return nil
	}
	switch s.PlaintextListen {
	case "", "allowed", "off":
		return nil
	}
	return errors.New(`serve.plaintextListen must be "allowed" or "off"`)
}

// AI is the focused AI questions declaration of a config file.
type AI struct {
	// Answers is "on-demand" (a key asks), "auto" (opening a finding or
	// an investigation asks its first question) or "off" (an explicit
	// declaration that nothing is ever sent).
	Answers string `json:"answers,omitempty"`
	// Language is the language 'k8g ask' asks answers in: "en" or
	// "pt-BR". It only adds a fixed instruction; --language must agree.
	Language string `json:"language,omitempty"`
	// CLI declares the terminal AI CLIs this machine may answer through
	// (docs/ai/providers.md).
	CLI *AICLI `json:"cli,omitempty"`
	// Tools is "on" (the model may call K8G's read-only AI tools while
	// it answers) or "off" (an explicit declaration that it may not:
	// every question is asked once, without tools).
	Tools string `json:"tools,omitempty"`
	// ToolsMaxCalls bounds the tool calls of one question (1-12).
	ToolsMaxCalls int `json:"toolsMaxCalls,omitempty"`
}

// AICLI declares terminal AI CLIs: the person's own installed and
// signed-in command-line tools, run in an operating system sandbox.
type AICLI struct {
	// Default names the entry used when no --model-cli flag is given, or
	// is "off" (an explicit declaration that no terminal AI CLI runs).
	Default string `json:"default,omitempty"`
	// Sandbox is "auto" (bubblewrap with Landlock's network rules, else
	// Landlock, else refuse), "bwrap", "bwrap-shared-net" (an explicit
	// declaration: bubblewrap alone, the host network open), "landlock"
	// or "off" (an explicit declaration; only a CLI with no tools may
	// then run).
	Sandbox string `json:"sandbox,omitempty"`
	// AllowExternal is the consent to send questions to the CLI's
	// service; false is an explicit refusal.
	AllowExternal *bool        `json:"allowExternal,omitempty"`
	CLIs          []AICLIEntry `json:"clis,omitempty"`
}

// AICLIEntry is one named CLI: a shipped preset, or a custom argv array.
type AICLIEntry struct {
	Name   string `json:"name"`
	Preset string `json:"preset,omitempty"`
	// Path is the preset binary's absolute path; empty finds it on PATH.
	Path  string `json:"path,omitempty"`
	Model string `json:"model,omitempty"`
	// Argv is a custom CLI's argv array (never a shell string), argv[0]
	// absolute; "{model}" as a whole element is the model. Host,
	// ConfigPaths and ReadOnlyPaths describe it (see local.CLICustom).
	Argv          []string `json:"argv,omitempty"`
	Host          string   `json:"host,omitempty"`
	ConfigPaths   []string `json:"configPaths,omitempty"`
	ReadOnlyPaths []string `json:"readOnlyPaths,omitempty"`
}

// MaxAICLIs bounds the declared CLIs.
const MaxAICLIs = 16

// Validate checks the declaration's shape; the CLI provider checks each
// entry fully when it is used.
func (c *AICLI) Validate() error {
	if c == nil {
		return nil
	}
	switch c.Sandbox {
	case "", "auto", "bwrap", "bwrap-shared-net", "landlock", "off":
	default:
		return errors.New(`ai.cli.sandbox must be "auto", "bwrap", "bwrap-shared-net", "landlock" or "off"`)
	}
	if len(c.CLIs) > MaxAICLIs {
		return fmt.Errorf("ai.cli.clis has more than %d entries", MaxAICLIs)
	}
	seen := map[string]bool{}
	for _, e := range c.CLIs {
		if e.Name == "" || e.Name == "off" || seen[e.Name] {
			return fmt.Errorf("ai.cli.clis: name %q is empty, off or repeated", e.Name)
		}
		seen[e.Name] = true
		switch {
		case (e.Preset == "") == (len(e.Argv) == 0):
			return fmt.Errorf("ai.cli.clis %s: set exactly one of preset or argv", e.Name)
		case e.Preset != "" && (e.Host != "" || len(e.ConfigPaths) > 0 || len(e.ReadOnlyPaths) > 0):
			return fmt.Errorf("ai.cli.clis %s: host, configPaths and readOnlyPaths are for an argv CLI; a preset declares its own", e.Name)
		case len(e.Argv) > 0 && e.Path != "":
			return fmt.Errorf("ai.cli.clis %s: path is for a preset; an argv CLI names its program in argv[0]", e.Name)
		case e.Path != "" && !filepath.IsAbs(e.Path):
			return fmt.Errorf("ai.cli.clis %s: path must be absolute", e.Name)
		case len(e.Argv) > 0 && e.Host == "":
			return fmt.Errorf("ai.cli.clis %s: an argv CLI needs host, the service it sends to", e.Name)
		}
	}
	switch {
	case c.Default == "off" && len(c.CLIs) > 0:
		return errors.New(`ai.cli.default "off" declares no terminal AI CLI: remove ai.cli.clis`)
	case c.Default == "off", c.Default == "":
	case !seen[c.Default]:
		return fmt.Errorf("ai.cli.default %q is not in ai.cli.clis", c.Default)
	}
	return nil
}

// Validate checks the declaration.
func (a *AI) Validate() error {
	if a == nil {
		return nil
	}
	switch a.Language {
	case "", "en", "pt-BR":
	default:
		return errors.New(`ai.language must be "en" or "pt-BR"`)
	}
	switch a.Answers {
	case "", "on-demand", "auto", "off":
	default:
		return errors.New(`ai.answers must be "on-demand", "auto" or "off"`)
	}
	switch a.Tools {
	case "", "on", "off":
	default:
		return errors.New(`ai.tools must be "on" or "off"`)
	}
	if a.ToolsMaxCalls < 0 || a.ToolsMaxCalls > 12 {
		return errors.New("ai.toolsMaxCalls must be between 1 and 12")
	}
	if a.Tools == "off" && a.ToolsMaxCalls != 0 {
		return errors.New("ai.toolsMaxCalls has no effect with ai.tools off: remove one of them")
	}
	return a.CLI.Validate()
}

// Query is the 'k8g query' declaration of a config file.
type Query struct {
	// PlaintextCredentials is "allowed" (a token or credential header may
	// go over plain http to a host that is not loopback, for a mesh sidecar
	// or a proxy that encrypts the traffic) or "off" (an explicit
	// declaration that it may not: such a backend needs https).
	PlaintextCredentials string `json:"plaintextCredentials,omitempty"`
}

// Validate checks the declaration.
func (q *Query) Validate() error {
	if q == nil {
		return nil
	}
	switch q.PlaintextCredentials {
	case "", "allowed", "off":
		return nil
	}
	return errors.New(`query.plaintextCredentials must be "allowed" or "off"`)
}

// MaxTrustedKeys bounds the trusted keys of one declaration.
const MaxTrustedKeys = 16

// Validate checks that each declaration is complete and consistent.
func (l *Learned) Validate() error {
	if l == nil {
		return nil
	}
	switch l.Signing {
	case "":
		if l.SignKey != "" {
			return errors.New(`learned.signKey needs learned.signing: "on"`)
		}
	case "on":
		if !filepath.IsAbs(l.SignKey) {
			return errors.New(`learned.signing "on" needs learned.signKey, an absolute path`)
		}
	case "off":
		if l.SignKey != "" {
			return errors.New(`learned.signing "off" declares no signing: remove learned.signKey`)
		}
	default:
		return errors.New(`learned.signing must be "on" or "off"`)
	}
	switch l.Verify {
	case "":
		if len(l.TrustedKeys) > 0 {
			return errors.New(`learned.trustedKeys needs learned.verify: "required"`)
		}
	case "required":
		if len(l.TrustedKeys) == 0 || len(l.TrustedKeys) > MaxTrustedKeys {
			return fmt.Errorf(`learned.verify "required" needs 1 to %d learned.trustedKeys`, MaxTrustedKeys)
		}
		for _, k := range l.TrustedKeys {
			if !filepath.IsAbs(k) {
				return errors.New("learned.trustedKeys must be absolute paths")
			}
		}
	case "off":
		if len(l.TrustedKeys) > 0 {
			return errors.New(`learned.verify "off" declares no check: remove learned.trustedKeys`)
		}
	default:
		return errors.New(`learned.verify must be "required" or "off"`)
	}
	return nil
}

func Default() Config {
	return Config{APIVersion: domain.Version, Namespace: "default", Timeout: "30s", PageSize: 100, MaxObjects: 10000, LLM: "off"}
}
func (c Config) Validate() error {
	d, err := time.ParseDuration(c.Timeout)
	if err != nil || d < time.Second || d > 10*time.Minute {
		return errors.New("timeout must be between 1s and 10m")
	}
	namespaces := domain.SplitNamespaces(c.Namespace)
	validNamespaces := len(namespaces) > 0 && len(namespaces) <= domain.MaxNamespaces
	for _, n := range namespaces {
		validNamespaces = validNamespaces && len(validation.IsDNS1123Label(n)) == 0
	}
	if err := c.Learned.Validate(); err != nil {
		return err
	}
	if err := c.ExternalAnalyzers.Validate(); err != nil {
		return err
	}
	if err := c.Remediation.Validate(); err != nil {
		return err
	}
	if err := c.Ranking.Validate(); err != nil {
		return err
	}
	if err := c.Serve.Validate(); err != nil {
		return err
	}
	if err := c.Query.Validate(); err != nil {
		return err
	}
	if err := c.AI.Validate(); err != nil {
		return err
	}
	if err := c.SRE.Check("sre section of the config"); err != nil {
		return err
	}
	if err := c.Rightsize.Validate(); err != nil {
		return err
	}
	if c.APIVersion != domain.Version || !validNamespaces || c.PageSize < 1 || c.PageSize > 1000 || c.MaxObjects < 1 || c.MaxObjects > 100000 || (c.LLM != "off" && c.LLM != "choice") {
		return errors.New("invalid config: supported version, namespace (one name or a comma-separated list of up to 50), pageSize 1..1000, maxObjects 1..100000 and llm=off|choice required")
	}
	return nil
}

// Load reads a configuration file. The file declares security settings
// (learned pack signing and verification, the cluster context), so it must
// be a regular file, owned by the current user or root and not writable by
// group or others; a link to such a file is followed.
func Load(path string) (Config, error) {
	c := Default()
	st, err := os.Stat(path)
	if err != nil {
		return c, err
	}
	if err := trustedFile(st); err != nil {
		return c, err
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return c, errors.New("config file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return c, err
	}
	if len(raw) > 65536 {
		return c, errors.New("config exceeds 64 KiB")
	}
	if err = evidence.RejectDuplicates(raw); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, errors.New("invalid config JSON or unknown field")
	}
	if err := checkSREKeys(raw); err != nil {
		return c, err
	}
	c.Source = path
	return c, c.Validate()
}

// trustedFile refuses a configuration file that another account could
// have written.
func trustedFile(st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return errors.New("config file must be a regular file")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return errors.New("config file must not be writable by group or others (chmod go-w)")
	}
	return ownedByUserOrRoot(st)
}

func Save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	e := json.NewEncoder(f)
	e.SetIndent("", "  ")
	err = e.Encode(Default())
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// ReadTrusted reads a declarations file (such as a --sre-file) with the
// rules of Load: a regular file, owned by the current user or root, not
// writable by group or others, at most max bytes.
func ReadTrusted(path string, max int64) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if err := trustedFile(st); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("file changed while it was being opened")
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("file exceeds %d KiB", max>>10)
	}
	return raw, nil
}

// exactSections are the sections of the config whose keys must be spelled
// exactly, with the type each decodes into: encoding/json matches keys
// without regard to case, so "CPUPercentile" next to "cpuPercentile", or a
// "Rightsize" section next to "rightsize", would let the later one win
// silently.
var exactSections = map[string]any{"sre": sre.Declarations{}, "rightsize": Rightsize{}}

// checkSREKeys applies sre.CheckKeysAs to the sre and rightsize sections
// and refuses a top-level key that differs from one of them only in case.
func checkSREKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return errors.New("invalid config JSON")
	}
	for k, v := range top {
		for name, like := range exactSections {
			if strings.EqualFold(k, name) && k != name {
				return fmt.Errorf("unknown field %q: the section is %s (keys are case-sensitive)", k, name)
			}
			if k == name {
				if err := sre.CheckKeysAs(v, like); err != nil {
					return fmt.Errorf("%s section of the config: %v", name, err)
				}
			}
		}
	}
	return nil
}
