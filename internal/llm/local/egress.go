package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/pseudonym"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
)

// EgressPolicyVersion is the apiVersion of a model egress policy file.
const EgressPolicyVersion = "k8g.models/v1"

// Egress defaults when no policy sets them. MaxRequestBytes fits one full
// embedding batch (64 inputs of 8192 characters is larger, and is refused);
// MaxRunBytes covers indexing a collection at the runbook size bound.
const (
	DefaultMaxRequestBytes = 256 << 10
	DefaultMaxRunBytes     = 32 << 20
	DLPRedact              = "redact"
	DLPBlock               = "block"
)

// EgressPolicy is the organisation-level control over model calls that
// leave the machine, loaded from a policy file. It applies to every
// non-loopback endpoint, hosted or on-premises. Every field narrows what a
// run may send; no command-line flag can widen it.
type EgressPolicy struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	// AllowExternal false blocks every hosted provider call and every
	// other non-loopback endpoint not named in AllowedHosts.
	AllowExternal *bool `json:"allowExternal"`
	// AllowedProviders and AllowedHosts, when non-empty, are the only
	// provider names (CLI presets or wire formats) and hosts permitted
	// for any non-loopback endpoint. A host entry without a port matches
	// any port.
	AllowedProviders []string `json:"allowedProviders,omitempty"`
	AllowedHosts     []string `json:"allowedHosts,omitempty"`
	// RequirePseudonymize refuses --model-send-identifiers.
	RequirePseudonymize bool `json:"requirePseudonymize,omitempty"`
	// DLPMode is "redact" (default) or "block".
	DLPMode string `json:"dlpMode,omitempty"`
	// DeniedNamespaces are path.Match patterns; nothing about a matching
	// namespace is sent.
	DeniedNamespaces []string `json:"deniedNamespaces,omitempty"`
	MaxRequestBytes  int      `json:"maxRequestBytes,omitempty"`
	MaxRunBytes      int64    `json:"maxRunBytes,omitempty"`
}

// Validate checks a policy file's content.
func (p EgressPolicy) Validate() error {
	if p.APIVersion != EgressPolicyVersion || p.Kind != "ModelEgressPolicy" {
		return fmt.Errorf("egress policy must have apiVersion %s and kind ModelEgressPolicy", EgressPolicyVersion)
	}
	if p.AllowExternal == nil {
		return errors.New("egress policy must set allowExternal explicitly")
	}
	if p.DLPMode != "" && p.DLPMode != DLPRedact && p.DLPMode != DLPBlock {
		return errors.New("egress policy dlpMode must be redact or block")
	}
	for _, pat := range p.DeniedNamespaces {
		if _, err := path.Match(pat, ""); err != nil || pat == "" {
			return fmt.Errorf("egress policy deniedNamespaces entry %q is not a valid pattern", pat)
		}
	}
	if p.MaxRequestBytes < 0 || p.MaxRunBytes < 0 {
		return errors.New("egress policy byte limits must not be negative")
	}
	if len(p.AllowedProviders) > 64 || len(p.AllowedHosts) > 64 || len(p.DeniedNamespaces) > 256 {
		return errors.New("egress policy lists are too long")
	}
	return nil
}

// EffectivePolicy is the merged result of every policy source.
type EffectivePolicy struct {
	AllowExternal       bool
	AllowedProviders    []string
	AllowedHosts        []string
	RequirePseudonymize bool
	DLPMode             string
	DeniedNamespaces    []string
	MaxRequestBytes     int
	MaxRunBytes         int64
	// Sources names the files merged, for doctor and the audit log.
	Sources []string
}

// DefaultEgressPolicy applies when no policy file exists: hosted calls are
// possible (still only with per-run consent), redacting DLP, default byte
// limits.
func DefaultEgressPolicy() EffectivePolicy {
	return EffectivePolicy{AllowExternal: true, DLPMode: DLPRedact, MaxRequestBytes: DefaultMaxRequestBytes, MaxRunBytes: DefaultMaxRunBytes}
}

// intersect returns the entries of b also in a (case-insensitively), or
// b when a is empty (no restriction).
func intersect(a, b []string) []string {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	var out []string
	for _, x := range b {
		for _, y := range a {
			if strings.EqualFold(x, y) {
				out = append(out, x)
				break
			}
		}
	}
	if out == nil {
		// Two restrictions with nothing in common allow nothing; keep a
		// sentinel that no provider or host can match.
		out = []string{"\x00none"}
	}
	return out
}

// Merge narrows e by p: the most restrictive value of every field wins,
// whichever file it comes from.
func (e EffectivePolicy) Merge(p EgressPolicy, source string) EffectivePolicy {
	e.AllowExternal = e.AllowExternal && p.AllowExternal != nil && *p.AllowExternal
	e.AllowedProviders = intersect(e.AllowedProviders, p.AllowedProviders)
	e.AllowedHosts = intersect(e.AllowedHosts, p.AllowedHosts)
	e.RequirePseudonymize = e.RequirePseudonymize || p.RequirePseudonymize
	if p.DLPMode == DLPBlock {
		e.DLPMode = DLPBlock
	}
	e.DeniedNamespaces = append(append([]string(nil), e.DeniedNamespaces...), p.DeniedNamespaces...)
	if p.MaxRequestBytes > 0 && p.MaxRequestBytes < e.MaxRequestBytes {
		e.MaxRequestBytes = p.MaxRequestBytes
	}
	if p.MaxRunBytes > 0 && p.MaxRunBytes < e.MaxRunBytes {
		e.MaxRunBytes = p.MaxRunBytes
	}
	e.Sources = append(append([]string(nil), e.Sources...), source)
	return e
}

// Admit checks a request to a non-loopback endpoint against the policy.
// provider is the CLI preset or wire format name, host the endpoint's
// host[:port], and hosted whether the operator consented to a hosted
// provider (--model-allow-external). A hosted provider needs
// AllowExternal; any other non-loopback host needs AllowExternal or an
// explicit AllowedHosts entry, so allowExternal: false cannot be bypassed
// by declaring a hosted API on-premises. The refusal is an
// *EgressPolicyError.
func (e EffectivePolicy) Admit(provider, host string, hosted bool) error {
	sources := "built-in defaults"
	if len(e.Sources) > 0 {
		sources = strings.Join(e.Sources, ", ")
	}
	if hosted && !e.AllowExternal {
		return refuse("the egress policy (%s) blocks hosted model providers", sources)
	}
	if !listed(e.AllowedProviders, provider) {
		return refuse("provider %s is not allowed by the egress policy", provider)
	}
	if !hostListed(e.AllowedHosts, host) {
		return refuse("host %s is not allowed by the egress policy", hostOnly(host))
	}
	if !e.AllowExternal && len(e.AllowedHosts) == 0 {
		return refuse("the egress policy (%s) blocks model endpoints outside this machine unless its allowedHosts names them; %s is not named", sources, hostOnly(host))
	}
	return nil
}

// hostListed reports whether host (host[:port]) matches an entry of
// list, case-insensitively, or list is empty. An entry with a port must
// match the port too (443 when host has none); an entry without one
// matches the host on any port.
func hostListed(list []string, host string) bool {
	if len(list) == 0 {
		return true
	}
	for _, entry := range list {
		if strings.Contains(entry, ":") && !strings.HasSuffix(entry, "]") {
			if strings.EqualFold(withDefaultPort(entry), withDefaultPort(host)) {
				return true
			}
			continue
		}
		if strings.EqualFold(strings.Trim(entry, "[]"), hostOnly(host)) {
			return true
		}
	}
	return false
}

// hostOnly strips the port and IPv6 brackets from host[:port].
func hostOnly(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

// NamespaceDenied reports whether ns matches a denied pattern.
func (e EffectivePolicy) NamespaceDenied(ns string) bool {
	if ns == "" {
		return false
	}
	for _, pat := range e.DeniedNamespaces {
		if ok, _ := path.Match(pat, ns); ok {
			return true
		}
	}
	return false
}

func listed(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// ErrEgressDryRun is returned instead of sending when the guard is in
// preview mode; callers treat it like an unavailable model.
var ErrEgressDryRun error = &outcomeError{msg: "model egress dry run: request printed, not sent", outcome: telemetry.AdvisorEgressRefused}

// EgressPolicyError is a refusal by the egress guard. The refused request
// (or, for a retry, the refused attempt) was not sent.
type EgressPolicyError struct {
	reason string
	// kind is the refusal's format string: a fixed text that keys the
	// guard's rate-limited warning per kind of refusal.
	kind string
}

func (e *EgressPolicyError) Error() string { return "model egress refused: " + e.reason }

// AdvisorOutcome implements telemetry.AdvisorOutcomer.
func (e *EgressPolicyError) AdvisorOutcome() string { return telemetry.AdvisorEgressRefused }

func refuse(format string, args ...any) error {
	return &EgressPolicyError{reason: fmt.Sprintf(format, args...), kind: format}
}

// EgressGuard is the single choke point for every request that leaves the
// machine: any non-loopback endpoint, whether a hosted provider reached
// under AllowExternal or an on-premises host under AllowNonLoopback. Chat
// and embedding clients refuse such a request without a guard. It
// enforces the policy, pseudonymizes, scans for secrets, bounds sizes,
// previews and audits.
type EgressGuard struct {
	Policy EffectivePolicy
	// Pseudonymize replaces registered namespace and resource names; it is
	// on unless the operator passed --model-send-identifiers.
	Pseudonymize bool
	Mapper       *pseudonym.Mapper
	// DryRun, when set, receives the exact request instead of the network.
	DryRun io.Writer
	Audit  *EgressAudit
	Log    *logx.Logger

	runBytes atomic.Int64
	attempts atomic.Int64
	mu       sync.Mutex
	noticed  map[string]bool
}

// NewEgressGuard returns a guard with a fresh pseudonym key.
func NewEgressGuard(policy EffectivePolicy, pseudonymize bool) (*EgressGuard, error) {
	if policy.RequirePseudonymize && !pseudonymize {
		return nil, refuse("the egress policy requires pseudonymization; remove --model-send-identifiers")
	}
	m, err := pseudonym.New()
	if err != nil {
		return nil, err
	}
	if policy.DLPMode == "" {
		policy.DLPMode = DLPRedact
	}
	if policy.MaxRequestBytes <= 0 {
		policy.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if policy.MaxRunBytes <= 0 {
		policy.MaxRunBytes = DefaultMaxRunBytes
	}
	return &EgressGuard{Policy: policy, Pseudonymize: pseudonymize, Mapper: m}, nil
}

// RegisterNamespaces and RegisterNames record identifiers that Scrub
// replaces and that the namespace deny-list is checked against.
func (g *EgressGuard) RegisterNamespaces(namespaces ...string) {
	if g == nil {
		return
	}
	for _, ns := range namespaces {
		g.Mapper.Namespace(ns)
	}
}

func (g *EgressGuard) RegisterNames(names ...string) {
	if g == nil {
		return
	}
	for _, n := range names {
		g.Mapper.Name(n)
	}
}

// NamespaceDenied is a nil-safe Policy.NamespaceDenied.
func (g *EgressGuard) NamespaceDenied(ns string) bool {
	return g != nil && g.Policy.NamespaceDenied(ns)
}

// logged reports a refusal and returns err marked logx.Reported, so the
// caller (planner, retrieval) does not warn about it again. A policy
// refusal is warned about at most once per interval per kind of refusal:
// once a run's byte budget or the pseudonym table is exhausted, every
// later request is refused the same way. A dry run's preview is its own
// report.
func (g *EgressGuard) logged(err error) error {
	var pe *EgressPolicyError
	switch {
	case errors.As(err, &pe):
		g.Log.WarnEvery("refused:"+pe.kind, "%s", err)
	case errors.Is(err, ErrEgressDryRun):
	default:
		return err
	}
	return logx.Reported(err)
}

// LogSummary logs one line with this process's egress totals: the number
// of attempts sent and their bytes. The audit file, when configured, has
// one line per attempt; the log has them at debug level.
func (g *EgressGuard) LogSummary() {
	if g == nil {
		return
	}
	if n := g.attempts.Load(); n > 0 {
		g.Log.Infof("model egress: %d request attempt(s) sent, %d bytes in total (limit %d per run)", n, g.runBytes.Load(), g.Policy.MaxRunBytes)
	}
}

// admit checks the provider and host against the policy (see
// EffectivePolicy.Admit) and logs the one-time data-egress notice for
// this provider and host.
func (g *EgressGuard) admit(provider, host, task string, hosted bool) error {
	if err := g.Policy.Admit(provider, host, hosted); err != nil {
		return err
	}
	hostname := hostOnly(host)
	g.mu.Lock()
	key := provider + "\x00" + host + "\x00" + task
	first := g.noticed == nil || !g.noticed[key]
	if g.noticed == nil {
		g.noticed = map[string]bool{}
	}
	g.noticed[key] = true
	g.mu.Unlock()
	if first && g.Log != nil {
		names := "namespace and resource names are pseudonymized"
		if !g.Pseudonymize {
			names = "namespace and resource names are sent in clear (--model-send-identifiers)"
		}
		g.Log.Warnf("model egress: %s requests leave this machine for provider %s at %s; %s; %s, DLP %s", task, provider, hostname, egressContents(task), names, g.Policy.DLPMode)
	}
	return nil
}

// egressContents states what a task's prompts carry, from the prompt
// builders (internal/knowledge, investigate's context blocks and
// retrieval).
func egressContents(task string) string {
	switch task {
	case "choose":
		return "content: rule IDs, knowledge pack notes, candidate query names with observation counts and, when enabled, resource kinds/namespaces/names of the topology neighbourhood, status counters, runbook snippets and similar-incident digests (rule IDs, severities, remediation outcomes, operator notes); never Secrets, environment variables, logs, Event messages or manifests"
	case "explain":
		return "content: the anomaly finding's rule ID, resource kind/namespace/name and its statistical explanation text, plus knowledge pack notes; never Secrets, environment variables, logs or manifests"
	case "embed":
		return "content: runbook text chosen for indexing, retrieval queries (resource kind, rule IDs, severities) and similar-incident digests"
	case "learn":
		return "content: learned routine statistics (series names, hours, day classes, typical values, day counts) and the learned pack's inventory and limits; never resource names, Secrets, logs or manifests"
	}
	return "content: K8G advisory prompts"
}

// explainResource matches the resource line knowledge.ExplainPrompt
// writes, so the guard registers it even when the caller did not.
var explainResource = regexp.MustCompile(`Resource: ([A-Za-z0-9]*)/([a-z0-9-]*)/([A-Za-z0-9._:-]+?)\. `)

// dlpPatterns add egress-specific shapes to evidence.RedactLineCounts.
var dlpPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private-key-block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`)},
	{"ipv4", regexp.MustCompile(`\b(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\b`)},
}

// dlp scans and redacts s, adding match counts by category to counts. A
// whole private key block goes first, then the repository's shared
// detectors (evidence.RedactLineCounts, which also catch bearer tokens
// before a generic "token: ..." assignment would), then the rest.
func dlp(s string, counts map[string]int) string {
	apply := func(name string, re *regexp.Regexp) {
		if n := len(re.FindAllStringIndex(s, -1)); n > 0 {
			counts[name] += n
			s = re.ReplaceAllString(s, "[redacted:"+name+"]")
		}
	}
	apply(dlpPatterns[0].name, dlpPatterns[0].re)
	s2, found := evidence.RedactLineCounts(s)
	s = s2
	for k, v := range found {
		counts[k] += v
	}
	for _, p := range dlpPatterns[1:] {
		apply(p.name, p.re)
	}
	return s
}

// outbound is one request's texts after preparation.
type outbound struct {
	texts        []string
	dlp          map[string]int
	pseudonymous int
}

// prepare applies, in order: automatic registration of an Explain
// resource, the namespace deny-list, pseudonymization and DLP to texts
// (the user prompt or embedding inputs). The system prompt is fixed
// knowledge-pack text and is not altered. The deny-list and
// pseudonymization see only the data sections of a chat prompt
// (knowledge.Segments), so fixed template and pack text is never
// rewritten; embedding inputs are data throughout. DLP scans everything.
func (g *EgressGuard) prepare(task string, texts []string) (outbound, error) {
	out := outbound{dlp: map[string]int{}}
	for _, t := range texts {
		if m := explainResource.FindStringSubmatch(t); m != nil {
			g.Mapper.Namespace(m[2])
			g.Mapper.Name(m[3])
		}
	}
	// Fail closed when the pseudonym table is full: a name it could not
	// record would be sent in clear, and an unrecorded namespace escapes
	// the deny-list. Nothing partially pseudonymized ever leaves.
	if (g.Pseudonymize || len(g.Policy.DeniedNamespaces) > 0) && g.Mapper.Overflowed() {
		return out, refuse("more than %d distinct namespace and resource names were registered in this process, so new names can no longer be pseudonymized or checked against the deny-list; restart k8g to reset the table", pseudonym.MaxIdentifiers)
	}
	segmented := make([][]knowledge.Segment, len(texts))
	for i, t := range texts {
		if task == "embed" {
			segmented[i] = []knowledge.Segment{{Text: t, Data: true}}
		} else {
			segmented[i] = knowledge.Segments(t)
		}
	}
	for _, ns := range g.Mapper.Namespaces() {
		if !g.Policy.NamespaceDenied(ns) {
			continue
		}
		for _, segments := range segmented {
			for _, s := range segments {
				if s.Data && pseudonym.Contains(s.Text, ns) {
					return out, refuse("the request mentions a namespace denied by the egress policy")
				}
			}
		}
	}
	for _, segments := range segmented {
		var b strings.Builder
		for _, s := range segments {
			text := s.Text
			if s.Data && g.Pseudonymize {
				var n int
				text, n = g.Mapper.Scrub(text)
				out.pseudonymous += n
			}
			b.WriteString(text)
		}
		out.texts = append(out.texts, dlp(b.String(), out.dlp))
	}
	if total := countSum(out.dlp); total > 0 {
		if g.Policy.DLPMode == DLPBlock {
			return out, refuse("the %s request contains %d secret-like value(s) (%s) and the DLP mode is block", task, total, formatCounts(out.dlp))
		}
		if g.Log != nil {
			g.Log.WarnEvery("dlp-redacted", "model egress DLP: redacted %d secret-like value(s) from a %s request (%s); the audit file counts every request", total, task, formatCounts(out.dlp))
		}
	}
	return out, nil
}

func countSum(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

func formatCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, m[k])
	}
	return strings.Join(parts, " ")
}

// egressRecord describes one hosted request for the preview and audit.
// exec marks a terminal AI CLI run: req.url is then its argv and req.body
// its system prompt and stdin.
type egressRecord struct {
	provider, host, model, task string
	req                         wireRequest
	out                         outbound
	exec                        bool
}

// beforeSend enforces the byte limits and handles the preview. It runs
// before every attempt, retries included, and reserves the attempt's
// bytes against the run budget, so the budget bounds what actually leaves
// the machine.
func (g *EgressGuard) beforeSend(r egressRecord) error {
	n := len(r.req.body)
	if n > g.Policy.MaxRequestBytes {
		return refuse("the %s request is %d bytes, above the %d-byte limit (egress policy maxRequestBytes)", r.task, n, g.Policy.MaxRequestBytes)
	}
	if total := g.runBytes.Add(int64(n)); total > g.Policy.MaxRunBytes {
		g.runBytes.Add(-int64(n))
		return refuse("this run reached its %d-byte model egress limit (egress policy maxRunBytes); later requests are refused until k8g restarts", g.Policy.MaxRunBytes)
	}
	if g.DryRun == nil {
		return nil
	}
	g.runBytes.Add(-int64(n))
	g.mu.Lock()
	defer g.mu.Unlock()
	sum := sha256.Sum256(r.req.body)
	var pretty strings.Builder
	var v any
	if json.Unmarshal(r.req.body, &v) == nil {
		enc := json.NewEncoder(&pretty)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
	}
	headers := make([]string, 0, len(r.req.header)+1)
	for k := range r.req.header {
		headers = append(headers, k+": [REDACTED]")
	}
	headers = append(headers, "Content-Type: application/json")
	sort.Strings(headers)
	verb := "POST"
	if r.exec {
		verb, headers = "EXEC", []string{"(a terminal AI CLI on this machine, which sends to its own service; nothing in argv but K8G's fixed flags)"}
	}
	pseudo := "no (--model-send-identifiers)"
	if g.Pseudonymize {
		pseudo = fmt.Sprintf("yes (%d replacement(s))", r.out.pseudonymous)
	}
	dlpText := "none found"
	if c := countSum(r.out.dlp); c > 0 {
		dlpText = fmt.Sprintf("%d redacted (%s)", c, formatCounts(r.out.dlp))
	}
	fmt.Fprintf(g.DryRun, "--- model egress preview: NOT SENT ---\nprovider: %s\nhost: %s\nmodel: %s\ntask: %s\n%s %s\n%s\npseudonymized: %s\nDLP: %s\nbody: %d bytes, sha256 %s\n%s--- end of preview ---\n",
		r.provider, r.host, r.model, r.task, verb, r.req.url, strings.Join(headers, "\n"), pseudo, dlpText, n, hex.EncodeToString(sum[:]), pretty.String())
	return ErrEgressDryRun
}

// afterSend records one attempt (1 for the first, higher for retries) in
// the audit file and the log.
func (g *EgressGuard) afterSend(r egressRecord, attempt, status int, err error) {
	sum := sha256.Sum256(r.req.body)
	entry := EgressAuditEntry{
		Time: time.Now().UTC().Format(time.RFC3339Nano), Provider: r.provider, Host: r.host, Model: r.model, Task: r.task,
		Attempt: attempt, RequestBytes: len(r.req.body), SHA256: hex.EncodeToString(sum[:]), DLP: r.out.dlp, Pseudonymized: g.Pseudonymize,
		Status: status, Outcome: "ok",
	}
	if len(entry.DLP) == 0 {
		entry.DLP = nil
	}
	if err != nil {
		entry.Outcome = "error"
	}
	g.attempts.Add(1)
	if g.Log != nil {
		g.Log.Debugf("model egress: provider=%s host=%s model=%s task=%s attempt=%d bytes=%d sha256=%s pseudonymized=%t dlp=%d status=%d outcome=%s", entry.Provider, entry.Host, entry.Model, entry.Task, entry.Attempt, entry.RequestBytes, entry.SHA256[:16], entry.Pseudonymized, countSum(r.out.dlp), status, entry.Outcome)
	}
	if g.Audit != nil {
		if aerr := g.Audit.Write(entry); aerr != nil && g.Log != nil {
			g.Log.Errorf("model egress audit write failed: %s", aerr)
		}
	}
}

// EgressAuditEntry is one line of the egress audit file: one attempt of a
// request, so a retried request has one line per time it was sent. It
// never holds the payload or the credential.
type EgressAuditEntry struct {
	Time          string         `json:"time"`
	Provider      string         `json:"provider"`
	Host          string         `json:"host"`
	Model         string         `json:"model"`
	Task          string         `json:"task"`
	Attempt       int            `json:"attempt"`
	RequestBytes  int            `json:"requestBytes"`
	SHA256        string         `json:"sha256"`
	DLP           map[string]int `json:"dlp,omitempty"`
	Pseudonymized bool           `json:"pseudonymized"`
	Status        int            `json:"status"`
	Outcome       string         `json:"outcome"`
}

// EgressAudit appends JSON lines to a private file.
type EgressAudit struct {
	mu sync.Mutex
	f  *os.File
}

// OpenEgressAudit opens path for appending, creating it 0600. The file is
// opened without following a symlink and checked on the open descriptor,
// so swapping the path between a check and the open cannot redirect the
// audit: it must be a regular file with mode 0600 owned by the current
// user (see openAuditFile for the platform details).
func OpenEgressAudit(file string) (*EgressAudit, error) {
	f, err := openAuditFile(file)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil {
		err = checkAuditFile(st)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &EgressAudit{f: f}, nil
}

// checkAuditFile validates the opened audit file: a regular file that
// only its owner, the current user, can read or write.
func checkAuditFile(st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return errors.New("egress audit file must be a regular file")
	}
	if st.Mode().Perm() != 0o600 {
		return errors.New("egress audit file must have mode 0600 (chmod 600)")
	}
	return checkAuditOwner(st)
}

// Write appends one entry.
func (a *EgressAudit) Write(e EgressAuditEntry) error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err = a.f.Write(append(raw, '\n'))
	return err
}

// Close closes the file.
func (a *EgressAudit) Close() error {
	if a == nil {
		return nil
	}
	return a.f.Close()
}
