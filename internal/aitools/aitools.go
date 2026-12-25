// Package aitools is the broker between an AI model and K8G: a closed
// allowlist of read-only tools a model may call while it answers one
// focused question (internal/sre/ask), so it can check its answer
// against K8G's own data instead of guessing.
//
// The model only names a tool and its arguments. K8G decides: every call
// is validated against the tool's schema (character sets, lengths,
// enums), checked against the call budget, the time and output bounds
// and the egress policy's denied namespaces, run in-process against the
// same snapshot the question uses, cut to its bounds, sanitized,
// redacted and, for a model outside this machine, pseudonymized through
// the same egress guard as the prompt, then handed back as delimited
// data. Every call the model chooses is logged (never its content) and
// listed in the answer.
//
// There is no shell, no subprocess, no file access, no write, no
// remediation, approval, server, watch, Secret, token, kubeconfig or raw
// API tool, and none can be registered: Register refuses a name outside
// the k8g_ namespace and the tool runs only what its Run function does.
//
// Every tool shows data a person can also see with a k8g command
// (Definition.Command); 'k8g ask tools' lists them with their arguments.
package aitools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// ParamKind is the JSON type of one argument.
type ParamKind string

const (
	String  ParamKind = "string"
	Integer ParamKind = "integer"
)

// Param is one argument of a tool. Every string argument has a pattern
// and a length bound; enums list every accepted value.
type Param struct {
	Name        string    `json:"name"`
	Kind        ParamKind `json:"type"`
	Required    bool      `json:"required"`
	Description string    `json:"description"`
	Enum        []string  `json:"enum,omitempty"`
	MaxLen      int       `json:"maxLength,omitempty"`
	Min         int       `json:"minimum,omitempty"`
	Max         int       `json:"maximum,omitempty"`
	Default     any       `json:"default,omitempty"`
	pattern     *regexp.Regexp
	// check validates further (a target that parses, an incident ID).
	check func(string) error
	// normalize rewrites a value before it is validated, as the matching
	// CLI flag does (a rule is matched case-insensitively).
	normalize func(string) string
	// namespaceOf is the namespace a value names, for the deny check.
	namespaceOf func(string) string
}

// MarshalJSON writes p with its pattern, for 'k8g ask tools -o json'.
func (p Param) MarshalJSON() ([]byte, error) {
	type plain Param
	pattern := ""
	if p.pattern != nil {
		pattern = p.pattern.String()
	}
	return json.Marshal(struct {
		plain
		Pattern string `json:"pattern,omitempty"`
	}{plain(p), pattern})
}

// Definition is one tool.
type Definition struct {
	// Name starts with k8g_ and is what the model calls.
	Name string `json:"name"`
	// Description says what the tool returns, for the model and people.
	Description string  `json:"description"`
	Params      []Param `json:"args"`
	// Command is the k8g command (or flags) that shows the same data,
	// for 'k8g ask tools', the docs and each call's record.
	Command string `json:"command"`
	// Needs names what the tool needs beyond the snapshot ("--db");
	// Available reports whether env has it.
	Needs     string              `json:"needs,omitempty"`
	Available func(env *Env) bool `json:"-"`
	// CommandFor is Command with the call's arguments filled in.
	CommandFor func(a Args) string `json:"-"`
	// Run returns the tool's data. It only reads env.
	Run func(ctx context.Context, rc *RunContext, a Args) (Result, error) `json:"-"`
}

// Args are one call's validated arguments, defaults applied.
type Args map[string]any

// Str is a string argument, "" when absent.
func (a Args) Str(name string) string { s, _ := a[name].(string); return s }

// Int is an integer argument, 0 when absent.
func (a Args) Int(name string) int { n, _ := a[name].(int); return n }

// canonical is a's JSON with sorted keys, the cache key and the record.
func (a Args) canonical() string {
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := json.Marshal(k)
		vj, _ := json.Marshal(a[k])
		b.Write(kj)
		b.WriteByte(':')
		b.Write(vj)
	}
	b.WriteByte('}')
	return b.String()
}

// Result is what every tool returns: facts and lines of data, all of it
// cluster or file text, cleaned and bounded. Refs are the resources the
// result names, for the deny check and pseudonymization; they are not
// sent.
type Result struct {
	Facts     map[string]string    `json:"facts,omitempty"`
	Items     []string             `json:"items,omitempty"`
	Note      string               `json:"note,omitempty"`
	Truncated bool                 `json:"truncated,omitempty"`
	Refs      []domain.ResourceRef `json:"-"`
	// Names are other identifiers the result carries (a cluster),
	// pseudonymized like resource names.
	Names []string `json:"-"`
}

// Bounds of one result's texts.
const (
	maxText  = 240
	maxItems = 40
)

func clean(s string) string { return evidence.SafeText(s, maxText) }

func (r *Result) fact(name, value string) {
	if r.Facts == nil {
		r.Facts = map[string]string{}
	}
	if v := clean(value); v != "" {
		r.Facts[name] = v
	}
}

func (r *Result) item(text string) {
	if len(r.Items) >= maxItems {
		r.Truncated = true
		return
	}
	if t := clean(text); t != "" {
		r.Items = append(r.Items, t)
	}
}

// Argument shapes. Kubernetes names are DNS subdomains; kinds are API
// kind names; rule IDs follow the knowledge pack.
var (
	targetShape    = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/)?[A-Za-z][A-Za-z0-9]{0,62}/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	ruleShape      = regexp.MustCompile(`^[a-z0-9][a-z0-9.:_-]{0,94}[a-z0-9]$`)
	namespaceShape = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	wordsShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:-]{1,63}$`)
	idShape        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	toolNameShape  = regexp.MustCompile(`^k8g_[a-z][a-z0-9_]{1,40}$`)
)

func targetParam(required bool, what string) Param {
	return Param{Name: "target", Kind: String, Required: required, MaxLen: 320, pattern: targetShape,
		Description: what + " as [namespace/]kind/name, e.g. my-namespace/deployment/my-app",
		check: func(v string) error {
			_, _, _, err := domain.ParseTarget(v)
			return err
		},
		namespaceOf: func(v string) string {
			ns, _, _, _ := domain.ParseTarget(v)
			return ns
		}}
}

func ruleParam(required bool) Param {
	return Param{Name: "rule", Kind: String, Required: required, MaxLen: 96, pattern: ruleShape, normalize: strings.ToLower, Description: "A finding rule (analyzer ID) such as pod.crash-loop"}
}

func namespaceParam() Param {
	return Param{Name: "namespace", Kind: String, MaxLen: 63, pattern: namespaceShape, Description: "Only this namespace",
		namespaceOf: func(v string) string { return v }}
}

func limitParam(def, max int) Param {
	return Param{Name: "limit", Kind: Integer, Min: 1, Max: max, Default: def, Description: fmt.Sprintf("Most lines returned (default %d)", def)}
}

// schema is the JSON schema of d's arguments.
func (d Definition) schema() map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range d.Params {
		s := map[string]any{"type": string(p.Kind), "description": p.Description}
		switch {
		case len(p.Enum) > 0:
			s["enum"] = p.Enum
		case p.Kind == String:
			s["maxLength"] = p.MaxLen
			s["minLength"] = 1
			if p.pattern != nil {
				s["pattern"] = p.pattern.String()
			}
		case p.Kind == Integer:
			s["minimum"], s["maximum"] = p.Min, p.Max
		}
		props[p.Name] = s
		if p.Required {
			required = append(required, p.Name)
		}
	}
	return map[string]any{"type": "object", "additionalProperties": false, "properties": props, "required": required}
}

// parse validates raw (one JSON object) against d's params: no unknown
// or duplicate field, every type, enum, pattern, bound and check. It
// returns the arguments with defaults applied and the namespaces they
// name.
func (d Definition) parse(raw json.RawMessage) (Args, []string, error) {
	if raw == nil || !utf8.Valid(raw) {
		return nil, nil, errors.New("the arguments are not one JSON object")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return nil, nil, errors.New("the arguments repeat a field")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, nil, errors.New("the arguments are not one JSON object")
	}
	known := map[string]Param{}
	for _, p := range d.Params {
		known[p.Name] = p
	}
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if _, ok := known[k]; !ok {
			return nil, nil, fmt.Errorf("unknown argument %s; %s takes %s", quoteName(k), d.Name, d.argList())
		}
	}
	args := Args{}
	var namespaces []string
	for _, p := range d.Params {
		v, ok := fields[p.Name]
		if !ok || string(v) == "null" {
			if p.Required {
				return nil, nil, fmt.Errorf("%s is required", p.Name)
			}
			if p.Default != nil {
				args[p.Name] = p.Default
			}
			continue
		}
		switch p.Kind {
		case Integer:
			n, err := strconv.Atoi(strings.TrimSpace(string(v)))
			if err != nil || n < p.Min || n > p.Max {
				return nil, nil, fmt.Errorf("%s must be an integer from %d to %d", p.Name, p.Min, p.Max)
			}
			args[p.Name] = n
		case String:
			var s string
			if json.Unmarshal(v, &s) != nil {
				return nil, nil, fmt.Errorf("%s must be a string", p.Name)
			}
			if p.normalize != nil {
				s = p.normalize(s)
			}
			if err := p.validString(s); err != nil {
				return nil, nil, err
			}
			args[p.Name] = s
			if p.namespaceOf != nil {
				if ns := p.namespaceOf(s); ns != "" {
					namespaces = append(namespaces, ns)
				}
			}
		}
	}
	return args, namespaces, nil
}

func (p Param) validString(s string) error {
	if len(p.Enum) > 0 {
		for _, e := range p.Enum {
			if s == e {
				return nil
			}
		}
		return fmt.Errorf("%s must be one of %s", p.Name, strings.Join(p.Enum, ", "))
	}
	if s == "" || len(s) > p.MaxLen || (p.pattern != nil && !p.pattern.MatchString(s)) {
		return fmt.Errorf("%s is not valid: %s", p.Name, strings.ToLower(p.Description[:1])+p.Description[1:])
	}
	if p.check != nil {
		if err := p.check(s); err != nil {
			return fmt.Errorf("%s is not valid: %s", p.Name, evidence.SafeText(err.Error(), 160))
		}
	}
	return nil
}

func (d Definition) argList() string {
	if len(d.Params) == 0 {
		return "no arguments"
	}
	var names []string
	for _, p := range d.Params {
		names = append(names, p.Name)
	}
	return strings.Join(names, ", ")
}

// quoteName shows a model-written name only when it is a plain word.
func quoteName(s string) string {
	if len(s) <= 40 && regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(s) {
		return strconv.Quote(s)
	}
	return "(not shown: not a plain word)"
}

// registry holds every tool: the built-in ones and those Register adds.
var (
	regMu    sync.RWMutex
	registry []Definition
)

// Planned are tool names reserved for read-only tools not in the closed
// list yet: SLO and SLA status and rightsizing, which query Prometheus,
// and a tool never leaves the question's own data. Ask slo/burn,
// sla/risk or workload/rightsize for them instead.
var Planned = []string{"k8g_slo_status", "k8g_sla_status", "k8g_rightsize"}

// Register adds a read-only tool. Its name must start with k8g_, be
// unused, and every argument must be bounded; a tool that writes, runs a
// program, reads files, Secrets or credentials, or calls the API server
// directly must never be registered. It is meant for init functions of
// the packages that own such data.
func Register(d Definition) error {
	if err := d.valid(); err != nil {
		return err
	}
	regMu.Lock()
	defer regMu.Unlock()
	for _, r := range registry {
		if r.Name == d.Name {
			return fmt.Errorf("tool %s is already registered", d.Name)
		}
	}
	registry = append(registry, d)
	return nil
}

// MustRegister is Register for init functions.
func MustRegister(d Definition) {
	if err := Register(d); err != nil {
		panic("aitools: " + err.Error())
	}
}

// forbiddenWords may not be a word of a tool name: a tool that writes,
// approves, executes or serves is never an AI tool.
var forbiddenWords = set("apply", "approve", "approval", "delete", "exec", "execute", "write", "patch", "scale", "restart", "remediate", "remediation", "secret", "secrets", "token", "tokens", "kubeconfig", "shell", "run", "serve", "server", "watch", "raw", "file", "files", "create", "update", "edit", "kubectl", "command", "http", "fetch")

func set(words ...string) map[string]bool {
	m := map[string]bool{}
	for _, w := range words {
		m[w] = true
	}
	return m
}

func (d Definition) valid() error {
	if !toolNameShape.MatchString(d.Name) {
		return fmt.Errorf("tool name %q must match %s", d.Name, toolNameShape)
	}
	for _, w := range strings.Split(d.Name, "_") {
		if forbiddenWords[w] {
			return fmt.Errorf("tool name %s names a forbidden operation (%s): AI tools only read", d.Name, w)
		}
	}
	if d.Description == "" || d.Command == "" || d.Run == nil {
		return fmt.Errorf("tool %s needs a description, the k8g command that shows the same data and a Run function", d.Name)
	}
	seen := map[string]bool{}
	for _, p := range d.Params {
		if !regexp.MustCompile(`^[a-z][a-zA-Z0-9]{0,30}$`).MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("tool %s: bad or repeated argument name %q", d.Name, p.Name)
		}
		seen[p.Name] = true
		switch {
		case p.Kind == Integer && p.Min <= p.Max && p.Max > 0:
		case p.Kind == String && len(p.Enum) > 0:
		case p.Kind == String && p.pattern != nil && p.MaxLen > 0 && p.MaxLen <= 512:
		default:
			return fmt.Errorf("tool %s: argument %s must be a bounded integer, an enum or a string with a pattern and a length bound", d.Name, p.Name)
		}
	}
	return nil
}

// Catalog returns every registered tool, built-in first, in order.
func Catalog() []Definition {
	regMu.RLock()
	defer regMu.RUnlock()
	return append([]Definition(nil), registry...)
}

// lookup finds a registered tool.
func lookup(name string) (Definition, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	for _, d := range registry {
		if d.Name == name {
			return d, true
		}
	}
	return Definition{}, false
}

// StringParam is a bounded string argument for tools other packages
// register: pattern and maxLen are required.
func StringParam(name, description string, required bool, pattern *regexp.Regexp, maxLen int) Param {
	return Param{Name: name, Kind: String, Required: required, Description: description, pattern: pattern, MaxLen: maxLen}
}

// EnumParam is an argument with a fixed set of values.
func EnumParam(name, description string, required bool, values ...string) Param {
	return Param{Name: name, Kind: String, Required: required, Description: description, Enum: values}
}

// IntParam is a bounded integer argument.
func IntParam(name, description string, required bool, min, max, def int) Param {
	p := Param{Name: name, Kind: Integer, Required: required, Description: description, Min: min, Max: max}
	if !required {
		p.Default = def
	}
	return p
}

// TargetParam is the [namespace/]kind/name argument, deny-checked by
// its namespace.
func TargetParam(required bool, what string) Param { return targetParam(required, what) }
