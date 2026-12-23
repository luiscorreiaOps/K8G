// Package localrules evaluates a cluster's local declarative rules: checks
// that teach K8G about one cluster without a release. A rule is data, not
// code: it compares fields of the minimized evidence K8G already collected
// (no regular expressions, templates or execution), and it can only add
// advisory findings named "local.<name>", at most warning severity. Local
// findings never suppress or lower a built-in finding, never select a typed
// runbook or remediation operation and never reach a model prompt (see
// runbook.Advisory). Every rule expires.
package localrules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"k8s.io/apimachinery/pkg/util/validation"
)

// SchemaVersion is the only accepted rules file version.
const SchemaVersion = "k8g.io/local-rules/v1alpha1"

// Limits on a rules file. They bound evaluation cost: at most
// MaxRules*MaxConditions*(MaxWhere+1) comparisons per object.
const (
	MaxFileBytes      = 1 << 20
	MaxRules          = 200
	MaxConditions     = 16
	MaxWhere          = 8
	MaxValues         = 64
	MaxValueBytes     = 253
	MaxPathSegments   = 6
	MaxLifetime       = 180 * 24 * time.Hour
	MaxExplanation    = 512
	MaxNextSteps      = 5
	MaxNextStep       = 256
	MaxDescription    = 256
	MaxFindingsByRule = 100
	MaxFindings       = 500
	maxClockSkew      = 24 * time.Hour
)

var (
	idPattern      = regexp.MustCompile(`^local\.[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$`)
	segmentPattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,63}(\[\])?$`)
	kindPattern    = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}$`)
	// labelKeyPattern is a Kubernetes label key: optional DNS prefix and a
	// name of at most 63 characters.
	labelKeyPattern = regexp.MustCompile(`^([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
)

// File is a rules file.
type File struct {
	SchemaVersion string `json:"schemaVersion"`
	// Cluster, when set, is the identity of the cluster the rules were
	// written for (domain.Bundle's cluster: the SHA-256 of its API endpoint
	// and CA); they are not evaluated on any other cluster.
	Cluster string `json:"cluster,omitempty"`
	Rules   []Rule `json:"rules"`
}

// Rule is one local check.
type Rule struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Severity    string      `json:"severity"`
	Created     string      `json:"created"`
	Expires     string      `json:"expires"`
	Match       Match       `json:"match"`
	When        []Condition `json:"when"`
	Explanation string      `json:"explanation"`
	NextSteps   []string    `json:"nextSteps,omitempty"`
}

// Match selects the objects a rule looks at.
type Match struct {
	Kind       string   `json:"kind"`
	APIVersion string   `json:"apiVersion,omitempty"`
	Namespaces []string `json:"namespaces,omitempty"`
}

// Condition compares the values at Field with the operator Op. Field is a
// dot path of the evidence's JSON names; a segment ending in "[]" visits
// every element of a list. "labels.<key>" tests a label by its plaintext
// key and value, compared by hash because labels are stored hashed. With
// Op "any", Field names a list and Where must hold for one element.
type Condition struct {
	Field  string      `json:"field"`
	Op     string      `json:"op"`
	Value  *string     `json:"value,omitempty"`
	Values []string    `json:"values,omitempty"`
	Number *float64    `json:"number,omitempty"`
	Where  []Condition `json:"where,omitempty"`
}

// Operators. Positive operators hold when any value at the path satisfies
// them; ne and notIn hold when none does (also when the field is absent).
// Absent covers fields K8G omits when empty, zero or false.
const (
	OpEq     = "eq"
	OpNe     = "ne"
	OpIn     = "in"
	OpNotIn  = "notIn"
	OpPrefix = "prefix"
	OpExists = "exists"
	OpAbsent = "absent"
	OpGt     = "gt"
	OpGte    = "gte"
	OpLt     = "lt"
	OpLte    = "lte"
	OpAny    = "any"
)

// Set is a validated rules file, or several merged, ready to evaluate.
// Every rule keeps the cluster pin of the file it came from: merging an
// unpinned file with one pinned to a cluster never pins the unpinned rules.
type Set struct {
	// Cluster is the pin every rule shares; it is empty when the rules are
	// unpinned, or pinned to different clusters (see Merge). Evaluation
	// uses each rule's own pin, not this field.
	Cluster string
	Digest  string
	rules   []compiled
}

type compiled struct {
	Rule
	// cluster is the rule's pin: the cluster identity of its file, or
	// empty when it runs on any cluster.
	cluster          string
	version          string
	created, expires time.Time
	namespaces       map[string]bool
	when             []cond
}

type cond struct {
	path    []segment
	label   string // hashed label key, for labels.<key>
	op      string
	strs    map[string]bool
	str     string
	number  float64
	where   []cond
	display string
}

type segment struct {
	name string
	list bool
}

// Parse decodes and validates a rules file. now bounds the creation time
// (a rule cannot be created in the future). Expired rules are kept: Apply
// skips them and says so, so an expired file never fails a scan.
func Parse(raw []byte, now time.Time) (*Set, error) {
	if len(raw) > MaxFileBytes {
		return nil, fmt.Errorf("rules file is larger than %d bytes", MaxFileBytes)
	}
	var f File
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("rules file is not valid JSON for %s: %w", SchemaVersion, err)
	}
	if dec.More() {
		return nil, errors.New("rules file has data after its JSON object")
	}
	if f.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("rules file schemaVersion must be %q", SchemaVersion)
	}
	if len(f.Cluster) > MaxValueBytes || f.Cluster != evidence.Safe(f.Cluster) {
		return nil, errors.New("cluster must be a cluster identity of at most 253 printable characters")
	}
	if len(f.Rules) == 0 || len(f.Rules) > MaxRules {
		return nil, fmt.Errorf("rules file must have 1 to %d rules", MaxRules)
	}
	s := &Set{Cluster: f.Cluster, Digest: domain.Hash(f)}
	seen := map[string]bool{}
	for i, r := range f.Rules {
		c, err := compile(r, now)
		if err != nil {
			id := r.ID
			if !idPattern.MatchString(id) {
				id = fmt.Sprintf("#%d", i+1)
			}
			return nil, fmt.Errorf("rule %s: %w", id, err)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("rule %s is defined twice", r.ID)
		}
		seen[r.ID] = true
		c.cluster = f.Cluster
		s.rules = append(s.rules, c)
	}
	return s, nil
}

// Len is the number of rules.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

// IDs lists the rule IDs in file order.
func (s *Set) IDs() []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s.rules))
	for i, r := range s.rules {
		out[i] = r.ID
	}
	return out
}

func compile(r Rule, now time.Time) (compiled, error) {
	c := compiled{Rule: r}
	if !idPattern.MatchString(r.ID) || !strings.HasPrefix(r.ID, runbook.LocalRulePrefix) {
		return c, errors.New(`id must be "local." followed by 1-48 lowercase letters, digits or "-"`)
	}
	if r.Severity != "info" && r.Severity != "warning" {
		return c, errors.New("severity must be info or warning (local rules never report critical)")
	}
	if d := evidence.SafeText(r.Description, MaxDescription); d == "" || d != r.Description {
		return c, fmt.Errorf("description must be plain text of at most %d characters", MaxDescription)
	}
	var err error
	if c.created, err = time.Parse(time.RFC3339, r.Created); err != nil {
		return c, errors.New("created must be an RFC 3339 time")
	}
	if c.expires, err = time.Parse(time.RFC3339, r.Expires); err != nil {
		return c, errors.New("expires must be an RFC 3339 time")
	}
	if c.created.After(now.Add(maxClockSkew)) {
		return c, errors.New("created is in the future")
	}
	if !c.expires.After(c.created) || c.expires.Sub(c.created) > MaxLifetime {
		return c, fmt.Errorf("expires must be after created and at most %d days later", int(MaxLifetime.Hours()/24))
	}
	if !kindPattern.MatchString(r.Match.Kind) {
		return c, errors.New("match.kind must be a Kubernetes kind such as Pod")
	}
	if len(r.Match.APIVersion) > MaxValueBytes || strings.ContainsAny(r.Match.APIVersion, " \t\n*") {
		return c, errors.New("match.apiVersion is invalid")
	}
	if len(r.Match.Namespaces) > MaxValues {
		return c, fmt.Errorf("match.namespaces has more than %d entries", MaxValues)
	}
	if len(r.Match.Namespaces) > 0 {
		c.namespaces = map[string]bool{}
		for _, ns := range r.Match.Namespaces {
			if len(validation.IsDNS1123Label(ns)) > 0 {
				return c, fmt.Errorf("match.namespaces: %q is not a namespace name", evidence.Safe(ns))
			}
			c.namespaces[ns] = true
		}
	}
	if len(r.When) == 0 || len(r.When) > MaxConditions {
		return c, fmt.Errorf("when must have 1 to %d conditions", MaxConditions)
	}
	for i, w := range r.When {
		cc, err := compileCond(w, true)
		if err != nil {
			return c, fmt.Errorf("when[%d]: %w", i, err)
		}
		c.when = append(c.when, cc)
	}
	if e := evidence.SafeText(r.Explanation, MaxExplanation); e == "" || e != r.Explanation {
		return c, fmt.Errorf("explanation must be plain text of 1 to %d characters, without secrets or control characters", MaxExplanation)
	}
	if len(r.NextSteps) > MaxNextSteps {
		return c, fmt.Errorf("at most %d nextSteps", MaxNextSteps)
	}
	for _, step := range r.NextSteps {
		if s := evidence.SafeText(step, MaxNextStep); s == "" || s != step {
			return c, fmt.Errorf("each next step must be plain text of 1 to %d characters", MaxNextStep)
		}
	}
	c.version = "local-rules/" + domain.Hash(r)[:12]
	return c, nil
}

func compileCond(w Condition, top bool) (cond, error) {
	c := cond{op: w.Op}
	if w.Field == "" || len(w.Field) > 256 {
		return c, errors.New("field is required")
	}
	c.display = w.Field
	if key, ok := strings.CutPrefix(w.Field, "labels."); ok && top {
		if !labelKeyPattern.MatchString(key) {
			return c, fmt.Errorf("labels.%s: not a label key", evidence.Safe(key))
		}
		c.label = domain.Hash(key)
		switch w.Op {
		case OpExists, OpAbsent, OpEq, OpNe, OpIn, OpNotIn:
		default:
			return c, fmt.Errorf("op %q is not allowed on a label (exists, absent, eq, ne, in, notIn)", evidence.Safe(w.Op))
		}
	} else {
		parts := strings.Split(w.Field, ".")
		if len(parts) > MaxPathSegments {
			return c, fmt.Errorf("field has more than %d segments", MaxPathSegments)
		}
		for _, p := range parts {
			if !segmentPattern.MatchString(p) {
				return c, fmt.Errorf("field segment %q is invalid", evidence.Safe(p))
			}
			name, list := strings.CutSuffix(p, "[]")
			if name == "labels" || name == "selector" {
				return c, errors.New(`labels are tested with "labels.<key>"; selectors are hashed and cannot be tested`)
			}
			c.path = append(c.path, segment{name: name, list: list})
		}
	}
	hasValue, hasValues, hasNumber := w.Value != nil, len(w.Values) > 0, w.Number != nil
	need := func(v, vs, n bool) error {
		if hasValue != v || hasValues != vs || hasNumber != n || (len(w.Where) > 0 && w.Op != OpAny) {
			return fmt.Errorf("op %s takes %s", w.Op, map[[3]bool]string{{true, false, false}: "value", {false, true, false}: "values", {false, false, true}: "number", {false, false, false}: "no operand"}[[3]bool{v, vs, n}])
		}
		return nil
	}
	hash := func(s string) string {
		if c.label != "" {
			return domain.Hash(s)
		}
		return s
	}
	switch w.Op {
	case OpEq, OpNe, OpPrefix:
		if err := need(true, false, false); err != nil {
			return c, err
		}
		if len(*w.Value) > MaxValueBytes || *w.Value != evidence.Safe(*w.Value) {
			return c, errors.New("value must be printable text of at most 253 bytes")
		}
		c.str = hash(*w.Value)
	case OpIn, OpNotIn:
		if err := need(false, true, false); err != nil {
			return c, err
		}
		if len(w.Values) > MaxValues {
			return c, fmt.Errorf("at most %d values", MaxValues)
		}
		c.strs = map[string]bool{}
		for _, v := range w.Values {
			if len(v) > MaxValueBytes || v != evidence.Safe(v) {
				return c, errors.New("each value must be printable text of at most 253 bytes")
			}
			c.strs[hash(v)] = true
		}
	case OpGt, OpGte, OpLt, OpLte:
		if err := need(false, false, true); err != nil {
			return c, err
		}
		if math.IsNaN(*w.Number) || math.IsInf(*w.Number, 0) {
			return c, errors.New("number must be finite")
		}
		c.number = *w.Number
	case OpExists, OpAbsent:
		if err := need(false, false, false); err != nil {
			return c, err
		}
	case OpAny:
		if !top {
			return c, errors.New(`"any" cannot be nested`)
		}
		if hasValue || hasValues || hasNumber || len(w.Where) == 0 || len(w.Where) > MaxWhere {
			return c, fmt.Errorf(`op any takes 1 to %d "where" conditions and no operand`, MaxWhere)
		}
		if len(c.path) == 0 || !c.path[len(c.path)-1].list {
			return c, errors.New(`op any needs a list field ending in "[]"`)
		}
		for i, sub := range w.Where {
			sc, err := compileCond(sub, false)
			if err != nil {
				return c, fmt.Errorf("where[%d]: %w", i, err)
			}
			c.where = append(c.where, sc)
		}
	default:
		return c, fmt.Errorf("unknown op %q", evidence.Safe(w.Op))
	}
	return c, nil
}

// Merge combines rule sets (a hand-written file and learned packs). No rule
// ID may repeat. Each rule keeps its own cluster pin: unpinned rules still
// run on every cluster, pinned ones only on theirs.
func Merge(sets ...*Set) (*Set, error) {
	out := &Set{}
	seen := map[string]bool{}
	var digests []string
	for _, s := range sets {
		if s == nil {
			continue
		}
		for _, r := range s.rules {
			if seen[r.ID] {
				return nil, fmt.Errorf("rule %s is defined in more than one place", r.ID)
			}
			seen[r.ID] = true
			out.rules = append(out.rules, r)
		}
		digests = append(digests, s.Digest)
	}
	if len(out.rules) == 0 {
		return nil, nil
	}
	if len(out.rules) > MaxRules {
		return nil, fmt.Errorf("more than %d rules in total", MaxRules)
	}
	out.Digest = domain.Hash(digests)
	if len(digests) == 1 {
		out.Digest = digests[0]
	}
	out.Cluster = sharedPin(out.rules)
	return out, nil
}

// sharedPin is the cluster pin every rule has, or empty when they differ
// or any rule is unpinned.
func sharedPin(rules []compiled) string {
	if len(rules) == 0 {
		return ""
	}
	pin := rules[0].cluster
	for _, r := range rules[1:] {
		if r.cluster != pin {
			return ""
		}
	}
	return pin
}

// Without returns s minus the rules whose IDs are listed, and the IDs it
// did not find.
func (s *Set) Without(ids []string) (*Set, []string) {
	if s == nil || len(ids) == 0 {
		return s, ids
	}
	drop := map[string]bool{}
	for _, id := range ids {
		drop[id] = true
	}
	out := &Set{Digest: s.Digest}
	for _, r := range s.rules {
		if drop[r.ID] {
			delete(drop, r.ID)
			continue
		}
		out.rules = append(out.rules, r)
	}
	out.Cluster = sharedPin(out.rules)
	var missing []string
	for _, id := range ids {
		if drop[id] {
			missing = append(missing, id)
		}
	}
	if len(out.rules) == 0 {
		return nil, missing
	}
	return out, missing
}

// Kind is a resource kind rules match.
type Kind struct{ APIVersion, Kind string }

// Kinds lists the distinct kinds s's rules match, in rule order.
func (s *Set) Kinds() []Kind {
	if s == nil {
		return nil
	}
	seen := map[Kind]bool{}
	var out []Kind
	for _, r := range s.rules {
		k := Kind{r.Match.APIVersion, r.Match.Kind}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}
