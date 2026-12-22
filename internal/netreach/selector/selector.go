// Package selector parses Calico selector expressions, rewrites their label
// keys and values with the evidence hash, and evaluates them with
// three-valued logic against labels that may be only partly known.
//
// Supported syntax: all(), global(), has(k), k == 'v', k != 'v',
// k in {'a', 'b'}, k not in {...}, k contains 's', k starts with 's',
// k ends with 's', !, &&, || and parentheses. The substring operators cannot
// be evaluated against hashed values, so Hashed rejects them.
package selector

import (
	"fmt"
	"sort"
	"strings"
)

// State is a three-valued truth value.
type State int8

const (
	No State = iota
	Yes
	Unknown
)

func FromBool(b bool) State {
	if b {
		return Yes
	}
	return No
}

func And(a, b State) State {
	switch {
	case a == No || b == No:
		return No
	case a == Yes && b == Yes:
		return Yes
	default:
		return Unknown
	}
}

func Or(a, b State) State {
	switch {
	case a == Yes || b == Yes:
		return Yes
	case a == No && b == No:
		return No
	default:
		return Unknown
	}
}

func Not(a State) State {
	switch a {
	case Yes:
		return No
	case No:
		return Yes
	default:
		return Unknown
	}
}

// Expr is a parsed selector. Op is one of all, global, has, ==, !=, in,
// notin, contains, starts, ends, !, && or ||.
type Expr struct {
	Op     string
	Key    string
	Values []string
	Kids   []*Expr
}

// Labels looks a key up: known is false when the evidence cannot tell
// whether the label exists or what its value is.
type Labels func(key string) (value string, present, known bool)

const (
	maxLength = 1024
	maxDepth  = 100
)

// All is the selector matching everything.
var All = &Expr{Op: "all"}

// Parse parses a Calico selector. An empty string is all().
func Parse(s string) (*Expr, error) {
	if len(s) > maxLength {
		return nil, fmt.Errorf("selector longer than %d characters", maxLength)
	}
	p := &parser{in: s}
	p.skip()
	if p.pos == len(p.in) {
		return All, nil
	}
	e, err := p.or(0)
	if err != nil {
		return nil, err
	}
	p.skip()
	if p.pos != len(p.in) {
		return nil, fmt.Errorf("unexpected %q at offset %d", p.in[p.pos:], p.pos)
	}
	return e, nil
}

type parser struct {
	in  string
	pos int
}

func (p *parser) skip() {
	for p.pos < len(p.in) && strings.ContainsRune(" \t\r\n", rune(p.in[p.pos])) {
		p.pos++
	}
}

// accept consumes tok when it comes next. Word tokens must not be followed
// by a key character, so "in" does not match the start of "index".
func (p *parser) accept(tok string) bool {
	p.skip()
	if !strings.HasPrefix(p.in[p.pos:], tok) {
		return false
	}
	end := p.pos + len(tok)
	if isKeyChar(tok[len(tok)-1]) && end < len(p.in) && isKeyChar(p.in[end]) {
		return false
	}
	p.pos = end
	return true
}

func isKeyChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '/' || c == '-'
}

func (p *parser) key() (string, error) {
	p.skip()
	start := p.pos
	for p.pos < len(p.in) && isKeyChar(p.in[p.pos]) {
		p.pos++
	}
	if start == p.pos {
		return "", fmt.Errorf("expected a label key at offset %d", start)
	}
	return p.in[start:p.pos], nil
}

func (p *parser) value() (string, error) {
	p.skip()
	if p.pos >= len(p.in) || (p.in[p.pos] != '"' && p.in[p.pos] != '\'') {
		return "", fmt.Errorf("expected a quoted value at offset %d", p.pos)
	}
	quote := p.in[p.pos]
	end := strings.IndexByte(p.in[p.pos+1:], quote)
	if end < 0 {
		return "", fmt.Errorf("unterminated string at offset %d", p.pos)
	}
	v := p.in[p.pos+1 : p.pos+1+end]
	p.pos += end + 2
	return v, nil
}

func (p *parser) or(depth int) (*Expr, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("selector nested deeper than %d", maxDepth)
	}
	left, err := p.and(depth)
	if err != nil {
		return nil, err
	}
	for p.accept("||") {
		right, err := p.and(depth)
		if err != nil {
			return nil, err
		}
		left = &Expr{Op: "||", Kids: []*Expr{left, right}}
	}
	return left, nil
}

func (p *parser) and(depth int) (*Expr, error) {
	left, err := p.unary(depth)
	if err != nil {
		return nil, err
	}
	for p.accept("&&") {
		right, err := p.unary(depth)
		if err != nil {
			return nil, err
		}
		left = &Expr{Op: "&&", Kids: []*Expr{left, right}}
	}
	return left, nil
}

func (p *parser) unary(depth int) (*Expr, error) {
	switch {
	case p.accept("!"):
		e, err := p.unary(depth + 1)
		if err != nil {
			return nil, err
		}
		return &Expr{Op: "!", Kids: []*Expr{e}}, nil
	case p.accept("("):
		e, err := p.or(depth + 1)
		if err != nil {
			return nil, err
		}
		if !p.accept(")") {
			return nil, fmt.Errorf("expected ')' at offset %d", p.pos)
		}
		return e, nil
	case p.accept("all"):
		return p.call("all")
	case p.accept("global"):
		return p.call("global")
	case p.accept("has"):
		if !p.accept("(") {
			return nil, fmt.Errorf("expected '(' after has at offset %d", p.pos)
		}
		k, err := p.key()
		if err != nil {
			return nil, err
		}
		if !p.accept(")") {
			return nil, fmt.Errorf("expected ')' at offset %d", p.pos)
		}
		return &Expr{Op: "has", Key: k}, nil
	}
	k, err := p.key()
	if err != nil {
		return nil, err
	}
	var op string
	switch {
	case p.accept("=="):
		op = "=="
	case p.accept("!="):
		op = "!="
	case p.accept("in"):
		op = "in"
	case p.accept("not"):
		if !p.accept("in") {
			return nil, fmt.Errorf("expected 'in' after 'not' at offset %d", p.pos)
		}
		op = "notin"
	case p.accept("contains"):
		op = "contains"
	case p.accept("starts"):
		if !p.accept("with") {
			return nil, fmt.Errorf("expected 'with' at offset %d", p.pos)
		}
		op = "starts"
	case p.accept("ends"):
		if !p.accept("with") {
			return nil, fmt.Errorf("expected 'with' at offset %d", p.pos)
		}
		op = "ends"
	default:
		return nil, fmt.Errorf("expected an operator after %q at offset %d", k, p.pos)
	}
	if op == "in" || op == "notin" {
		values, err := p.set()
		if err != nil {
			return nil, err
		}
		return &Expr{Op: op, Key: k, Values: values}, nil
	}
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	return &Expr{Op: op, Key: k, Values: []string{v}}, nil
}

func (p *parser) call(name string) (*Expr, error) {
	if !p.accept("(") || !p.accept(")") {
		return nil, fmt.Errorf("expected %s() at offset %d", name, p.pos)
	}
	return &Expr{Op: name}, nil
}

func (p *parser) set() ([]string, error) {
	if !p.accept("{") {
		return nil, fmt.Errorf("expected '{' at offset %d", p.pos)
	}
	values := []string{}
	if p.accept("}") {
		return values, nil
	}
	for {
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		values = append(values, v)
		if p.accept("}") {
			return values, nil
		}
		if !p.accept(",") {
			return nil, fmt.Errorf("expected ',' or '}' at offset %d", p.pos)
		}
	}
}

// Hashed returns a copy with every key and value replaced by hash(it). The
// substring operators fail: a hash keeps equality only.
func (e *Expr) Hashed(hash func(string) string) (*Expr, error) {
	out := &Expr{Op: e.Op}
	switch e.Op {
	case "contains", "starts", "ends":
		return nil, fmt.Errorf("operator %q cannot be evaluated on hashed label values", map[string]string{"contains": "contains", "starts": "starts with", "ends": "ends with"}[e.Op])
	}
	if e.Key != "" {
		out.Key = hash(e.Key)
	}
	for _, v := range e.Values {
		out.Values = append(out.Values, hash(v))
	}
	for _, k := range e.Kids {
		h, err := k.Hashed(hash)
		if err != nil {
			return nil, err
		}
		out.Kids = append(out.Kids, h)
	}
	return out, nil
}

// String renders e in Calico syntax; Parse(e.String()) is equivalent to e.
func (e *Expr) String() string {
	switch e.Op {
	case "all", "global":
		return e.Op + "()"
	case "has":
		return "has(" + e.Key + ")"
	case "!":
		return "!" + e.Kids[0].group()
	case "&&", "||":
		return e.Kids[0].group() + " " + e.Op + " " + e.Kids[1].group()
	case "in", "notin":
		quoted := make([]string, len(e.Values))
		for i, v := range e.Values {
			quoted[i] = quote(v)
		}
		op := map[string]string{"in": " in ", "notin": " not in "}[e.Op]
		return e.Key + op + "{" + strings.Join(quoted, ", ") + "}"
	default:
		op := map[string]string{"==": " == ", "!=": " != ", "contains": " contains ", "starts": " starts with ", "ends": " ends with "}[e.Op]
		return e.Key + op + quote(e.Values[0])
	}
}

func (e *Expr) group() string {
	if e.Op == "&&" || e.Op == "||" {
		return "(" + e.String() + ")"
	}
	return e.String()
}

func quote(v string) string {
	if strings.Contains(v, "'") {
		return `"` + v + `"`
	}
	return "'" + v + "'"
}

// Keys lists the label keys e refers to.
func (e *Expr) Keys() []string {
	var out []string
	if e.Key != "" {
		out = append(out, e.Key)
	}
	for _, k := range e.Kids {
		out = append(out, k.Keys()...)
	}
	return out
}

// Eval evaluates e. global() is false: it matches only non-namespaced
// resources, never a Pod or its namespace. != and not in match an absent
// label, as in Calico.
func (e *Expr) Eval(labels Labels) State {
	switch e.Op {
	case "all":
		return Yes
	case "global":
		return No
	case "!":
		return Not(e.Kids[0].Eval(labels))
	case "&&":
		return And(e.Kids[0].Eval(labels), e.Kids[1].Eval(labels))
	case "||":
		return Or(e.Kids[0].Eval(labels), e.Kids[1].Eval(labels))
	}
	value, present, known := labels(e.Key)
	if !known {
		return Unknown
	}
	switch e.Op {
	case "has":
		return FromBool(present)
	case "==", "in":
		return FromBool(present && contains(e.Values, value))
	case "!=", "notin":
		return FromBool(!present || !contains(e.Values, value))
	case "contains":
		return FromBool(present && strings.Contains(value, e.Values[0]))
	case "starts":
		return FromBool(present && strings.HasPrefix(value, e.Values[0]))
	case "ends":
		return FromBool(present && strings.HasSuffix(value, e.Values[0]))
	}
	return Unknown
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Requirement is one Kubernetes LabelSelector matchExpressions entry.
type Requirement struct {
	Key      string
	Operator string
	Values   []string
}

// FromLabelSelector converts a Kubernetes LabelSelector to an expression:
// matchLabels become ==, In/NotIn become in/not in (NotIn matches an absent
// key in both), Exists/DoesNotExist become has()/!has(). An empty selector
// is all().
func FromLabelSelector(matchLabels map[string]string, exprs []Requirement) (*Expr, error) {
	var terms []*Expr
	keys := make([]string, 0, len(matchLabels))
	for k := range matchLabels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		terms = append(terms, &Expr{Op: "==", Key: k, Values: []string{matchLabels[k]}})
	}
	for _, r := range exprs {
		switch r.Operator {
		case "In":
			terms = append(terms, &Expr{Op: "in", Key: r.Key, Values: r.Values})
		case "NotIn":
			terms = append(terms, &Expr{Op: "notin", Key: r.Key, Values: r.Values})
		case "Exists":
			terms = append(terms, &Expr{Op: "has", Key: r.Key})
		case "DoesNotExist":
			terms = append(terms, &Expr{Op: "!", Kids: []*Expr{{Op: "has", Key: r.Key}}})
		default:
			return nil, fmt.Errorf("unsupported matchExpressions operator %q", r.Operator)
		}
	}
	if len(terms) == 0 {
		return All, nil
	}
	e := terms[0]
	for _, t := range terms[1:] {
		e = &Expr{Op: "&&", Kids: []*Expr{e, t}}
	}
	return e, nil
}
