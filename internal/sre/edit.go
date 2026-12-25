package sre

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v3"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Kinds of declaration an edit changes.
const (
	KindSLO = "slo"
	KindSLA = "sla"
)

// Edit outcomes.
const (
	EditAdded     = "added"
	EditUpdated   = "updated"
	EditRemoved   = "removed"
	EditUnchanged = "unchanged"
)

// MaxChangedFields bounds the fields an edit result lists.
const MaxChangedFields = 20

// Edit is one change to a declarations file (--sre-file): declare an SLO
// or an SLA (added, or replacing the one of the same name, or the one
// named Replaces to rename it), or remove one by name. 'k8g slo set',
// 'slo remove', 'sla set', 'sla remove' and the console change the file
// only through ApplyEdit.
type Edit struct {
	SLO *SLO
	SLA *SLA
	// Replaces is the name of the declaration a set replaces when the
	// name changes; empty keeps the name.
	Replaces string
	// Remove names the declaration to remove, of kind RemoveKind (slo or
	// sla).
	Remove     string
	RemoveKind string
	// Was is what the edit started from: the Fingerprint of the
	// declaration it changes or removes as it was read then, or of nil
	// when it adds one. When set, an edit of a declaration that changed,
	// appeared or went away in the meantime (another terminal, the
	// console, an editor) is refused instead of undoing that change.
	Was []byte
}

// Fingerprint is a declaration's identity for Edit.Was: its JSON, "null"
// for none.
func Fingerprint(v any) []byte {
	if v == nil {
		return []byte("null")
	}
	return mustJSON(v)
}

// stale refuses an edit whose declaration is no longer what it was read
// as.
func stale(d Declarations, e Edit) error {
	if e.Was == nil {
		return nil
	}
	kind, name := e.RemoveKind, e.Remove
	switch {
	case e.SLO != nil:
		kind, name = KindSLO, e.SLO.Name
	case e.SLA != nil:
		kind, name = KindSLA, e.SLA.Name
	}
	if e.Replaces != "" {
		name = e.Replaces
	}
	var cur any
	if kind == KindSLO {
		if s, ok := d.FindSLO(name); ok {
			cur = s
		}
	} else if a, ok := d.FindSLA(name); ok {
		cur = a
	}
	if bytes.Equal(Fingerprint(cur), e.Was) {
		return nil
	}
	what := "changed"
	switch {
	case cur == nil:
		what = "was removed"
	case bytes.Equal(e.Was, []byte("null")):
		what = "was added"
	}
	return fmt.Errorf("%s %q %s in the file after this edit started (another terminal, the console or an editor); nothing was written: read it again and redo the change", kind, evidence.Safe(name), what)
}

// EditResult is what an edit did.
type EditResult struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Action string `json:"action"`
	// Changed are the fields that changed (objective, sli.ratio.good),
	// at most MaxChangedFields; References are the SLAs whose SLO names
	// a rename changed.
	Changed    []string `json:"changed,omitempty"`
	References []string `json:"references,omitempty"`
}

// ApplyEdit applies e to the declarations file raw (empty for a new file)
// and returns the new file, its declarations and what changed. The file
// must be valid before and is checked as a whole after: an edit never
// writes a file that 'k8g slo validate' would refuse. A YAML file keeps
// its comments, its order and the style of what did not change; a JSON
// file is written indented. References from an SLA to an SLO declared in
// --config are checked by Resolve, after.
func ApplyEdit(raw []byte, source string, e Edit) ([]byte, Declarations, EditResult, error) {
	var res EditResult
	empty := len(bytes.TrimSpace(raw)) == 0
	cur := Declarations{APIVersion: DeclarationsVersion}
	if !empty {
		var err error
		if cur, err = ParseDeclarations(raw, source); err != nil {
			return nil, cur, res, fmt.Errorf("%w; fix the file first, then change it here", err)
		}
	}
	next, res, err := applyTo(cur, e)
	if err != nil {
		return nil, cur, res, err
	}
	if res.Action == EditUnchanged {
		return raw, cur, res, nil
	}
	var out []byte
	if !empty && bytes.TrimSpace(raw)[0] == '{' {
		if out, err = json.MarshalIndent(next, "", "  "); err != nil {
			return nil, cur, res, err
		}
		out = append(out, '\n')
	} else if out, err = editYAML(raw, cur, next, res); err != nil {
		return nil, cur, res, err
	}
	got, err := ParseDeclarations(out, source)
	if err != nil {
		return nil, cur, res, err
	}
	// What would be written must read back as exactly the declarations
	// computed: a YAML scalar read as another type would change meaning.
	if a, b := mustJSON(got), mustJSON(next); !bytes.Equal(a, b) {
		return nil, cur, res, errors.New("internal error: the edited file does not read back as the declarations computed; nothing was written")
	}
	return out, got, res, nil
}

// applyTo returns d with e applied.
func applyTo(d Declarations, e Edit) (Declarations, EditResult, error) {
	d.SLOs, d.SLAs = slices.Clone(d.SLOs), slices.Clone(d.SLAs)
	if err := stale(d, e); err != nil {
		return d, EditResult{}, err
	}
	switch {
	case e.Remove != "":
		return remove(d, e.RemoveKind, e.Remove)
	case e.SLO != nil && e.SLA == nil:
		s := *e.SLO
		if err := s.Validate(); err != nil {
			return d, EditResult{}, err
		}
		res := EditResult{Kind: KindSLO, Name: s.Name}
		at, err := position(names(d.SLOs, func(x SLO) string { return x.Name }), "slo", s.Name, e.Replaces)
		if err != nil {
			return d, res, err
		}
		if at < 0 {
			if len(d.SLOs) >= MaxSLOs {
				return d, res, fmt.Errorf("the file has %d SLOs, the limit per file: remove one before adding another, or declare it in another file", len(d.SLOs))
			}
			d.SLOs = append(d.SLOs, s)
			res.Action = EditAdded
			return d, res, nil
		}
		old := d.SLOs[at]
		d.SLOs[at] = s
		res.Action, res.Changed = changed(old, s)
		if old.Name != s.Name {
			for i, a := range d.SLAs {
				hit := false
				a.Availability = slices.Clone(a.Availability)
				for j, c := range a.Availability {
					if k := slices.Index(c.SLOs, old.Name); k >= 0 {
						c.SLOs = slices.Clone(c.SLOs)
						c.SLOs[k] = s.Name
						a.Availability[j] = c
						hit = true
					}
				}
				if hit {
					d.SLAs[i] = a
					res.References = append(res.References, a.Name)
				}
			}
		}
		return d, res, nil
	case e.SLA != nil && e.SLO == nil:
		a := *e.SLA
		if err := a.Validate(); err != nil {
			return d, EditResult{}, err
		}
		res := EditResult{Kind: KindSLA, Name: a.Name}
		at, err := position(names(d.SLAs, func(x SLA) string { return x.Name }), "sla", a.Name, e.Replaces)
		if err != nil {
			return d, res, err
		}
		if at < 0 {
			if len(d.SLAs) >= MaxSLAs {
				return d, res, fmt.Errorf("the file has %d SLAs, the limit per file: remove one before adding another, or declare it in another file", len(d.SLAs))
			}
			d.SLAs = append(d.SLAs, a)
			res.Action = EditAdded
			return d, res, nil
		}
		old := d.SLAs[at]
		d.SLAs[at] = a
		res.Action, res.Changed = changed(old, a)
		return d, res, nil
	}
	return d, EditResult{}, errors.New("an edit declares one SLO or one SLA, or removes one")
}

func names[T any](xs []T, name func(T) string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = name(x)
	}
	return out
}

// position is the index of the declaration a set replaces, -1 to add one.
// Renaming (replaces set) needs the old name to exist and the new one to
// be free.
func position(have []string, kind, name, replaces string) (int, error) {
	if replaces == "" || replaces == name {
		return slices.Index(have, name), nil
	}
	at := slices.Index(have, replaces)
	if at < 0 {
		return -1, fmt.Errorf("no %s named %q to rename", kind, evidence.Safe(replaces))
	}
	if slices.Contains(have, name) {
		return -1, fmt.Errorf("%s %q is already declared: choose another name", kind, evidence.Safe(name))
	}
	return at, nil
}

func remove(d Declarations, kind, name string) (Declarations, EditResult, error) {
	res := EditResult{Kind: kind, Name: name, Action: EditRemoved}
	switch kind {
	case KindSLO:
		at := slices.IndexFunc(d.SLOs, func(s SLO) bool { return s.Name == name })
		if at < 0 {
			return d, res, fmt.Errorf("no SLO named %q is declared in this file", evidence.Safe(name))
		}
		var users []string
		for _, a := range d.SLAs {
			for _, c := range a.Availability {
				if slices.Contains(c.SLOs, name) && !slices.Contains(users, a.Name) {
					users = append(users, a.Name)
				}
			}
		}
		if len(users) > 0 {
			return d, res, fmt.Errorf("slo %q is used by sla %s: remove it from %s first", evidence.Safe(name), strings.Join(users, ", "), pluralText(len(users), "that SLA", "those SLAs"))
		}
		d.SLOs = slices.Delete(d.SLOs, at, at+1)
	case KindSLA:
		at := slices.IndexFunc(d.SLAs, func(a SLA) bool { return a.Name == name })
		if at < 0 {
			return d, res, fmt.Errorf("no SLA named %q is declared in this file", evidence.Safe(name))
		}
		d.SLAs = slices.Delete(d.SLAs, at, at+1)
	default:
		return d, res, errors.New("remove names an slo or an sla")
	}
	return d, res, nil
}

func pluralText(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// changed compares two declarations field by field.
func changed(old, now any) (string, []string) {
	a, b := flatten(mustJSON(old)), flatten(mustJSON(now))
	var out []string
	for k, v := range b {
		if a[k] != v {
			out = append(out, k)
		}
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return EditUnchanged, nil
	}
	sort.Strings(out)
	out = slices.Compact(out)
	if len(out) > MaxChangedFields {
		out = append(out[:MaxChangedFields], fmt.Sprintf("and %d more", len(out)-MaxChangedFields))
	}
	return EditUpdated, out
}

// flatten turns a JSON document into path to value: objective,
// sli.ratio.good, availability[0].target.
func flatten(raw []byte) map[string]string {
	var v any
	_ = json.Unmarshal(raw, &v)
	out := map[string]string{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, sub := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(p, sub)
			}
		case []any:
			// A list is one field: a change anywhere in it names the list.
			b, _ := json.Marshal(x)
			out[path] = string(b)
		default:
			b, _ := json.Marshal(x)
			out[path] = string(b)
		}
	}
	walk("", v)
	return out
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// editYAML writes next over the YAML file raw, whose declarations are
// cur: only the sequence item res names changes (or is added or
// removed, or an SLA a rename touched); the rest of the file, comments
// included, stays as it was.
func editYAML(raw []byte, cur, next Declarations, res EditResult) ([]byte, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("cannot read the file as YAML: %s", evidence.SafeText(err.Error(), 200))
		}
	}
	if doc.Kind == 0 {
		n, err := toNode(Declarations{APIVersion: DeclarationsVersion})
		if err != nil {
			return nil, err
		}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{n}}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the file is not one YAML mapping")
	}
	root := doc.Content[0]
	if err := syncSeq(root, "slos", toAny(cur.SLOs), toAny(next.SLOs), func(v any) string { return v.(SLO).Name }); err != nil {
		return nil, err
	}
	if err := syncSeq(root, "slas", toAny(cur.SLAs), toAny(next.SLAs), func(v any) string { return v.(SLA).Name }); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func toAny[T any](xs []T) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// syncSeq makes the sequence under key hold now, where it held was:
// items equal to their old version keep their node; changed ones get a
// new node that keeps the old one's comments and styles; removed ones go;
// new ones are appended. An empty sequence removes the key.
func syncSeq(root *yaml.Node, key string, was, now []any, name func(any) string) error {
	if string(mustJSON(was)) == string(mustJSON(now)) {
		return nil
	}
	ki := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key {
			ki = i
		}
	}
	if len(now) == 0 {
		if ki >= 0 {
			root.Content = slices.Delete(root.Content, ki, ki+2)
		}
		return nil
	}
	var seq *yaml.Node
	if ki < 0 {
		seq = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
		at := len(root.Content)
		if key == "slos" {
			// SLOs go before the SLAs that name them.
			for i := 0; i+1 < len(root.Content); i += 2 {
				if root.Content[i].Value == "slas" {
					at = i
				}
			}
		}
		root.Content = slices.Insert(root.Content, at, k, seq)
	} else {
		seq = root.Content[ki+1]
		if seq.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s is not a list", key)
		}
	}
	old := map[string]*yaml.Node{}
	oldVal := map[string]string{}
	for i, v := range was {
		if i < len(seq.Content) {
			old[name(v)] = seq.Content[i]
			oldVal[name(v)] = string(mustJSON(v))
		}
	}
	// Items are matched by position for a rename: the item at the
	// renamed one's place keeps its node's comments.
	byPos := map[int]*yaml.Node{}
	for i := range was {
		if i < len(seq.Content) {
			byPos[i] = seq.Content[i]
		}
	}
	items := make([]*yaml.Node, 0, len(now))
	for i, v := range now {
		n := name(v)
		if node, ok := old[n]; ok && oldVal[n] == string(mustJSON(v)) {
			items = append(items, node)
			continue
		}
		fresh, err := toNode(v)
		if err != nil {
			return err
		}
		prev, ok := old[n]
		if !ok && i < len(was) && byPos[i] != nil {
			if _, stillThere := nameIn(now, name(was[i]), name); !stillThere {
				prev = byPos[i]
			}
		}
		if prev != nil {
			carry(prev, fresh)
		}
		items = append(items, fresh)
	}
	seq.Content = items
	return nil
}

func nameIn(xs []any, n string, name func(any) string) (int, bool) {
	for i, x := range xs {
		if name(x) == n {
			return i, true
		}
	}
	return -1, false
}

// toNode encodes v (through its JSON form, so field names and omitted
// fields are those of the declarations) as a block-style YAML node.
func toNode(v any) (*yaml.Node, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	n := doc.Content[0]
	block(n)
	return n, nil
}

// block turns JSON's flow style and quotes into YAML's block style and
// plain scalars; the encoder quotes a scalar that would read otherwise.
func block(n *yaml.Node) {
	n.Style = 0
	for _, c := range n.Content {
		block(c)
	}
}

// carry gives the new node of a changed item the old one's comments and,
// where the same field is still there, its style (a flow list, a quoted
// string).
func carry(old, now *yaml.Node) {
	if now.HeadComment == "" {
		now.HeadComment = old.HeadComment
	}
	if now.LineComment == "" {
		now.LineComment = old.LineComment
	}
	if now.FootComment == "" {
		now.FootComment = old.FootComment
	}
	if old.Kind != now.Kind {
		return
	}
	switch now.Kind {
	case yaml.MappingNode:
		now.Style |= old.Style & yaml.FlowStyle
		for i := 0; i+1 < len(now.Content); i += 2 {
			for j := 0; j+1 < len(old.Content); j += 2 {
				if old.Content[j].Value == now.Content[i].Value {
					carry(old.Content[j], now.Content[i])
					carry(old.Content[j+1], now.Content[i+1])
				}
			}
		}
	case yaml.SequenceNode:
		now.Style |= old.Style & yaml.FlowStyle
		for i := range min(len(old.Content), len(now.Content)) {
			carry(old.Content[i], now.Content[i])
		}
	case yaml.ScalarNode:
		if old.Tag == "!!str" && now.Tag == "!!str" {
			now.Style = old.Style
		}
	}
}

// DeclarationYAML writes one declaration (an SLO, an SLA, or all of
// them) as YAML in the declarations' field order, as ApplyEdit writes it.
func DeclarationYAML(v any) ([]byte, error) {
	n, err := toNode(v)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
