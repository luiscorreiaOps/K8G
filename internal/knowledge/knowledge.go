// Package knowledge is K8G's versioned domain knowledge pack: one compact
// entry per finding rule, Guardian category and reachability verdict, plus
// the prompt templates the advisory model receives. It gives any
// OpenAI-compatible model the same reference notes without training, and
// it is the single source of the prompts used both at inference and in the
// fine-tuning dataset (internal/aidataset), so the two cannot drift.
//
// The pack is reference data for a model that is advisory only: nothing in
// it decides severity, remediation or permissions.
package knowledge

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

//go:embed pack.json
var packJSON []byte

// Query names used by Entry.Queries, one per compiled planner operation
// (see QueryForOperation).
const (
	QueryEvents   = "events"
	QueryStatus   = "status"
	QueryTopology = "topology"
)

// Entry is the knowledge about one rule. Rule is an exact ID, or a family
// ending in "*" that matches any ID with that prefix (for IDs derived from
// external rule names, such as "falco:*").
type Entry struct {
	Rule     string   `json:"rule"`
	Source   string   `json:"source"`
	Meaning  string   `json:"meaning"`
	Causes   []string `json:"causes"`
	Evidence string   `json:"evidence"`
	Checks   []string `json:"checks"`
	// Queries ranks the planner's read-only queries from most to least
	// informative for this rule. Empty means the rule is not investigated
	// through the planner.
	Queries []string `json:"queries"`
	// Keywords are terms a useful free-text note about this rule tends to
	// mention; the evaluation harness uses them as a weak relevance check.
	Keywords []string `json:"keywords,omitempty"`
}

// Prompts are the versioned system prompt templates. ChooseSystem
// expands {count} and {labels}.
type Prompts struct {
	ChooseSystem  string `json:"chooseSystem"`
	ExplainSystem string `json:"explainSystem"`
	// RoutineSystem names a learned hourly routine in an operator's words.
	RoutineSystem string `json:"routineSystem"`
	// ReorganizeSystem ranks near-tied learned routines when a pack is
	// over its series limit.
	ReorganizeSystem string `json:"reorganizeSystem"`
}

// Pack is the decoded, validated knowledge pack.
type Pack struct {
	Version string  `json:"version"`
	Prompts Prompts `json:"prompts"`
	Entries []Entry `json:"entries"`

	sha256 string
	byRule map[string]int
}

// Limits enforced on every entry so that a primer always fits its prompt
// budget (see MaxChoosePrimerBytes, MaxExplainPrimerBytes).
const (
	maxPackBytes       = 256 << 10
	maxEntries         = 512
	maxMeaningLen      = 160
	maxEvidenceLen     = 200
	maxListItemLen     = 100
	maxListItems       = 3
	maxKeywords        = 12
	maxSystemPromptLen = 1024
)

var (
	ruleIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]{0,94}[a-z0-9*]$`)
	versionPattern = regexp.MustCompile(`^k8g-knowledge/[1-9][0-9]*$`)
	validSources   = map[string]bool{"analyzers": true, "metricsprobe": true, "monitor": true, "guardian": true, "netreach": true}
	validQueries   = map[string]bool{QueryEvents: true, QueryStatus: true, QueryTopology: true}
)

// Decode parses and validates a pack. It rejects unknown fields, duplicate
// keys and rules, unbounded text and unknown query names.
func Decode(raw []byte) (*Pack, error) {
	if len(raw) > maxPackBytes {
		return nil, errors.New("knowledge pack exceeds 256 KiB")
	}
	if err := evidence.RejectDuplicates(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Pack
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing knowledge pack data")
	}
	if !versionPattern.MatchString(p.Version) {
		return nil, errors.New("invalid knowledge pack version")
	}
	if p.Prompts.ChooseSystem == "" || p.Prompts.ExplainSystem == "" || p.Prompts.RoutineSystem == "" || p.Prompts.ReorganizeSystem == "" || len(p.Prompts.ReorganizeSystem) > maxSystemPromptLen || len(p.Prompts.ChooseSystem) > maxSystemPromptLen || len(p.Prompts.ExplainSystem) > maxSystemPromptLen || len(p.Prompts.RoutineSystem) > maxSystemPromptLen {
		return nil, errors.New("invalid knowledge pack prompts")
	}
	if !strings.Contains(p.Prompts.ChooseSystem, "{labels}") || !strings.Contains(p.Prompts.ChooseSystem, "{count}") {
		return nil, errors.New("choose system prompt must reference {count} and {labels}")
	}
	if len(p.Entries) == 0 || len(p.Entries) > maxEntries {
		return nil, errors.New("invalid knowledge pack entry count")
	}
	p.byRule = make(map[string]int, len(p.Entries))
	for i, e := range p.Entries {
		if err := validateEntry(e); err != nil {
			return nil, fmt.Errorf("entry %q: %w", e.Rule, err)
		}
		if _, dup := p.byRule[e.Rule]; dup {
			return nil, fmt.Errorf("duplicate entry %q", e.Rule)
		}
		p.byRule[e.Rule] = i
	}
	sum := sha256.Sum256(raw)
	p.sha256 = hex.EncodeToString(sum[:])
	return &p, nil
}

func validateEntry(e Entry) error {
	if !ruleIDPattern.MatchString(e.Rule) || strings.Count(e.Rule, "*") > 1 || (strings.Contains(e.Rule, "*") && !strings.HasSuffix(e.Rule, "*")) {
		return errors.New("invalid rule ID")
	}
	if !validSources[e.Source] {
		return errors.New("unknown source")
	}
	if e.Meaning == "" || len(e.Meaning) > maxMeaningLen || e.Evidence == "" || len(e.Evidence) > maxEvidenceLen {
		return errors.New("meaning and evidence must be 1-160 and 1-200 bytes")
	}
	for _, list := range [][]string{e.Causes, e.Checks} {
		if len(list) == 0 || len(list) > maxListItems {
			return errors.New("causes and checks need 1-3 items")
		}
		for _, item := range list {
			if item == "" || len(item) > maxListItemLen {
				return errors.New("list items must be 1-100 bytes")
			}
		}
	}
	seen := map[string]bool{}
	for _, q := range e.Queries {
		if !validQueries[q] || seen[q] {
			return errors.New("unknown or repeated query")
		}
		seen[q] = true
	}
	if len(e.Keywords) > maxKeywords {
		return errors.New("too many keywords")
	}
	for _, k := range e.Keywords {
		if k == "" || len(k) > 32 || strings.ToLower(k) != k {
			return errors.New("keywords must be 1-32 lowercase bytes")
		}
	}
	for _, s := range append(append(append([]string{e.Meaning, e.Evidence}, e.Causes...), e.Checks...), e.Keywords...) {
		if clean(s, len(s)+1) != s {
			return errors.New("entry text contains control characters or secret-like shapes")
		}
	}
	return nil
}

var (
	defaultOnce sync.Once
	defaultPack *Pack
	defaultErr  error
)

// Default returns the embedded pack. The embedded pack is validated by
// tests, so an error here means a broken build.
func Default() (*Pack, error) {
	defaultOnce.Do(func() { defaultPack, defaultErr = Decode(packJSON) })
	return defaultPack, defaultErr
}

func mustDefault() *Pack {
	p, err := Default()
	if err != nil {
		panic("embedded knowledge pack is invalid: " + err.Error())
	}
	return p
}

// Version is the embedded pack's version, e.g. "k8g-knowledge/3".
func Version() string { return mustDefault().Version }

// SHA256 is the hex SHA-256 of the embedded pack's bytes.
func SHA256() string { return mustDefault().sha256 }

// Ref identifies the exact embedded pack in model metadata and telemetry:
// its version plus the first 12 hex digits of its content hash.
func Ref() string { p := mustDefault(); return p.Version + "+sha256:" + p.sha256[:12] }

// SHA256 is the hex SHA-256 of p's encoded bytes.
func (p *Pack) SHA256() string { return p.sha256 }

// Lookup returns the entry for rule: an exact match first, then the
// longest matching family prefix.
func (p *Pack) Lookup(rule string) (Entry, bool) {
	if i, ok := p.byRule[rule]; ok {
		return p.Entries[i], true
	}
	best, bestLen := -1, 0
	for i, e := range p.Entries {
		prefix, family := strings.CutSuffix(e.Rule, "*")
		if family && strings.HasPrefix(rule, prefix) && len(prefix) > bestLen && len(rule) > len(prefix) {
			best, bestLen = i, len(prefix)
		}
	}
	if best < 0 {
		return Entry{}, false
	}
	return p.Entries[best], true
}

// Lookup is Default().Lookup.
func Lookup(rule string) (Entry, bool) { return mustDefault().Lookup(rule) }

// clean makes untrusted or free text safe to embed in a prompt: control and
// format characters removed, whitespace collapsed, secret and PII shapes
// redacted, and the result capped at max bytes on a rune boundary.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(stripControl(s)), " ")
	s = evidence.RedactLine(s)
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u200b' || r == '\u200e' || r == '\u200f' || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') || r == '\ufeff' {
			return -1
		}
		return r
	}, s)
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
