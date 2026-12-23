// Package pseudonym replaces Kubernetes namespace and resource names with
// stable per-process pseudonyms before text leaves the machine for a
// hosted model. Pseudonyms are HMAC-SHA256 of the name under a random key
// generated per process, so they are stable within one run (the model can
// still relate two mentions of one object) and unlinkable across runs.
// Nothing maps a pseudonym back: model output is only a label or a
// sanitized note, so no reverse mapping is kept.
package pseudonym

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
)

// MaxIdentifiers bounds the registered names so a long-running serve or
// watch process cannot grow the table without limit. A name registered
// past the bound is still pseudonymized where a caller maps it directly,
// but Scrub cannot find it in free text, so Overflowed then reports true
// and callers must stop sending text out (see Overflowed).
const MaxIdentifiers = 8192

// Mapper holds the per-process key and the registered names. The zero
// value is not usable; call New.
type Mapper struct {
	key        [32]byte
	mu         sync.Mutex
	names      map[string]string
	namespaces map[string]bool
	ordered    []string
	dirty      bool
	// overflowed is set once a name or namespace could not be recorded.
	overflowed bool
}

// New returns a Mapper with a fresh random key.
func New() (*Mapper, error) {
	m := &Mapper{names: map[string]string{}, namespaces: map[string]bool{}}
	if _, err := rand.Read(m.key[:]); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Mapper) token(prefix, value string) string {
	mac := hmac.New(sha256.New, m.key[:])
	mac.Write([]byte(value))
	return prefix + hex.EncodeToString(mac.Sum(nil))[:10]
}

// register records value under prefix unless it is already known; the
// first registration of a string decides its pseudonym, so a namespace
// and a resource with the same name share one.
func (m *Mapper) register(prefix, value string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.names[value]; ok {
		return p
	}
	p := m.token(prefix, value)
	if len(m.names) >= MaxIdentifiers {
		m.overflowed = true
		return p
	}
	m.names[value] = p
	m.ordered = append(m.ordered, value)
	m.dirty = true
	return p
}

// Overflowed reports whether a name or namespace was registered after the
// table was full. It stays true for the Mapper's lifetime: Scrub would
// leave such a name in clear, and the namespace deny-list cannot see an
// unrecorded namespace, so no further text may be sent out.
func (m *Mapper) Overflowed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.overflowed
}

// Namespace registers ns and returns its pseudonym ("ns-" plus 10 hex
// characters). Empty input returns empty output.
func (m *Mapper) Namespace(ns string) string {
	if ns == "" {
		return ""
	}
	p := m.register("ns-", ns)
	m.mu.Lock()
	switch {
	case m.namespaces[ns]:
	case len(m.namespaces) < MaxIdentifiers:
		m.namespaces[ns] = true
	default:
		m.overflowed = true
	}
	m.mu.Unlock()
	return p
}

// Name registers a resource, node or cluster name and returns its
// pseudonym ("id-" plus 10 hex characters).
func (m *Mapper) Name(name string) string {
	if name == "" {
		return ""
	}
	return m.register("id-", name)
}

// Namespaces returns the registered namespaces, sorted.
func (m *Mapper) Namespaces() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.namespaces))
	for ns := range m.namespaces {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// identChar reports whether c can be part of a Kubernetes name token.
// A dot is deliberately not one, so "payments" inside
// "api.payments.svc" is still found.
func identChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// Contains reports whether value occurs in text as a whole token.
func Contains(text, value string) bool {
	return len(findToken(text, value, 0)) > 0
}

func findToken(text, value string, limit int) []int {
	if value == "" {
		return nil
	}
	var at []int
	for i := 0; i <= len(text)-len(value); {
		j := strings.Index(text[i:], value)
		if j < 0 {
			break
		}
		start, end := i+j, i+j+len(value)
		if (start == 0 || !identChar(text[start-1])) && (end == len(text) || !identChar(text[end])) {
			at = append(at, start)
			if limit > 0 && len(at) >= limit {
				break
			}
			i = end
			continue
		}
		i = start + 1
	}
	return at
}

// Scrub replaces every registered name that occurs in text as a whole
// token with its pseudonym, longest names first so "api-gateway" is not
// split by a shorter "api". It returns the new text and the number of
// replacements.
func (m *Mapper) Scrub(text string) (string, int) {
	m.mu.Lock()
	if m.dirty {
		sort.SliceStable(m.ordered, func(i, j int) bool { return len(m.ordered[i]) > len(m.ordered[j]) })
		m.dirty = false
	}
	ordered := append([]string(nil), m.ordered...)
	names := make(map[string]string, len(m.names))
	for k, v := range m.names {
		names[k] = v
	}
	m.mu.Unlock()
	replaced := 0
	for _, value := range ordered {
		at := findToken(text, value, 0)
		if len(at) == 0 {
			continue
		}
		var b strings.Builder
		prev := 0
		for _, start := range at {
			b.WriteString(text[prev:start])
			b.WriteString(names[value])
			prev = start + len(value)
		}
		b.WriteString(text[prev:])
		text = b.String()
		replaced += len(at)
	}
	return text, replaced
}

// Restore replaces every pseudonym this Mapper issued that occurs in text
// as a whole token with the original value, so a model's reply that
// echoes a pseudonym reads naturally to the operator. The mapping never
// leaves the process.
func (m *Mapper) Restore(text string) string {
	m.mu.Lock()
	reverse := make(map[string]string, len(m.names))
	for value, p := range m.names {
		if _, taken := reverse[p]; !taken {
			reverse[p] = value
		}
	}
	m.mu.Unlock()
	for p, value := range reverse {
		at := findToken(text, p, 0)
		if len(at) == 0 {
			continue
		}
		var b strings.Builder
		prev := 0
		for _, start := range at {
			b.WriteString(text[prev:start])
			b.WriteString(value)
			prev = start + len(p)
		}
		b.WriteString(text[prev:])
		text = b.String()
	}
	return text
}
