package ask

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// maxCaseTimeline bounds the timeline lines a case question sends: the
// newest ones, which a handoff and a response review need most.
const maxCaseTimeline = 24

// FromCase is the data of an SRE case (internal/sre.LoadCase): its status,
// the current episode's response times and its timeline. People are never
// named: every actor, owner and recorder that is not K8G becomes
// "person-1", "person-2", ... in order of first appearance in the whole
// timeline, so no identity leaves the machine, and a note that names one
// of them (by the full identity, the bare name without its "os:" or
// "k8s:pod/<ns>/" prefix, or an e-mail's part before '@') gets the label
// instead. Who recorded an event is never sent. Notes are sent as data,
// already cleaned and with secret-shaped text redacted when they were
// recorded.
func FromCase(c sre.Case) Subject {
	target := strings.TrimSpace(c.Resource + " (case " + shortID(c.IncidentID) + ")")
	s := newSubject(KindCase, target, "case:"+c.IncidentID, domain.Bundle{})
	people := map[string]string{}
	person := func(id string) string {
		id = strings.TrimSpace(id)
		switch {
		case id == "":
			return ""
		case id == sre.ActorK8G || strings.HasPrefix(id, sre.ActorK8G+":"):
			return "k8g"
		}
		if p, ok := people[id]; ok {
			return p
		}
		p := fmt.Sprintf("person-%d", len(people)+1)
		people[id] = p
		return p
	}
	// Label people in timeline order first, over the whole timeline, so
	// person-1 is the first to appear in it and a person who acted only
	// before the lines sent is still known in a note.
	for _, e := range c.Timeline {
		person(e.Actor)
		person(e.Owner)
	}
	person(c.Owner)
	// Recorders are never sent, but a note can name one: they get labels
	// too, after everyone who acted.
	for _, e := range c.Timeline {
		person(e.RecordedBy)
	}
	events := c.Timeline
	if len(events) > maxCaseTimeline {
		events = events[len(events)-maxCaseTimeline:]
	}
	s.fact("status", c.Status)
	s.fact("owner", person(c.Owner))
	s.fact("episodes", fmt.Sprint(len(c.Episodes)))
	if c.Observed != nil {
		s.fact("k8g observes it", c.Observed.Lifecycle)
	}
	if ep, ok := c.Current(); ok {
		for name, v := range map[string]*float64{
			"time to detect (from earliest evidence)": ep.Times.DetectSeconds,
			"time to acknowledge":                     ep.Times.AcknowledgeSeconds,
			"time to mitigate":                        ep.Times.MitigateSeconds,
			"time to resolve":                         ep.Times.ResolveSeconds,
			"time to observed recovery":               ep.Times.RecoverSeconds,
		} {
			if v != nil {
				s.fact(name, (time.Duration(*v) * time.Second).Round(time.Second).String())
			}
		}
		if ep.DetectedAt != nil {
			s.fact("episode started", ep.DetectedAt.UTC().Format(time.RFC3339))
		}
		if ep.StillObserved {
			s.fact("resolved while still observed", "yes")
		}
	}
	for _, e := range events {
		line := e.At.UTC().Format(time.RFC3339) + " " + e.Kind + " by " + person(e.Actor)
		if e.Owner != "" {
			line += ", owner " + person(e.Owner)
		}
		if e.StillObserved {
			line += ", while still observed"
		}
		if e.Note != "" {
			line += ": " + unname(e.Note, people)
		}
		s.Timeline = append(s.Timeline, clean(line))
	}
	if kind, name, ok := strings.Cut(c.Resource, "/"); ok && !strings.Contains(c.Namespace, ",") {
		s.Refs = append(s.Refs, domain.ResourceRef{Cluster: c.Cluster, Kind: kind, Namespace: c.Namespace, Name: name})
	}
	s.namespaceRefs(c.Namespace)
	return *s
}

// unname replaces, in a note, every identity of the case and its aliases
// (see aliases) with its person label, in any case, as whole words.
// Names that never acted on the case are not known and stay as written:
// notes are free text, and docs/ai/ask.md says so.
func unname(note string, people map[string]string) string {
	type pair struct{ from, to string }
	var pairs []pair
	for id, label := range people {
		for _, a := range aliases(id) {
			pairs = append(pairs, pair{a, label})
		}
	}
	// Longest first, so "maria.silva@x" is replaced before "maria.silva";
	// an alias two people share goes to the first to appear ("joao" of
	// the actor joao@x before the recorder os:joao).
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].from) != len(pairs[j].from) {
			return len(pairs[i].from) > len(pairs[j].from)
		}
		if pairs[i].from != pairs[j].from {
			return pairs[i].from < pairs[j].from
		}
		return personNumber(pairs[i].to) < personNumber(pairs[j].to)
	})
	for _, p := range pairs {
		note = replaceFold(note, p.from, p.to)
	}
	return note
}

// personNumber is n of the label "person-n".
func personNumber(label string) int {
	n := 0
	for _, r := range strings.TrimPrefix(label, "person-") {
		n = n*10 + int(r-'0')
	}
	return n
}

// aliases are the ways a note can name the identity id: id itself; the
// bare name after a scheme ("os:maria" gives "maria", "k8s:pod/ns/web-1
// sa=deployer" gives "web-1" and "deployer"); and the part of an e-mail
// before '@'. Aliases shorter than two characters are left out.
func aliases(id string) []string {
	var out []string
	add := func(a string) {
		a = strings.TrimSpace(a)
		if len([]rune(a)) >= 2 && !slices.Contains(out, a) {
			out = append(out, a)
		}
		if local, _, ok := strings.Cut(a, "@"); ok && len([]rune(local)) >= 2 && !slices.Contains(out, local) {
			out = append(out, local)
		}
	}
	add(id)
	for _, part := range strings.Fields(id) {
		if _, v, ok := strings.Cut(part, "="); ok && !strings.Contains(part, ":") {
			part = v
		}
		if _, rest, ok := strings.Cut(part, ":"); ok {
			part = rest
		}
		if i := strings.LastIndexByte(part, '/'); i >= 0 {
			part = part[i+1:]
		}
		if _, v, ok := strings.Cut(part, "="); ok {
			part = v
		}
		add(part)
	}
	return out
}

// replaceFold replaces every case-insensitive, whole-word occurrence of
// old in s with repl. Case is folded rune by rune, so a note in any
// script is searched; nothing is skipped because a case mapping changes
// byte lengths.
func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	var b strings.Builder
	prev := rune(-1)
	for i := 0; i < len(s); {
		if !wordRune(prev) {
			if n := matchFold(s[i:], old); n > 0 {
				if next, _ := utf8.DecodeRuneInString(s[i+n:]); i+n == len(s) || !wordRune(next) {
					b.WriteString(repl)
					i += n
					prev, _ = utf8.DecodeLastRuneInString(repl)
					continue
				}
			}
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		b.WriteString(s[i : i+n])
		prev = r
		i += n
	}
	return b.String()
}

// matchFold is the byte length of the prefix of s that equals old with
// case folded rune by rune, or 0.
func matchFold(s, old string) int {
	i := 0
	for _, want := range old {
		if i >= len(s) {
			return 0
		}
		got, n := utf8.DecodeRuneInString(s[i:])
		if got != want && !strings.EqualFold(string(got), string(want)) {
			return 0
		}
		i += n
	}
	return i
}

// wordRune reports whether r continues a word, so a name is replaced only
// where it stands alone ("ana" is not replaced in "banana").
func wordRune(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
