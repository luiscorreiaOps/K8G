package ask

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// maxCaseTimeline bounds the timeline lines a case question sends: the
// newest ones, which a handoff and a response review need most.
const maxCaseTimeline = 24

// FromCase is the data of an SRE case (internal/sre.LoadCase): its status,
// the current episode's response times and its timeline. People are never
// named: every actor, owner and recorder that is not K8G becomes
// "person-1", "person-2", ... in order of first appearance, so no identity
// leaves the machine; notes are sent as data, already cleaned and with
// secret-shaped text redacted when they were recorded.
func FromCase(c sre.Case) Subject {
	target := strings.TrimSpace(c.Resource + " (case " + shortID(c.IncidentID) + ")")
	s := newSubject(KindCase, target, "case:"+c.IncidentID, domain.Bundle{})
	people := map[string]string{}
	person := func(id string) string {
		id = strings.TrimSpace(id)
		switch {
		case id == "":
			return ""
		case id == "k8g" || strings.HasPrefix(id, "k8g:"):
			return "k8g"
		}
		if p, ok := people[id]; ok {
			return p
		}
		p := fmt.Sprintf("person-%d", len(people)+1)
		people[id] = p
		return p
	}
	// Label people in timeline order first, so person-1 is the first to
	// appear in it.
	events := c.Timeline
	if len(events) > maxCaseTimeline {
		events = events[len(events)-maxCaseTimeline:]
	}
	for _, e := range events {
		person(e.Actor)
		person(e.Owner)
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
	if kind, name, ok := strings.Cut(c.Resource, "/"); ok {
		s.Refs = append(s.Refs, domain.ResourceRef{Cluster: c.Cluster, Kind: kind, Namespace: c.Namespace, Name: name})
	}
	return *s
}

// unname replaces, in a note, every identity of the case (and the part of
// an e-mail-like identity before '@') with its person label, in any case.
// Names that never acted on the case are not known and stay as written:
// notes are free text, and docs/ai/ask.md says so.
func unname(note string, people map[string]string) string {
	type pair struct{ from, to string }
	var pairs []pair
	for id, label := range people {
		pairs = append(pairs, pair{id, label})
		if local, _, ok := strings.Cut(id, "@"); ok && len(local) >= 3 {
			pairs = append(pairs, pair{local, label})
		}
	}
	// Longest first, so "maria.silva@x" is replaced before "maria.silva".
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].from) != len(pairs[j].from) {
			return len(pairs[i].from) > len(pairs[j].from)
		}
		return pairs[i].from < pairs[j].from
	})
	for _, p := range pairs {
		note = replaceFold(note, p.from, p.to)
	}
	return note
}

// replaceFold replaces every case-insensitive occurrence of old in s.
func replaceFold(s, old, repl string) string {
	if old == "" {
		return s
	}
	lower, lowOld := strings.ToLower(s), strings.ToLower(old)
	if len(lower) != len(s) {
		return s // a case mapping changed lengths; leave the note as is
	}
	var b strings.Builder
	for {
		i := strings.Index(lower, lowOld)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(repl)
		s, lower = s[i+len(old):], lower[i+len(old):]
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
