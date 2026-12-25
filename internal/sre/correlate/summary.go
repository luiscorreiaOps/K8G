package correlate

import (
	"fmt"
	"sort"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Bounds of a Summary's lists.
const (
	maxCounts   = 20
	maxFindings = 20
	maxEvents   = 15
	maxVersions = 10
	maxOutliers = 20
	maxIDs      = 20
)

// Count is how many members share one value.
type Count struct {
	Value   string `json:"value"`
	Members int    `json:"members"`
}

// MemberCount is one member with a number (restarts).
type MemberCount struct {
	Ref   domain.ResourceRef `json:"ref"`
	Count int64              `json:"count"`
}

// Restarts sums container restarts over the members.
type Restarts struct {
	Sum int64 `json:"sum"`
	Max int64 `json:"max"`
	// Members is how many members restarted at least once.
	Members int `json:"members"`
	// Top are the members with the most restarts, at most MaxSample.
	Top []MemberCount `json:"top,omitempty"`
}

// FindingCount is one finding rule and severity over the members.
type FindingCount struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	// Members is how many members have the finding; a member with one
	// finding per container counts once.
	Members      int                  `json:"members"`
	Sample       []domain.ResourceRef `json:"sample"`
	EvidenceRefs []string             `json:"evidenceRefs"`
}

// EventPattern is one Event reason and category about the members (Event
// messages are not collected, so the pattern is the reason, category and
// type of object regarded).
type EventPattern struct {
	Reason   string `json:"reason"`
	Category string `json:"category,omitempty"`
	// Members is how many members the Events are about; Occurrences sums
	// the Events' counts.
	Members      int      `json:"members"`
	Occurrences  int64    `json:"occurrences"`
	First        string   `json:"first,omitempty"`
	Last         string   `json:"last,omitempty"`
	EvidenceRefs []string `json:"evidenceRefs"`
}

// Spread is the creation-time spread of the members.
type Spread struct {
	// Known is how many members have a creation time.
	Known       int    `json:"known"`
	Oldest      string `json:"oldest,omitempty"`
	Newest      string `json:"newest,omitempty"`
	Median      string `json:"median,omitempty"`
	SpanSeconds int64  `json:"spanSeconds"`
}

// Version is what a group of Pods runs: their ReplicaSet and revision, or
// StatefulSet/DaemonSet revision, with the template's container image
// hashes ("app=img#1a2b3c4d5e6f"; image references are not collected).
type Version struct {
	Name    string   `json:"name"`
	Images  []string `json:"images,omitempty"`
	Members int      `json:"members"`
}

// Concentration says that most members with a status share one value:
// "48 of 50 failing members run on node node-3".
type Concentration struct {
	Status    string `json:"status"`
	Dimension string `json:"dimension"`
	Value     string `json:"value"`
	Members   int    `json:"members"`
	Of        int    `json:"of"`
}

// Outlier is one member that stands apart from the rest of the selection.
type Outlier struct {
	Ref    domain.ResourceRef `json:"ref"`
	Reason string             `json:"reason"`
}

// Summary describes a Selection. Statuses are not exclusive: a member can
// be failing and restarting at once. Every list is bounded and sorted by
// count, then value.
type Summary struct {
	Members   int  `json:"members"`
	Total     int  `json:"total"`
	Truncated bool `json:"truncated"`
	// Missing counts members no longer in the snapshot.
	Missing        int             `json:"missing,omitempty"`
	Kinds          []Count         `json:"kinds"`
	Namespaces     []Count         `json:"namespaces"`
	Statuses       []Count         `json:"statuses"`
	Phases         []Count         `json:"phases,omitempty"`
	Restarts       Restarts        `json:"restarts"`
	Nodes          []Count         `json:"nodes,omitempty"`
	Zones          []Count         `json:"zones,omitempty"`
	Findings       []FindingCount  `json:"findings,omitempty"`
	Events         []EventPattern  `json:"events,omitempty"`
	Age            Spread          `json:"age"`
	Versions       []Version       `json:"versions,omitempty"`
	Concentrations []Concentration `json:"concentrations,omitempty"`
	Outliers       []Outlier       `json:"outliers,omitempty"`
	// Notes say what the summary cannot show.
	Notes []string `json:"notes,omitempty"`
}

// counter counts members per value.
type counter map[string]int

func (c counter) list(max int) []Count {
	out := make([]Count, 0, len(c))
	for v, n := range c {
		out = append(out, Count{Value: evidence.Safe(v), Members: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Members != out[j].Members {
			return out[i].Members > out[j].Members
		}
		return out[i].Value < out[j].Value
	})
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

// memberInfo is what Summarize and Compare read of one member.
type memberInfo struct {
	pos      int
	ref      domain.ResourceRef
	facts    facts
	node     string
	zone     string
	version  string
	images   []string
	phase    string
	created  time.Time
	hasTime  bool
	rules    []string // "severity rule"
	reasons  []string // Event reasons
	findings []int
}

func (x *index) info(i int) memberInfo {
	o := x.obs(i)
	m := memberInfo{pos: i, ref: o.Ref, facts: x.facts(i), node: o.Node, phase: o.Phase}
	if o.Node != "" {
		m.zone = x.zone(o.Node)
	}
	m.version, m.images = x.version(i)
	m.created, m.hasTime = parseTime(o.CreatedAt)
	k := nameID(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)
	m.findings = x.finding[k]
	for _, fi := range m.findings {
		f := x.r.Findings[fi]
		m.rules = append(m.rules, f.Severity+" "+f.Analyzer)
	}
	for _, ei := range x.events[k] {
		m.reasons = append(m.reasons, x.obs(ei).EventReason)
	}
	return m
}

// Summarize describes s over b and r: counts by status, phase, node and
// zone, restarts, findings by rule and severity, common Events, the age
// spread, versions and images, concentrations of failing members and
// outliers.
func Summarize(b domain.Bundle, r domain.Report, s Selection) Summary {
	x := newIndex(b, r)
	return x.summarize(s, x.members(s))
}

func (x *index) summarize(s Selection, pos []int) Summary {
	sum := Summary{Members: len(pos), Total: s.Total, Truncated: s.Truncated, Missing: len(s.Members) - len(pos)}
	kinds, nss, phases, nodes, zones := counter{}, counter{}, counter{}, counter{}, counter{}
	statuses := counter{}
	versions := map[string]*Version{}
	// A member counts once per severity and rule, however many findings
	// (one per container) it has of them.
	type fc struct {
		c       FindingCount
		ids     map[string]bool
		members map[int]bool
	}
	findings := map[string]*fc{}
	type ec struct {
		p       EventPattern
		members map[int]bool
		first   time.Time
		last    time.Time
	}
	events := map[string]*ec{}
	var restarts []MemberCount
	var created []time.Time
	infos := make([]memberInfo, 0, len(pos))
	pods := 0
	for _, i := range pos {
		m := x.info(i)
		infos = append(infos, m)
		o := x.obs(i)
		kinds[m.ref.Kind]++
		if m.ref.Namespace != "" {
			nss[m.ref.Namespace]++
		}
		for _, st := range Statuses {
			if m.facts.is(st) {
				statuses[st]++
			}
		}
		if m.ref.Kind == "Pod" {
			pods++
			phase := m.phase
			if phase == "" {
				phase = "unknown"
			}
			phases[phase]++
			node := m.node
			if node == "" {
				node = "(not scheduled)"
			}
			nodes[node]++
			if m.zone != "" {
				zones[m.zone]++
			}
			v := versions[m.version]
			if v == nil {
				v = &Version{Name: evidence.Safe(m.version), Images: m.images}
				versions[m.version] = v
			}
			v.Members++
		}
		if m.facts.restarts > 0 {
			sum.Restarts.Members++
			sum.Restarts.Sum += m.facts.restarts
			if m.facts.restarts > sum.Restarts.Max {
				sum.Restarts.Max = m.facts.restarts
			}
			restarts = append(restarts, MemberCount{Ref: m.ref, Count: m.facts.restarts})
		}
		if m.hasTime {
			created = append(created, m.created)
		}
		for _, fi := range m.findings {
			f := x.r.Findings[fi]
			key := f.Severity + "\x00" + f.Analyzer
			g := findings[key]
			if g == nil {
				g = &fc{c: FindingCount{Rule: evidence.Safe(f.Analyzer), Severity: evidence.Safe(f.Severity), Sample: []domain.ResourceRef{}, EvidenceRefs: []string{}}, ids: map[string]bool{}, members: map[int]bool{}}
				findings[key] = g
			}
			if !g.members[i] {
				g.members[i] = true
				if len(g.c.Sample) < MaxSample {
					g.c.Sample = append(g.c.Sample, safeRef(m.ref))
				}
			}
			for _, id := range f.EvidenceRefs {
				if len(g.ids) < maxIDs && !g.ids[id] {
					g.ids[id] = true
				}
			}
		}
		for _, ei := range x.events[nameID(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)] {
			e := x.obs(ei)
			key := e.EventReason + "\x00" + e.EventCategory
			g := events[key]
			if g == nil {
				g = &ec{p: EventPattern{Reason: evidence.Safe(e.EventReason), Category: evidence.Safe(e.EventCategory), EvidenceRefs: []string{}}, members: map[int]bool{}}
				events[key] = g
			}
			g.members[i] = true
			n := e.EventCount
			if n < 1 {
				n = 1
			}
			g.p.Occurrences += n
			if len(g.p.EvidenceRefs) < maxIDs {
				g.p.EvidenceRefs = append(g.p.EvidenceRefs, x.b.Evidence[ei].ID)
			}
			if t, ok := parseTime(e.EventTime); ok {
				if g.first.IsZero() || t.Before(g.first) {
					g.first = t
				}
				if t.After(g.last) {
					g.last = t
				}
			}
		}
	}
	sum.Kinds, sum.Namespaces, sum.Phases, sum.Nodes, sum.Zones = kinds.list(maxCounts), nss.list(maxCounts), phases.list(maxCounts), nodes.list(maxCounts), zones.list(maxCounts)
	for _, st := range Statuses {
		sum.Statuses = append(sum.Statuses, Count{Value: st, Members: statuses[st]})
	}
	sort.Slice(restarts, func(i, j int) bool {
		if restarts[i].Count != restarts[j].Count {
			return restarts[i].Count > restarts[j].Count
		}
		return lessRef(restarts[i].Ref, restarts[j].Ref)
	})
	for i := 0; i < len(restarts) && i < MaxSample; i++ {
		sum.Restarts.Top = append(sum.Restarts.Top, MemberCount{Ref: safeRef(restarts[i].Ref), Count: restarts[i].Count})
	}
	for _, g := range findings {
		g.c.Members = len(g.members)
		for id := range g.ids {
			g.c.EvidenceRefs = append(g.c.EvidenceRefs, id)
		}
		sort.Strings(g.c.EvidenceRefs)
		sum.Findings = append(sum.Findings, g.c)
	}
	sort.Slice(sum.Findings, func(i, j int) bool {
		a, c := sum.Findings[i], sum.Findings[j]
		if a.Members != c.Members {
			return a.Members > c.Members
		}
		if sevRank(a.Severity) != sevRank(c.Severity) {
			return sevRank(a.Severity) > sevRank(c.Severity)
		}
		return a.Rule < c.Rule
	})
	if len(sum.Findings) > maxFindings {
		sum.Findings = sum.Findings[:maxFindings]
	}
	for _, g := range events {
		g.p.Members = len(g.members)
		if !g.first.IsZero() {
			g.p.First, g.p.Last = g.first.Format(time.RFC3339), g.last.Format(time.RFC3339)
		}
		sort.Strings(g.p.EvidenceRefs)
		sum.Events = append(sum.Events, g.p)
	}
	sort.Slice(sum.Events, func(i, j int) bool {
		a, c := sum.Events[i], sum.Events[j]
		if a.Members != c.Members {
			return a.Members > c.Members
		}
		if a.Occurrences != c.Occurrences {
			return a.Occurrences > c.Occurrences
		}
		return a.Reason+a.Category < c.Reason+c.Category
	})
	if len(sum.Events) > maxEvents {
		sum.Events = sum.Events[:maxEvents]
	}
	sum.Age = spread(created)
	for _, v := range versions {
		sum.Versions = append(sum.Versions, *v)
	}
	sort.Slice(sum.Versions, func(i, j int) bool {
		if sum.Versions[i].Members != sum.Versions[j].Members {
			return sum.Versions[i].Members > sum.Versions[j].Members
		}
		return sum.Versions[i].Name < sum.Versions[j].Name
	})
	if len(sum.Versions) > maxVersions {
		sum.Versions = sum.Versions[:maxVersions]
	}
	sum.Concentrations = concentrations(infos)
	sum.Outliers = outliers(infos)
	if pods > 0 && len(zones) == 0 {
		sum.Notes = append(sum.Notes, "Zones are unknown: the members' Nodes were not collected or carry no zone label (zone names are collected hashed and shown as zone#<hash>).")
	}
	if pods > 0 {
		sum.Notes = append(sum.Notes, "Images are compared by the hash of the image reference from the owning template; the reference itself is not collected.")
	}
	if len(sum.Events) == 0 && pods > 0 {
		sum.Notes = append(sum.Notes, "No Event about the members was collected; Events expire (by default after 1h) and their messages are never collected.")
	}
	if sum.Missing > 0 {
		sum.Notes = append(sum.Notes, fmt.Sprintf("%d members are not in this snapshot.", sum.Missing))
	}
	return sum
}

func spread(ts []time.Time) Spread {
	s := Spread{Known: len(ts)}
	if len(ts) == 0 {
		return s
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
	s.Oldest, s.Newest, s.Median = ts[0].Format(time.RFC3339), ts[len(ts)-1].Format(time.RFC3339), ts[len(ts)/2].Format(time.RFC3339)
	s.SpanSeconds = int64(ts[len(ts)-1].Sub(ts[0]) / time.Second)
	return s
}

// concentrations finds, among failing, not-ready and restarting members
// (at least 3 of them), a node, zone or version that holds 80% or more
// while the whole selection is more spread out.
func concentrations(infos []memberInfo) []Concentration {
	var out []Concentration
	for _, st := range []string{StatusFailing, StatusNotReady, StatusRestarting} {
		dims := map[string]counter{"node": {}, "zone": {}, "version": {}}
		all := map[string]counter{"node": {}, "zone": {}, "version": {}}
		n := 0
		for _, m := range infos {
			if m.ref.Kind != "Pod" {
				continue
			}
			vals := map[string]string{"node": m.node, "zone": m.zone, "version": m.version}
			for d, v := range vals {
				if v != "" {
					all[d][v]++
				}
			}
			if !m.facts.is(st) {
				continue
			}
			n++
			for d, v := range vals {
				if v != "" {
					dims[d][v]++
				}
			}
		}
		if n < 3 {
			continue
		}
		for _, d := range []string{"node", "zone", "version"} {
			top := dims[d].list(1)
			if len(top) == 0 || len(all[d]) < 2 {
				continue
			}
			if top[0].Members*5 >= n*4 {
				out = append(out, Concentration{Status: st, Dimension: d, Value: top[0].Value, Members: top[0].Members, Of: n})
			}
		}
	}
	return out
}

// outliers are members far from the rest: restarts at least 5 and over
// three times the median (and the median plus 5), or a version run by at
// most 5% of the Pods while one version runs the majority.
func outliers(infos []memberInfo) []Outlier {
	var out []Outlier
	if len(infos) < 4 {
		return nil
	}
	rs := make([]int64, 0, len(infos))
	for _, m := range infos {
		rs = append(rs, m.facts.restarts)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i] < rs[j] })
	median := rs[len(rs)/2]
	versions := counter{}
	pods := 0
	for _, m := range infos {
		if m.ref.Kind == "Pod" {
			versions[m.version]++
			pods++
		}
	}
	major := versions.list(1)
	for _, m := range infos {
		if r := m.facts.restarts; r >= 5 && r > 3*median && r >= median+5 {
			out = append(out, Outlier{Ref: safeRef(m.ref), Reason: fmt.Sprintf("%d restarts; the members' median is %d", r, median)})
		}
	}
	if len(major) == 1 && major[0].Members*2 > pods {
		for _, m := range infos {
			if m.ref.Kind == "Pod" && evidence.Safe(m.version) != major[0].Value && versions[m.version]*20 <= pods {
				out = append(out, Outlier{Ref: safeRef(m.ref), Reason: fmt.Sprintf("runs %s while %d of %d run %s", evidence.Safe(m.version), major[0].Members, pods, major[0].Value)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return lessRef(out[i].Ref, out[j].Ref) })
	if len(out) > maxOutliers {
		out = out[:maxOutliers]
	}
	return out
}
