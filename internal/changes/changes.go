// Package changes answers "what changed right before it broke?" from an
// already collected snapshot: a deterministic, time-ordered list of changes
// to a workload and what it depends on within a window before the first
// failure signal of a warning or critical finding in its ownership scope.
//
// Only collected fields are used: object creation times, the ReplicaSet
// revision annotation and template image hashes, condition transition
// times, and Event reasons and times (never Event messages). The view
// reports temporal precedence only; a change that preceded a failure did not
// necessarily cause it. Nothing reads the wall clock.
package changes

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Rule is the finding rule internal/analyzers emits when a change preceded
// a failure on a workload. Its own findings are info and never count as a
// failure signal.
const Rule = "change.preceded-failure"

// DefaultWindow is the look-back before the first failure signal used by the
// finding rule and by investigate unless --changes-window is set.
const DefaultWindow = 30 * time.Minute

// MinWindow and MaxWindow bound a caller-chosen window.
const (
	MinWindow = time.Minute
	MaxWindow = 24 * time.Hour
)

// MaxChanges bounds RecentChanges.Changes; the changes closest to the
// failure are kept.
const MaxChanges = 20

// Change kinds, an open set (domain.RecentChange.Kind).
const (
	KindRollout   = "rollout"
	KindScale     = "scale"
	KindAutoscale = "autoscale"
	KindCreated   = "created"
	KindNode      = "node"
	KindGitOps    = "gitops"
	// KindDisruption is a Pod eviction, preemption or kill: context for a
	// later failure (for example Pods rescheduled after a drain), never its
	// cause.
	KindDisruption = "disruption"
)

// Basis labels every view as reconstructed from collected evidence.
const Basis = "reconstructed-from-collected-evidence"

// ValidateWindow rejects a window outside [MinWindow, MaxWindow].
func ValidateWindow(d time.Duration) error {
	if d < MinWindow || d > MaxWindow {
		return errors.New("changes window must be between 1m and 24h")
	}
	return nil
}

// changeEvents maps the Kind of an Event's regarding object, then the Event
// reason, to the change kind and summary it denotes. Reasons are matched only
// on their own object Kind, so a generic reason such as "Progressing" from
// another controller is not taken as a change.
var changeEvents = map[string]map[string][2]string{
	"Deployment": {
		"ScalingReplicaSet": {KindScale, "scaled a ReplicaSet (event ScalingReplicaSet)"},
	},
	"HorizontalPodAutoscaler": {
		"SuccessfulRescale": {KindAutoscale, "changed the target's replica count (event SuccessfulRescale)"},
	},
	"Node": {
		"NodeNotSchedulable": {KindNode, "cordoned (event NodeNotSchedulable)"},
		"NodeSchedulable":    {KindNode, "uncordoned (event NodeSchedulable)"},
		"NodeNotReady":       {KindNode, "reported NotReady (event NodeNotReady)"},
		"NodeReady":          {KindNode, "reported Ready (event NodeReady)"},
		"Rebooted":           {KindNode, "rebooted (event Rebooted)"},
		"RemovingNode":       {KindNode, "is being removed (event RemovingNode)"},
	},
	"Pod": {
		"Evicted":              {KindDisruption, "evicted (event Evicted)"},
		"TaintManagerEviction": {KindDisruption, "deleted by taint-based eviction (event TaintManagerEviction)"},
		"Preempted":            {KindDisruption, "preempted (event Preempted)"},
		"Killing":              {KindDisruption, "containers stopped (event Killing)"},
	},
	"Kustomization": {
		"ReconciliationSucceeded": {KindGitOps, "applied a new reconciliation (event ReconciliationSucceeded)"},
		"Progressing":             {KindGitOps, "started applying changes (event Progressing)"},
	},
	"HelmRelease": {
		"InstallSucceeded":  {KindGitOps, "installed the release (event InstallSucceeded)"},
		"UpgradeSucceeded":  {KindGitOps, "upgraded the release (event UpgradeSucceeded)"},
		"RollbackSucceeded": {KindGitOps, "rolled the release back (event RollbackSucceeded)"},
	},
}

// failureEventReasons are Event reasons that signal a failure of the object
// they regard. Only their time is used. Evictions and kills are disruptions
// (KindDisruption), listed as changes instead.
var failureEventReasons = map[string]bool{
	"BackOff": true, "Failed": true, "Unhealthy": true, "FailedScheduling": true,
	"FailedMount": true, "FailedAttachVolume": true, "FailedCreate": true,
	"FailedCreatePodSandBox": true, "FailedPostStartHook": true, "FailedPreStopHook": true,
}

// failureConditions are condition type/status pairs whose transition time
// marks a failure of the object that reports them.
var failureConditions = map[string]string{
	"Ready": "False", "ContainersReady": "False", "PodScheduled": "False",
	"Available": "False", "Progressing": "False", "ReplicaFailure": "True",
	"Failed": "True",
}

// coverageResources are the collected resources the view reads changes
// from; partial or denied coverage of any of them is a limitation.
var coverageResources = map[string]bool{"replicasets": true, "deployments": true, "statefulsets": true, "daemonsets": true, "pods": true, "events": true, "horizontalpodautoscalers": true, "nodes": true, "kustomizations": true, "helmreleases": true}

// nodeConditions are the Node conditions whose transitions are reported as
// changes of a Node a workload's Pods run on.
var nodeConditions = map[string]bool{"Ready": true, "MemoryPressure": true, "DiskPressure": true, "PIDPressure": true}

// Flux ownership labels, compared by hash like every collected label.
var (
	fluxKustomizationName      = domain.Hash("kustomize.toolkit.fluxcd.io/name")
	fluxKustomizationNamespace = domain.Hash("kustomize.toolkit.fluxcd.io/namespace")
	fluxHelmReleaseName        = domain.Hash("helm.toolkit.fluxcd.io/name")
	fluxHelmReleaseNamespace   = domain.Hash("helm.toolkit.fluxcd.io/namespace")
)

// eventStart is when an Event first occurred: EventTime is its latest
// occurrence, which for a repeating Warning Event is not when the failure
// began. The earlier of the two is taken, so a firstTimestamp that is
// somehow later than lastTimestamp cannot move a failure forward in time.
func eventStart(o domain.Observation) (time.Time, bool) {
	last, lastOK := parseTime(o.EventTime)
	first, firstOK := parseTime(o.EventFirstTime)
	switch {
	case firstOK && lastOK:
		if first.Before(last) {
			return first, true
		}
		return last, true
	case firstOK:
		return first, true
	default:
		return last, lastOK
	}
}

func parseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Root returns the key of the ownership root of target: owner edges are
// followed upward while each step has exactly one observed owner. A missing,
// ambiguous or cyclic owner chain stops at the last resource reached.
func Root(g domain.Graph, target string) string {
	return rootOf(ownerParents(g), target)
}

func ownerParents(g domain.Graph) map[string][]string {
	observed := map[string]bool{}
	for _, n := range g.Nodes {
		observed[n.ID] = n.Observed
	}
	parents := map[string][]string{}
	for _, e := range g.Edges {
		if e.Relation == "owns" && observed[e.From] {
			parents[e.To] = append(parents[e.To], e.From)
		}
	}
	return parents
}

func rootOf(parents map[string][]string, target string) string {
	cur := target
	seen := map[string]bool{}
	for !seen[cur] {
		seen[cur] = true
		ps := parents[cur]
		if len(ps) != 1 {
			break
		}
		cur = ps[0]
	}
	return cur
}

// index is the bundle looked up by resource key.
type index struct {
	byKey  map[string]domain.Evidence
	events map[string][]domain.Evidence
}

func newIndex(b domain.Bundle) index {
	ix := index{byKey: map[string]domain.Evidence{}, events: map[string][]domain.Evidence{}}
	for _, e := range b.Evidence {
		ix.byKey[e.Observation.Ref.Key()] = e
		if e.Observation.Regarding != nil {
			key := e.Observation.Regarding.Key()
			ix.events[key] = append(ix.events[key], e)
		}
	}
	return ix
}

// Set is a bundle, its topology and its findings indexed once, so that
// the recent changes of many targets (one per failing workload in a large
// cluster) cost what each target touches, not a pass over the whole
// bundle per target. Its answers are those of the package functions.
type Set struct {
	b        domain.Bundle
	ix       index
	parents  map[string][]string
	children map[string][]string // owns, selects and routes_to edges
	runsOn   map[string][]string // schedules_on edges
	scaledBy map[string][]string // scales edges, by target
	nodes    map[string]domain.Node
	flux     []domain.Evidence
	at       map[string][]int // evidence positions by resource key
	eventsAt map[string][]int // Event positions by the resource they regard
	siblings map[string][]domain.Evidence
	owned    map[string]map[string]bool
	// failure signals of the warning and critical findings
	failEvents map[string][]signal
	failing    map[string]bool
	// what limitations reports for the whole bundle
	limits []string
	oldest time.Time
}

// NewSet indexes b, its topology g and the unscoped findings of the
// report built from them.
func NewSet(b domain.Bundle, g domain.Graph, findings []domain.Finding) *Set {
	s := &Set{
		b: b, ix: newIndex(b), parents: ownerParents(g),
		children: map[string][]string{}, runsOn: map[string][]string{}, scaledBy: map[string][]string{},
		nodes: map[string]domain.Node{}, at: map[string][]int{}, eventsAt: map[string][]int{},
		siblings: map[string][]domain.Evidence{}, owned: owners(b),
		failEvents: map[string][]signal{}, failing: map[string]bool{},
	}
	for _, n := range g.Nodes {
		s.nodes[n.ID] = n
	}
	for _, e := range g.Edges {
		switch e.Relation {
		case "owns", "selects", "routes_to":
			s.children[e.From] = append(s.children[e.From], e.To)
		case "schedules_on":
			s.runsOn[e.From] = append(s.runsOn[e.From], e.To)
		case "scales":
			s.scaledBy[e.To] = append(s.scaledBy[e.To], e.From)
		}
	}
	for i, e := range b.Evidence {
		o := e.Observation
		key := o.Ref.Key()
		s.at[key] = append(s.at[key], i)
		switch o.Ref.Kind {
		case "Event":
			if o.Regarding != nil {
				k := o.Regarding.Key()
				s.eventsAt[k] = append(s.eventsAt[k], i)
			}
		case "Kustomization", "HelmRelease":
			s.flux = append(s.flux, e)
		case "ReplicaSet":
			if len(o.Owners) == 1 {
				k := o.Owners[0].Key()
				s.siblings[k] = append(s.siblings[k], e)
			}
		}
	}
	for _, f := range findings {
		if (f.Severity != "warning" && f.Severity != "critical") || f.Analyzer == Rule {
			continue
		}
		key := f.Resource.Key()
		if e, ok := s.ix.byKey[key]; ok && f.Resource.Kind == "Event" && e.Observation.Regarding != nil {
			if at, ok := eventStart(e.Observation); ok {
				k := e.Observation.Regarding.Key()
				s.failEvents[k] = append(s.failEvents[k], signal{at: at, ids: []string{e.ID}})
			}
			continue
		}
		s.failing[key] = true
	}
	s.limits, s.oldest = bundleLimitations(b)
	return s
}

// Root is the package Root over the indexed topology.
func (s *Set) Root(target string) string { return rootOf(s.parents, target) }

// Related is graph.Related over the indexed topology: root and every
// resource it owns, selects or routes to, directly or not.
func (s *Set) Related(root string) map[string]bool {
	found := map[string]bool{root: true}
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, to := range s.children[cur] {
			if !found[to] {
				found[to] = true
				queue = append(queue, to)
			}
		}
	}
	return found
}

// scope returns root with its descendants (graph.Related) and the resources
// they depend on: the Nodes their Pods run on, HorizontalPodAutoscalers
// scaling them, and the Flux Kustomization or HelmRelease whose ownership
// labels the root carries.
func (s *Set) scope(root string) (members, deps map[string]bool) {
	members = s.Related(root)
	deps = map[string]bool{}
	for m := range members {
		for _, to := range s.runsOn[m] {
			deps[to] = true
		}
		for _, from := range s.scaledBy[m] {
			deps[from] = true
		}
	}
	rootEvidence, ok := s.ix.byKey[root]
	if !ok {
		return members, deps
	}
	labels := rootEvidence.Observation.Labels
	for _, e := range s.flux {
		r := e.Observation.Ref
		name, namespace := fluxKustomizationName, fluxKustomizationNamespace
		if r.Kind == "HelmRelease" {
			name, namespace = fluxHelmReleaseName, fluxHelmReleaseNamespace
		}
		if labels[name] == domain.Hash(r.Name) && labels[namespace] == domain.Hash(r.Namespace) {
			deps[r.Key()] = true
		}
	}
	return members, deps
}

// signal is one timestamped observation with the evidence it comes from.
type signal struct {
	at  time.Time
	ids []string
}

// firstFailure returns the earliest failure signal of the warning or critical
// findings on members: a failure condition transition or failure Event time
// of the failing resource, or the time of a failing Event itself.
func (s *Set) firstFailure(members map[string]bool) (signal, bool) {
	var first signal
	found := false
	consider := func(at time.Time, id string) {
		switch {
		case !found || at.Before(first.at):
			first, found = signal{at: at, ids: []string{id}}, true
		case at.Equal(first.at):
			first.ids = append(first.ids, id)
		}
	}
	for key := range members {
		for _, sig := range s.failEvents[key] {
			consider(sig.at, sig.ids[0])
		}
		if !s.failing[key] {
			continue
		}
		if e, ok := s.ix.byKey[key]; ok {
			for _, c := range e.Observation.Conditions {
				if want, ok := failureConditions[c.Type]; ok && c.Status == want {
					if at, ok := parseTime(c.LastTransitionTime); ok {
						consider(at, e.ID)
					}
				}
			}
		}
		for _, ev := range s.ix.events[key] {
			if failureEventReasons[ev.Observation.EventReason] {
				if at, ok := eventStart(ev.Observation); ok {
					consider(at, ev.ID)
				}
			}
		}
	}
	first.ids = uniqueSorted(first.ids)
	return first, found
}

// ForTarget returns the recent changes of target's ownership root (see Root)
// within window before the first failure signal of a warning or critical
// finding in that scope, or nil when no such signal has a usable timestamp.
// findings should be the unscoped findings of the report built from b and g.
func ForTarget(b domain.Bundle, g domain.Graph, findings []domain.Finding, target string, window time.Duration) *domain.RecentChanges {
	return NewSet(b, g, findings).ForTarget(target, window)
}

// ForTarget is the package ForTarget over the indexed bundle.
func (s *Set) ForTarget(target string, window time.Duration) *domain.RecentChanges {
	root := s.Root(target)
	members, deps := s.scope(root)
	first, ok := s.firstFailure(members)
	if !ok {
		return nil
	}
	rootRef := domain.ResourceRef{}
	if n, ok := s.nodes[root]; ok {
		rootRef = n.Resource
	}
	windowStart := first.at.Add(-window)
	view := &domain.RecentChanges{Basis: Basis, Root: rootRef, Window: window.String(), WindowStart: windowStart.Format(time.RFC3339), FirstFailureAt: first.at.Format(time.RFC3339), FirstFailureEvidenceRefs: first.ids, Changes: []domain.RecentChange{}}
	for _, tc := range s.changesIn(members, deps, windowStart, first.at) {
		tc.change.BeforeFailureSeconds = int64(first.at.Sub(tc.at) / time.Second)
		view.Changes = append(view.Changes, tc.change)
	}
	sort.SliceStable(view.Changes, func(i, j int) bool {
		a, c := view.Changes[i], view.Changes[j]
		if a.BeforeFailureSeconds != c.BeforeFailureSeconds {
			return a.BeforeFailureSeconds > c.BeforeFailureSeconds
		}
		if a.Resource.Kind != c.Resource.Kind {
			return a.Resource.Kind < c.Resource.Kind
		}
		if a.Resource.Name != c.Resource.Name {
			return a.Resource.Name < c.Resource.Name
		}
		return a.Summary < c.Summary
	})
	if len(view.Changes) > MaxChanges {
		view.Changes = view.Changes[len(view.Changes)-MaxChanges:]
		view.Truncated = true
	}
	// Everything from just after the failure to when the bundle was
	// collected: a change cannot be later than the evidence that shows it,
	// so this is the whole span in which a change can postdate the failure.
	afterTo := s.b.CollectedAt
	if !afterTo.After(first.at) {
		afterTo = first.at.Add(window)
	}
	for _, tc := range s.changesIn(members, deps, first.at.Add(time.Second), afterTo) {
		// Negative by construction: these follow the first failure. The
		// field says how long before it a change was, so a change after it
		// reports a negative distance rather than a misleading zero.
		tc.change.BeforeFailureSeconds = int64(first.at.Sub(tc.at) / time.Second)
		view.AfterFailure = append(view.AfterFailure, tc.change)
	}
	sort.SliceStable(view.AfterFailure, func(i, j int) bool {
		return view.AfterFailure[i].At < view.AfterFailure[j].At
	})
	if len(view.AfterFailure) > MaxChanges {
		view.AfterFailure = view.AfterFailure[:MaxChanges]
	}
	view.Context = s.nodeContext(deps)
	view.OldestEventAt, view.Limitations = s.limitations(deps, windowStart)
	return view
}

// FirstFailure returns the earliest failure signal of target alone (not
// its ownership scope): a failure condition transition or failure Event
// of target when a warning or critical finding is about it, or the time of
// a failing Event about it. ok is false when none has a usable timestamp.
func (s *Set) FirstFailure(target string) (at time.Time, evidenceRefs []string, ok bool) {
	first, ok := s.firstFailure(map[string]bool{target: true})
	return first.at, first.ids, ok
}

// Timeline returns the timed changes of target and of every resource it
// owns, selects or routes to (Related), from from to to inclusive, oldest
// first. It needs no failure signal, so BeforeFailureSeconds is 0: callers
// relate each change's time to their own failures. It reads the same
// collected fields as ForTarget and states timing only.
func (s *Set) Timeline(target string, from, to time.Time) []domain.RecentChange {
	members := s.Related(target)
	timed := s.changesIn(members, map[string]bool{}, from.UTC(), to.UTC())
	sort.SliceStable(timed, func(i, j int) bool {
		if !timed[i].at.Equal(timed[j].at) {
			return timed[i].at.Before(timed[j].at)
		}
		a, c := timed[i].change, timed[j].change
		if a.Resource.Kind != c.Resource.Kind {
			return a.Resource.Kind < c.Resource.Kind
		}
		if a.Resource.Name != c.Resource.Name {
			return a.Resource.Name < c.Resource.Name
		}
		return a.Summary < c.Summary
	})
	out := make([]domain.RecentChange, 0, len(timed))
	for _, tc := range timed {
		out = append(out, tc.change)
	}
	return out
}

// timedChange is a change with its exact time.
type timedChange struct {
	at     time.Time
	change domain.RecentChange
}

// changesIn returns the changes of members and of the resources they
// depend on (deps) dated from from to to inclusive, in collected order,
// each once.
func (s *Set) changesIn(members, deps map[string]bool, from, to time.Time) []timedChange {
	b := s.b
	var out []timedChange
	seen := map[string]bool{}
	add := func(at time.Time, ref domain.ResourceRef, kind, summary string, occurrences int64, containers []domain.ContainerRestarts, ids ...string) {
		if at.After(to) || at.Before(from) {
			return
		}
		key := at.Format(time.RFC3339Nano) + "\x00" + ref.Key() + "\x00" + summary
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, timedChange{at: at, change: domain.RecentChange{At: at.Format(time.RFC3339), Resource: ref, Kind: kind, Summary: summary, Containers: containers, EvidenceRefs: uniqueSorted(ids), Occurrences: occurrences}})
	}
	all := map[string]bool{}
	for k := range members {
		all[k] = true
	}
	for k := range deps {
		all[k] = true
	}
	// The evidence about the scope, in collected order: the resources
	// themselves and the Events about them.
	var positions []int
	picked := map[int]bool{}
	for k := range all {
		for _, list := range [][]int{s.at[k], s.eventsAt[k]} {
			for _, i := range list {
				if !picked[i] {
					picked[i] = true
					positions = append(positions, i)
				}
			}
		}
	}
	sort.Ints(positions)
	replicaSets := map[string][]domain.Evidence{}
	for _, i := range positions {
		o := b.Evidence[i].Observation
		if o.Ref.Kind != "ReplicaSet" || !members[o.Ref.Key()] || len(o.Owners) != 1 {
			continue
		}
		owner := o.Owners[0].Key()
		if _, done := replicaSets[owner]; done {
			continue
		}
		var list []domain.Evidence
		for _, e := range s.siblings[owner] {
			if members[e.Observation.Ref.Key()] {
				list = append(list, e)
			}
		}
		replicaSets[owner] = list
	}
	for _, i := range positions {
		e := b.Evidence[i]
		o := e.Observation
		key := o.Ref.Key()
		if o.Ref.Kind == "Event" {
			if o.Regarding == nil || !all[o.Regarding.Key()] {
				continue
			}
			c, ok := changeEvents[o.Regarding.Kind][o.EventReason]
			if !ok {
				continue
			}
			ref := *o.Regarding
			var containers []domain.ContainerRestarts
			if target, ok := s.ix.byKey[ref.Key()]; ok {
				ref = target.Observation.Ref
				if ref.Kind == "Pod" {
					containers = containerRestarts(target.Observation)
				}
			}
			if at, ok := parseTime(o.EventTime); ok {
				summary := c[1]
				if o.EventCount > 1 {
					summary += fmt.Sprintf("; latest of %d occurrences", o.EventCount)
				}
				var occurrences int64
				if o.EventCount > 1 {
					occurrences = o.EventCount
				}
				add(at, ref, c[0], summary, occurrences, containers, e.ID)
			}
			continue
		}
		if !all[key] {
			continue
		}
		created, hasCreated := parseTime(o.CreatedAt)
		switch o.Ref.Kind {
		case "ReplicaSet":
			if !hasCreated {
				continue
			}
			summary, ids := rolloutSummary(e, replicaSets)
			add(created, o.Ref, KindRollout, summary, 0, nil, ids...)
		case "Node":
			if hasCreated {
				add(created, o.Ref, KindCreated, "joined the cluster (created)", 0, nil, e.ID)
			}
			for _, c := range o.Conditions {
				if at, ok := parseTime(c.LastTransitionTime); ok && nodeConditions[c.Type] {
					add(at, o.Ref, KindNode, conditionSummary(c), 0, nil, e.ID)
				}
			}
		case "Kustomization", "HelmRelease":
			for _, c := range o.Conditions {
				if at, ok := parseTime(c.LastTransitionTime); ok && c.Type == "Ready" {
					add(at, o.Ref, KindGitOps, conditionSummary(c), 0, nil, e.ID)
				}
			}
		case "Pod", "Event":
			// Pod creation follows a rollout, restart or eviction; it is a
			// consequence, not a change of its own.
		default:
			if hasCreated {
				add(created, o.Ref, KindCreated, "created", 0, nil, e.ID)
			}
		}
	}
	return out
}

// nodeContext describes Nodes in deps that are cordoned or tainted at
// collection time. When that happened is not recorded, so it is context,
// not a timed change.
func (s *Set) nodeContext(deps map[string]bool) []string {
	var out []string
	for key := range deps {
		for _, i := range s.at[key] {
			o := s.b.Evidence[i].Observation
			if o.Ref.Kind != "Node" {
				continue
			}
			if o.NodeUnschedulable {
				out = append(out, "Node "+o.Ref.Name+" is cordoned (spec.unschedulable) in the collected snapshot; when it was cordoned is not recorded.")
			}
			if len(o.NodeTaints) > 0 {
				out = append(out, "Node "+o.Ref.Name+" carries taint(s) "+strings.Join(o.NodeTaints, ", ")+" in the collected snapshot; when they were added is not recorded.")
			}
		}
	}
	sort.Strings(out)
	return out
}

// bundleLimitations is the part of limitations that holds for every
// target: partial, denied or missing coverage of the resources changes are
// read from, and the oldest collected Event time.
func bundleLimitations(b domain.Bundle) ([]string, time.Time) {
	var out []string
	covered := map[string]bool{}
	for _, c := range b.Coverage {
		_, resource, _ := strings.Cut(c.Resource, "Resource=")
		if !coverageResources[resource] {
			continue
		}
		covered[resource] = true
		if c.Status != "complete" {
			line := resource + " evidence is " + c.Status
			if c.Reason != "" {
				line += " (" + c.Reason + ")"
			}
			out = append(out, line+"; changes recorded there may be missing.")
		}
	}
	kinds := map[string]bool{}
	var oldest time.Time
	for _, e := range b.Evidence {
		o := e.Observation
		kinds[o.Ref.Kind] = true
		if o.Ref.Kind == "Event" {
			// The retention horizon comes from each Event's latest
			// occurrence: an Event expires a TTL after it was last
			// updated, so a long-repeating one keeps a first occurrence
			// far older than anything else that survived. Its start would
			// claim coverage of hours whose other Events are gone.
			if at, ok := parseTime(o.EventTime); ok && (oldest.IsZero() || at.Before(oldest)) {
				oldest = at
			}
		}
	}
	for resource, kind := range map[string]string{"replicasets": "ReplicaSet", "events": "Event"} {
		if !covered[resource] && !kinds[kind] {
			out = append(out, resource+" were not collected; changes recorded there cannot be shown.")
		}
	}
	return out, oldest
}

// limitations lists what the collected evidence cannot show: partial,
// denied or missing coverage of the resources changes are read from,
// dependencies referenced but not collected, and Events that expired before
// windowStart. It also returns the oldest collected Event time.
func (s *Set) limitations(deps map[string]bool, windowStart time.Time) (string, []string) {
	out := append([]string(nil), s.limits...)
	for key := range deps {
		if n, ok := s.nodes[key]; ok {
			if _, ok := s.ix.byKey[key]; !ok {
				out = append(out, n.Resource.Kind+" "+n.Resource.Name+" is referenced but not in the collected evidence; its changes cannot be shown.")
			}
		}
	}
	oldestAt := ""
	switch {
	case s.oldest.IsZero():
		out = append(out, "No timestamped Events were collected, so scale, rescale, cordon and eviction events cannot be shown.")
	default:
		oldestAt = s.oldest.Format(time.RFC3339)
		if windowStart.Before(s.oldest) {
			out = append(out, "Events older than "+oldestAt+" are not in the collected evidence (Events expire, by default after 1h); event-based changes before then cannot be shown.")
		}
	}
	sort.Strings(out)
	return oldestAt, out
}

// containerRestarts names a Pod's containers with their restart counts, in
// collected order.
func containerRestarts(o domain.Observation) []domain.ContainerRestarts {
	var out []domain.ContainerRestarts
	for _, c := range o.Containers {
		out = append(out, domain.ContainerRestarts{Name: c.Name, Restarts: c.Restarts})
	}
	return out
}

// Recovery reports whether a Node change brings the Node back to health:
// Ready became True, a pressure condition became False, or a Ready or
// uncordon event. It stays in the timeline, but it neither explains a
// failure nor disrupts Pods.
func Recovery(c domain.RecentChange) bool {
	// A Node joining adds capacity; running Pods do not move to it.
	if c.Kind == KindCreated && c.Resource.Kind == "Node" {
		return true
	}
	if c.Kind != KindNode {
		return false
	}
	s := c.Summary
	if strings.HasPrefix(s, "condition Ready became True") || strings.HasPrefix(s, "uncordoned ") || strings.HasPrefix(s, "reported Ready ") {
		return true
	}
	for _, p := range []string{"MemoryPressure", "DiskPressure", "PIDPressure"} {
		if strings.HasPrefix(s, "condition "+p+" became False") {
			return true
		}
	}
	return false
}

func conditionSummary(c domain.Condition) string {
	s := "condition " + c.Type + " became " + c.Status
	if c.Reason != "" {
		s += " (" + c.Reason + ")"
	}
	return s
}

// rolloutSummary describes a ReplicaSet's creation as a new revision of its
// owner and, when the previous revision's template is also collected with
// image hashes, whether container images changed. The previous revision is
// the sibling with the highest lower revision number or, without revision
// numbers, the latest sibling created before this one.
func rolloutSummary(e domain.Evidence, replicaSets map[string][]domain.Evidence) (string, []string) {
	o := e.Observation
	summary := "new ReplicaSet"
	if o.Revision != "" {
		summary += " (revision " + o.Revision + ")"
	}
	ids := []string{e.ID}
	if len(o.Owners) != 1 {
		return summary, ids
	}
	siblings := replicaSets[o.Owners[0].Key()]
	var prev *domain.Evidence
	if rev, ok := revision(o); ok {
		var best uint64
		for i, c := range siblings {
			if crev, ok := revision(c.Observation); ok && c.ID != e.ID && crev < rev && (prev == nil || crev > best) {
				prev, best = &siblings[i], crev
			}
		}
	}
	if created, ok := parseTime(o.CreatedAt); ok && prev == nil {
		var best time.Time
		for i, c := range siblings {
			if ct, ok := parseTime(c.Observation.CreatedAt); ok && c.ID != e.ID && ct.Before(created) && (prev == nil || ct.After(best)) {
				prev, best = &siblings[i], ct
			}
		}
	}
	if prev == nil {
		return summary, ids
	}
	if diff, ok := imageDiff(prev.Observation.Containers, o.Containers); ok {
		summary += "; " + diff
		ids = append(ids, prev.ID)
	}
	return summary, ids
}

func revision(o domain.Observation) (uint64, bool) {
	n, err := strconv.ParseUint(o.Revision, 10, 63)
	return n, err == nil && n > 0
}

// imageDiff compares two templates' containers by name. It answers only
// when every container on both sides has an image hash.
func imageDiff(before, after []domain.Container) (string, bool) {
	if len(before) == 0 || len(after) == 0 {
		return "", false
	}
	old := map[string]string{}
	for _, c := range before {
		if c.ImageHash == "" {
			return "", false
		}
		old[c.Name] = c.ImageHash
	}
	var changed, added []string
	current := map[string]bool{}
	for _, c := range after {
		if c.ImageHash == "" {
			return "", false
		}
		current[c.Name] = true
		h, ok := old[c.Name]
		switch {
		case !ok:
			added = append(added, c.Name)
		case h != c.ImageHash:
			changed = append(changed, c.Name)
		}
	}
	var removed []string
	for name := range old {
		if !current[name] {
			removed = append(removed, name)
		}
	}
	sort.Strings(changed)
	sort.Strings(added)
	sort.Strings(removed)
	var parts []string
	if len(changed) > 0 {
		parts = append(parts, "image changed for container "+strings.Join(changed, ", "))
	}
	if len(added) > 0 {
		parts = append(parts, "container "+strings.Join(added, ", ")+" added")
	}
	if len(removed) > 0 {
		parts = append(parts, "container "+strings.Join(removed, ", ")+" removed")
	}
	if len(parts) == 0 {
		return "container images unchanged from the previous revision", true
	}
	return strings.Join(parts, "; "), true
}

func uniqueSorted(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Proximity grades how close a change came before the failure: "high" up to
// 5 minutes, "medium" up to 15 minutes, "low" beyond. It grades timing, not
// the likelihood of causation.
func Proximity(before time.Duration) string {
	switch {
	case before <= 5*time.Minute:
		return "high"
	case before <= 15*time.Minute:
		return "medium"
	}
	return "low"
}

// routineRescaleOccurrences is how many repeats of an autoscaler rescale
// Event make it routine (for example a KEDA cron trigger every minute)
// rather than a change that may explain a failure.
const routineRescaleOccurrences = 3

// Suspects are the changes that may explain a failure, in the view's
// order. A workload created within the window is new, not changed: its own
// creation, first ReplicaSet and scaling are left out, and so are a
// rescale that keeps repeating and a Node's recovery. The timeline
// (investigation.recentChanges) still lists every change.
func Suspects(b domain.Bundle, view *domain.RecentChanges) []domain.RecentChange {
	return suspects(owners(b), view)
}

// Suspects is the package Suspects over the indexed bundle.
func (s *Set) Suspects(view *domain.RecentChanges) []domain.RecentChange {
	return suspects(s.owned, view)
}

// Later are the changes in view.AfterFailure that would have been suspects
// had they happened before the failure. A change this list holds, with no
// suspect before the failure, is what refutes a recent-change hypothesis:
// the workload was already failing when it landed.
func (s *Set) Later(view *domain.RecentChanges) []domain.RecentChange {
	return suspects(s.owned, &domain.RecentChanges{Root: view.Root, Changes: view.AfterFailure})
}

// owners maps each owner key to the keys of the resources it owns.
func owners(b domain.Bundle) map[string]map[string]bool {
	owned := map[string]map[string]bool{}
	for _, e := range b.Evidence {
		for _, owner := range e.Observation.Owners {
			k := owner.Key()
			if owned[k] == nil {
				owned[k] = map[string]bool{}
			}
			owned[k][e.Observation.Ref.Key()] = true
		}
	}
	return owned
}

func suspects(ownedBy map[string]map[string]bool, view *domain.RecentChanges) []domain.RecentChange {
	rootKey := view.Root.Key()
	rootNew := false
	for _, c := range view.Changes {
		if c.Kind == KindCreated && c.Resource.Key() == rootKey {
			rootNew = true
		}
	}
	owned := ownedBy[rootKey]
	var out []domain.RecentChange
	for _, c := range view.Changes {
		key := c.Resource.Key()
		if rootNew && (key == rootKey || owned[key]) {
			continue
		}
		if c.Kind == KindAutoscale && c.Occurrences >= routineRescaleOccurrences {
			continue
		}
		if Recovery(c) {
			continue
		}
		out = append(out, c)
	}
	return out
}
