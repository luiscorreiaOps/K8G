package correlate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/changes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
)

// DefaultWindow is how far before a member's failure a change of the
// other resource counts (changes.DefaultWindow).
const DefaultWindow = changes.DefaultWindow

// aroundAfter is how far after a member's failure a change is still
// reported, as "after".
const aroundAfter = 5 * time.Minute

// maxTiming bounds the timing relations kept (most members first).
const maxTiming = 10

// maxScope bounds the resources of the other resource's scope whose own
// failure is dated.
const maxScope = 2000

// Relation types.
const (
	TypeStructural = "structural"
	TypeTiming     = "timing"
)

// Relation kinds, an open set.
const (
	// RelSameNode: members run on the Node.
	RelSameNode = "same-node"
	// RelSharesNode: members run on a Node where the other resource's Pods
	// run.
	RelSharesNode = "shares-node"
	// RelSelectedBy: the Service's selector matches the members' labels.
	RelSelectedBy = "selected-by-service"
	// RelPolicySelects: the NetworkPolicy's podSelector selects the members.
	RelPolicySelects = "selected-by-network-policy"
	// RelMountsConfigMap, RelMountsSecret, RelMountsPVC: the members' Pod
	// spec reads the ConfigMap or Secret (by name; volume, envFrom or env)
	// or mounts the claim.
	RelMountsConfigMap = "mounts-configmap"
	RelMountsSecret    = "mounts-secret"
	RelMountsPVC       = "mounts-pvc"
	// RelOwnedBy: the other resource owns the members, directly or not.
	RelOwnedBy = "owned-by"
	// RelSameOwner: members share the other Pod's ownership root.
	RelSameOwner = "same-owner"
	// RelSameVersion: members run the other Pod's ReplicaSet or revision.
	RelSameVersion = "same-version"
	// RelSameImage: members' template has a container image hash in
	// common with the other resource's.
	RelSameImage = "same-image"
	// RelReachTo, RelReachFrom: NetworkPolicy verdict for traffic from the
	// members to the other resource, or back (Verdict, Port).
	RelReachTo   = "network-reach-to"
	RelReachFrom = "network-reach-from"
	// RelChangeBefore, RelChangeAfter: a change of the other resource
	// (rollout, scale, node condition, disruption, creation) before the
	// members' failures, or shortly after.
	RelChangeBefore = "change-before-failure"
	RelChangeAfter  = "change-after-failure"
	// RelEventBefore, RelEventAfter: another Event about the other
	// resource before or shortly after the members' failures.
	RelEventBefore = "event-before-failure"
	RelEventAfter  = "event-after-failure"
	// RelFailedBefore, RelFailedAfter: the other resource (or what it
	// owns) has its own first failure signal before or after the members'.
	RelFailedBefore = "failed-before"
	RelFailedAfter  = "failed-after"
)

// Basis labels every Correlation.
const Basis = "relations-and-timing-from-collected-evidence; not causal proof"

// Relation is one way the members relate to the other resource, with the
// members it holds for. Structural relations count over the members;
// timing relations over the members with a dated failure signal.
type Relation struct {
	Kind    string `json:"kind"`
	Type    string `json:"type"`
	Summary string `json:"summary"`
	Holds   int    `json:"holds"`
	Of      int    `json:"of"`
	// Coverage is "Holds of Of" in words ("31 of 50 members").
	Coverage     string               `json:"coverage"`
	Sample       []domain.ResourceRef `json:"sample"`
	EvidenceRefs []string             `json:"evidenceRefs"`
	// Verdict and Port are set for reachability relations.
	Verdict string `json:"verdict,omitempty"`
	Port    string `json:"port,omitempty"`
	// At, ChangeKind, BeforeSeconds, MedianSeconds and Proximity are set
	// for timing relations. BeforeSeconds is from the change to the first
	// member failure after it (or, for "after" relations, from the last
	// member failure before it to the change); MedianSeconds the median
	// over the members it holds for. Proximity is changes.Proximity of
	// BeforeSeconds: timing, not likelihood.
	At            string `json:"at,omitempty"`
	ChangeKind    string `json:"changeKind,omitempty"`
	BeforeSeconds int64  `json:"beforeSeconds,omitempty"`
	MedianSeconds int64  `json:"medianSeconds,omitempty"`
	Proximity     string `json:"proximity,omitempty"`
}

// Correlation relates a Selection to one other resource. It lists
// relations and timing, never a cause. NoRelation is true when no
// relation holds; Checked and NotObservable then say what was looked at
// and what the evidence cannot show.
type Correlation struct {
	Basis        string             `json:"basis"`
	With         domain.ResourceRef `json:"with"`
	WithObserved bool               `json:"withObserved"`
	// WithState is the other resource's collected state, in words.
	WithState []string `json:"withState,omitempty"`
	// WithFindings are the findings about the other resource itself.
	WithFindings []FindingCount `json:"withFindings,omitempty"`
	Members      int            `json:"members"`
	Total        int            `json:"total"`
	Truncated    bool           `json:"truncated"`
	Window       string         `json:"window"`
	// FailingMembers have a dated failure signal (a warning or critical
	// finding with a condition transition or failure Event time).
	FailingMembers int        `json:"failingMembers"`
	FirstFailureAt string     `json:"firstFailureAt,omitempty"`
	LastFailureAt  string     `json:"lastFailureAt,omitempty"`
	Relations      []Relation `json:"relations"`
	NoRelation     bool       `json:"noRelation"`
	Checked        []string   `json:"checked"`
	NotObservable  []string   `json:"notObservable"`
}

type memberFailed struct {
	pos int
	at  time.Time
	ids []string
}

// clusterScoped are kinds without a namespace.
var clusterScoped = map[string]bool{"Node": true, "PersistentVolume": true, "StorageClass": true, "ClusterRole": true, "ClusterRoleBinding": true, "Namespace": true, "CiliumClusterwideNetworkPolicy": true}

// workloadKinds own Pods.
var workloadKinds = map[string]bool{"Deployment": true, "ReplicaSet": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true}

// Correlate relates s to the resource with, looking DefaultWindow back
// from the members' failures.
func Correlate(b domain.Bundle, r domain.Report, s Selection, with domain.ResourceRef) (Correlation, error) {
	return CorrelateWithin(b, r, s, with, DefaultWindow)
}

// CorrelateWithin is Correlate with a look-back window between
// changes.MinWindow and changes.MaxWindow. It returns ErrEmpty when no
// member is in the snapshot and an ErrInvalid error for a bad window or
// an ambiguous or malformed with.
func CorrelateWithin(b domain.Bundle, r domain.Report, s Selection, with domain.ResourceRef, window time.Duration) (Correlation, error) {
	if err := changes.ValidateWindow(window); err != nil {
		return Correlation{}, invalid("%s", err.Error())
	}
	x := newIndex(b, r)
	return x.correlate(s, with, window)
}

func (x *index) correlate(s Selection, with domain.ResourceRef, window time.Duration) (Correlation, error) {
	pos := x.members(s)
	if len(pos) == 0 {
		return Correlation{}, ErrEmpty
	}
	w, wi, observed, err := x.resolveWith(with, pos)
	if err != nil {
		return Correlation{}, err
	}
	c := &correlator{x: x, pos: pos, with: w, wi: wi, observed: observed, window: window, in: map[int]bool{}}
	for _, i := range pos {
		c.in[i] = true
	}
	out := Correlation{Basis: Basis, With: safeRef(w), WithObserved: observed, Members: len(pos), Total: s.Total, Truncated: s.Truncated, Window: window.String(), Relations: []Relation{}, Checked: []string{}, NotObservable: []string{}}
	c.out = &out
	c.state()
	c.structural()
	c.timing()
	c.coverage()
	out.NoRelation = len(out.Relations) == 0
	out.Checked, out.NotObservable = uniq(out.Checked), uniq(out.NotObservable)
	return out, nil
}

// resolveWith finds the other resource in the snapshot. A short name
// without a namespace takes the members' namespace when they share one.
func (x *index) resolveWith(with domain.ResourceRef, pos []int) (domain.ResourceRef, int, bool, error) {
	if strings.TrimSpace(with.Kind) == "" || strings.TrimSpace(with.Name) == "" {
		return with, 0, false, invalid("the other resource needs a kind and a name")
	}
	if a, ok := kindAliases[strings.ToLower(with.Kind)]; ok {
		with.Kind = a
	}
	if k, ok := x.kinds[strings.ToLower(with.Kind)]; ok {
		with.Kind = k
	}
	memberNS := map[string]bool{}
	for _, i := range pos {
		memberNS[x.obs(i).Ref.Namespace] = true
	}
	var candidates []int
	for _, i := range x.byNameAnyNS(with.Kind, with.Name) {
		ref := x.obs(i).Ref
		if (with.Namespace == "" || ref.Namespace == with.Namespace) && (with.UID == "" || ref.UID == with.UID) {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) > 1 && with.Namespace == "" {
		var inMembers []int
		for _, i := range candidates {
			if memberNS[x.obs(i).Ref.Namespace] {
				inMembers = append(inMembers, i)
			}
		}
		if len(inMembers) != 1 {
			return with, 0, false, invalid("%s/%s exists in several namespaces; name it as namespace/%s/%s", with.Kind, with.Name, with.Kind, with.Name)
		}
		candidates = inMembers
	}
	switch {
	case len(candidates) == 1:
		return x.obs(candidates[0]).Ref, candidates[0], true, nil
	case len(candidates) > 1:
		return with, 0, false, invalid("%s/%s matches several resources; give its UID", with.Kind, with.Name)
	}
	if with.Namespace == "" && !clusterScoped[with.Kind] && len(memberNS) == 1 {
		for n := range memberNS {
			with.Namespace = n
		}
	}
	if with.Cluster == "" {
		with.Cluster = x.b.Cluster
	}
	return with, 0, false, nil
}

// byNameAnyNS returns the evidence of kind and name in any namespace.
func (x *index) byNameAnyNS(kind, name string) []int {
	var out []int
	for ns := range x.nsSeen {
		out = append(out, x.byName[nameID(kind, ns, name)]...)
	}
	out = append(out, x.byName[nameID(kind, "", name)]...)
	sort.Ints(out)
	return out
}

type correlator struct {
	x        *index
	pos      []int
	in       map[int]bool
	with     domain.ResourceRef
	wi       int
	observed bool
	window   time.Duration
	out      *Correlation
	set      *changes.Set
	graph    domain.Graph
	keys     map[string]domain.ResourceRef
	own      []int
}

func (c *correlator) checked(s string)      { c.out.Checked = append(c.out.Checked, s) }
func (c *correlator) unobservable(s string) { c.out.NotObservable = append(c.out.NotObservable, s) }
func (c *correlator) withLabel() string     { return refLabel(c.with) }
func (c *correlator) withObs() *domain.Observation {
	if !c.observed {
		return nil
	}
	return c.x.obs(c.wi)
}

// add records a structural relation holding for holders (member
// positions), with extra evidence IDs first.
func (c *correlator) add(kind, summary string, holders []int, extra []string) {
	if len(holders) == 0 {
		return
	}
	r := Relation{Kind: kind, Type: TypeStructural, Summary: evidence.SafeText(summary, 400), Holds: len(holders), Of: len(c.pos), Sample: []domain.ResourceRef{}}
	r.Coverage = fmt.Sprintf("%d of %d members", r.Holds, r.Of)
	r.EvidenceRefs = c.ids(holders, extra)
	for _, i := range holders {
		if len(r.Sample) == MaxSample {
			break
		}
		r.Sample = append(r.Sample, safeRef(c.x.obs(i).Ref))
	}
	c.out.Relations = append(c.out.Relations, r)
}

// ids are extra IDs, the other resource's evidence and the holders'
// evidence, distinct, at most maxIDs.
func (c *correlator) ids(holders []int, extra []string) []string {
	out := []string{}
	seen := map[string]bool{}
	push := func(id string) {
		if id != "" && !seen[id] && len(out) < maxIDs {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range extra {
		push(id)
	}
	if c.observed {
		push(c.x.b.Evidence[c.wi].ID)
	}
	for _, i := range holders {
		push(c.x.b.Evidence[i].ID)
	}
	return out
}

// stateOf describes an observation's collected state in words.
func stateOf(o *domain.Observation) []string {
	var st []string
	if o.Phase != "" {
		st = append(st, "phase "+o.Phase)
	}
	if o.Desired > 0 || o.Available > 0 {
		st = append(st, fmt.Sprintf("available %d of %d", o.Available, o.Desired))
	}
	for _, cd := range o.Conditions {
		bad := (cd.Status != "True" && (cd.Type == "Ready" || cd.Type == "Available" || cd.Type == "ContainersReady")) || (cd.Status == "True" && (strings.HasSuffix(cd.Type, "Pressure") || cd.Type == "ReplicaFailure"))
		if bad {
			line := "condition " + cd.Type + " " + cd.Status
			if cd.Reason != "" {
				line += " (" + cd.Reason + ")"
			}
			if cd.LastTransitionTime != "" {
				line += " since " + cd.LastTransitionTime
			}
			st = append(st, line)
		}
	}
	if o.NodeUnschedulable {
		st = append(st, "cordoned (spec.unschedulable)")
	}
	if len(o.NodeTaints) > 0 {
		st = append(st, "taints "+strings.Join(o.NodeTaints, ", "))
	}
	if o.Ref.Kind == "EndpointSlice" || o.Ref.Kind == "Service" && o.ReadyEndpoints > 0 {
		st = append(st, fmt.Sprintf("%d ready endpoints", o.ReadyEndpoints))
	}
	for _, ct := range o.Containers {
		if ct.Waiting != "" {
			st = append(st, "container "+ct.Name+" waiting "+ct.Waiting)
		}
		if ct.Restarts > 0 {
			st = append(st, fmt.Sprintf("container %s restarted %d times", ct.Name, ct.Restarts))
		}
	}
	out := make([]string, 0, len(st))
	for _, s := range st {
		out = append(out, evidence.SafeText(s, 240))
	}
	return out
}

// state describes the other resource as collected, and its findings.
func (c *correlator) state() {
	o := c.withObs()
	if o == nil {
		switch c.with.Kind {
		case "Secret":
			c.unobservable("Secrets are never collected: only the names Pods reference are known, never their data, and when a Secret changed cannot be dated.")
		case "ConfigMap":
			c.unobservable("ConfigMaps are not collected (K8G reads no ConfigMap data), so when one changed cannot be dated; a renamed, generated ConfigMap shows as a rollout of the workloads that use it.")
		default:
			c.unobservable(c.withLabel() + " is not in the snapshot; only relations visible from the members' side are checked.")
		}
	} else {
		c.out.WithState = stateOf(o)
	}
	for _, fi := range c.x.finding[nameID(c.with.Kind, c.with.Namespace, c.with.Name)] {
		f := c.x.r.Findings[fi]
		ids := append([]string{}, f.EvidenceRefs...)
		if len(ids) > maxIDs {
			ids = ids[:maxIDs]
		}
		c.out.WithFindings = append(c.out.WithFindings, FindingCount{Rule: evidence.Safe(f.Analyzer), Severity: evidence.Safe(f.Severity), Members: 1, Sample: []domain.ResourceRef{safeRef(f.Resource)}, EvidenceRefs: ids})
	}
}

// pods are the member positions that are Pods.
func (c *correlator) pods() []int {
	var out []int
	for _, i := range c.pos {
		if c.x.obs(i).Ref.Kind == "Pod" {
			out = append(out, i)
		}
	}
	return out
}

func (c *correlator) structural() {
	x := c.x
	w := c.with
	o := c.withObs()
	pods := c.pods()
	// Ownership holds for any kind.
	c.checked("ownership: whether " + c.withLabel() + " owns the members, directly or through ReplicaSets")
	var owned []int
	for _, i := range c.pos {
		if _, ok := ownedBy(x.ancestors(i), ownerQuery{namespace: w.Namespace, kind: w.Kind, name: w.Name}, x.obs(i).Ref.Namespace); ok {
			owned = append(owned, i)
		}
	}
	c.add(RelOwnedBy, fmt.Sprintf("%s owns %d of %d members", c.withLabel(), len(owned), len(c.pos)), owned, nil)
	switch w.Kind {
	case "Node":
		c.checked("same node: members scheduled on Node " + evidence.Safe(w.Name))
		var on []int
		for _, i := range pods {
			if x.obs(i).Node == w.Name {
				on = append(on, i)
			}
		}
		c.add(RelSameNode, fmt.Sprintf("%d of %d members run on Node %s", len(on), len(c.pos), w.Name), on, nil)
	case "Service":
		c.service(pods)
	case "NetworkPolicy":
		c.policy(pods)
	case "ConfigMap", "Secret", "PersistentVolumeClaim":
		c.mounts(pods)
	}
	if o != nil && (workloadKinds[w.Kind] || w.Kind == "Pod") {
		c.workload(pods)
	}
	if o == nil && workloadKinds[w.Kind] {
		c.unobservable("Node, image and reachability relations need " + c.withLabel() + " and its Pods in the snapshot.")
	}
	if w.Kind == "Service" || w.Kind == "Pod" || workloadKinds[w.Kind] {
		c.reach(pods)
	}
}

func subset(selector, labels map[string]string) bool {
	return graph.Matches(selector, labels)
}

func (c *correlator) service(pods []int) {
	x := c.x
	o := c.withObs()
	if o == nil {
		return
	}
	if len(o.Selector) == 0 {
		c.unobservable(c.withLabel() + " has no selector: its endpoints are managed outside Kubernetes and cannot be matched to Pods.")
		return
	}
	c.checked("Service selector: whether " + c.withLabel() + " selects the members' labels")
	var sel []int
	for _, i := range pods {
		p := x.obs(i)
		if p.Ref.Namespace == c.with.Namespace && subset(o.Selector, p.Labels) {
			sel = append(sel, i)
		}
	}
	var slices []string
	ready := 0
	for _, i := range x.byKindNS("EndpointSlice", c.with.Namespace) {
		if e := x.obs(i); e.ServiceName == c.with.Name {
			slices = append(slices, x.b.Evidence[i].ID)
			ready += e.ReadyEndpoints
		}
	}
	summary := fmt.Sprintf("%s selects %d of %d members", c.withLabel(), len(sel), len(c.pos))
	if len(slices) > 0 {
		summary += fmt.Sprintf("; its EndpointSlices report %d ready endpoints", ready)
		c.out.WithState = append(c.out.WithState, fmt.Sprintf("EndpointSlices report %d ready endpoints", ready))
	}
	c.add(RelSelectedBy, summary, sel, slices)
	c.unobservable("Which Pods are in a Service's endpoints is not collected (EndpointSlices give a ready count only); the selector match stands in for it.")
}

func (c *correlator) policy(pods []int) {
	o := c.withObs()
	if o == nil || domain.NetworkPolicyEngine(o.Ref) != "kubernetes" {
		c.unobservable("Only a collected Kubernetes NetworkPolicy's podSelector is matched; other policy kinds are checked through reachability.")
		return
	}
	if o.NetPolSelectorUnsupported {
		c.unobservable(c.withLabel() + " selects Pods with matchExpressions, which K8G does not interpret.")
		return
	}
	c.checked("NetworkPolicy podSelector: whether " + c.withLabel() + " selects the members")
	var sel []int
	for _, i := range pods {
		p := c.x.obs(i)
		if p.Ref.Namespace == c.with.Namespace && (len(o.Selector) == 0 || subset(o.Selector, p.Labels)) {
			sel = append(sel, i)
		}
	}
	c.add(RelPolicySelects, fmt.Sprintf("%s selects %d of %d members (policy types %s)", c.withLabel(), len(sel), len(c.pos), orValue(strings.Join(o.NetPolPolicyTypes, ","), "not set")), sel, nil)
}

// mounts relates members to a ConfigMap, Secret or PVC they read by name.
func (c *correlator) mounts(pods []int) {
	x := c.x
	kind, rel := c.with.Kind, RelMountsPVC
	names := func(o *domain.Observation) []string { return o.PVCNames }
	switch kind {
	case "ConfigMap":
		rel = RelMountsConfigMap
		names = func(o *domain.Observation) []string { return o.ConfigMapNames }
	case "Secret":
		rel = RelMountsSecret
		names = func(o *domain.Observation) []string { return o.SecretNames }
	}
	verb := "mount"
	if kind != "PersistentVolumeClaim" {
		verb = "read (volume, envFrom or env)"
	}
	c.checked("Pod spec references: whether the members " + verb + " " + c.withLabel() + ", by name")
	var hold []int
	for _, i := range pods {
		p := x.obs(i)
		if p.Ref.Namespace != c.with.Namespace {
			continue
		}
		for _, n := range names(p) {
			if n == c.with.Name {
				hold = append(hold, i)
				break
			}
		}
	}
	c.add(rel, fmt.Sprintf("%d of %d members %s %s", len(hold), len(c.pos), verb, c.withLabel()), hold, nil)
	if kind != "PersistentVolumeClaim" && len(hold) == 0 {
		for i := range x.b.Evidence {
			if o := x.obs(i); o.Ref.Kind == "Pod" && (len(o.ConfigMapNames) > 0 || len(o.SecretNames) > 0) {
				return
			}
		}
		c.unobservable("No Pod in this snapshot carries ConfigMap or Secret references; a snapshot saved by an older K8G has none. Collect again to check them.")
	}
}

// ownPods are the Pods of the other resource (itself when it is a Pod),
// members excluded.
func (c *correlator) ownPods() []int {
	if c.own == nil {
		c.own = c.findOwnPods()
	}
	return c.own
}

func (c *correlator) findOwnPods() []int {
	x := c.x
	if !c.observed {
		return []int{}
	}
	if c.with.Kind == "Pod" {
		if c.in[c.wi] {
			return []int{}
		}
		return []int{c.wi}
	}
	if c.with.Kind == "Service" {
		o := c.withObs()
		out := []int{}
		if len(o.Selector) == 0 {
			return out
		}
		for _, i := range x.byKindNS("Pod", c.with.Namespace) {
			if !c.in[i] && subset(o.Selector, x.obs(i).Labels) {
				out = append(out, i)
			}
		}
		return out
	}
	q := ownerQuery{namespace: c.with.Namespace, kind: c.with.Kind, name: c.with.Name}
	out := []int{}
	for _, i := range x.byKindNS("Pod", c.with.Namespace) {
		if c.in[i] {
			continue
		}
		if _, ok := ownedBy(x.ancestors(i), q, c.with.Namespace); ok {
			out = append(out, i)
			if len(out) == MaxLimit {
				break
			}
		}
	}
	return out
}

// workload relates members to another workload or Pod: shared Nodes,
// ownership root, version and image.
func (c *correlator) workload(pods []int) {
	x := c.x
	o := c.withObs()
	theirs := c.ownPods()
	nodes := map[string]int{}
	for _, i := range theirs {
		if n := x.obs(i).Node; n != "" {
			nodes[n]++
		}
	}
	c.checked("shared Nodes: whether members run on a Node where " + c.withLabel() + " runs Pods")
	if len(theirs) == 0 && c.with.Kind != "Pod" {
		c.unobservable(c.withLabel() + " has no Pod in the snapshot outside the selection, so shared Nodes cannot be checked.")
	}
	var shared []int
	for _, i := range pods {
		if n := x.obs(i).Node; n != "" && nodes[n] > 0 {
			shared = append(shared, i)
		}
	}
	c.add(RelSharesNode, fmt.Sprintf("%d of %d members run on a Node shared with %d Pods of %s (%d Nodes)", len(shared), len(c.pos), len(theirs), c.withLabel(), len(nodes)), shared, nil)
	if c.with.Kind == "Pod" {
		root, _ := x.root(c.wi)
		version, _ := x.version(c.wi)
		c.checked("same owner and version as " + c.withLabel())
		var same, sameV []int
		for _, i := range pods {
			if i == c.wi {
				continue
			}
			if r, _ := x.root(i); refID(r) == refID(root) && refID(root) != refID(c.with) {
				same = append(same, i)
			}
			if v, _ := x.version(i); v == version && version != "no owner" {
				sameV = append(sameV, i)
			}
		}
		c.add(RelSameOwner, fmt.Sprintf("%d of %d members belong to %s, as %s does", len(same), len(c.pos), refLabel(root), c.withLabel()), same, nil)
		c.add(RelSameVersion, fmt.Sprintf("%d of %d members run %s, as %s does", len(sameV), len(c.pos), version, c.withLabel()), sameV, nil)
	}
	var images []string
	if c.with.Kind == "Pod" {
		_, images = x.version(c.wi)
	} else {
		images = podImages(o.Containers)
	}
	c.checked("same image: container image hashes shared with " + c.withLabel())
	if len(images) == 0 {
		c.unobservable(c.withLabel() + " has no collected image hash (only workload templates carry one), so shared images cannot be checked.")
		return
	}
	hashes := map[string]bool{}
	for _, img := range images {
		_, h, _ := strings.Cut(img, "=")
		hashes[h] = true
	}
	var sameImg []int
	for _, i := range pods {
		if i == c.wi && c.with.Kind == "Pod" {
			continue
		}
		_, mine := x.version(i)
		for _, img := range mine {
			if _, h, _ := strings.Cut(img, "="); hashes[h] {
				sameImg = append(sameImg, i)
				break
			}
		}
	}
	c.add(RelSameImage, fmt.Sprintf("%d of %d members run an image (by hash) that %s also runs", len(sameImg), len(c.pos), c.withLabel()), sameImg, nil)
}

// byKindNS returns the evidence of kind in namespace.
func (x *index) byKindNS(kind, namespace string) []int {
	if x.kindNS == nil {
		x.kindNS = map[string][]int{}
		for i := range x.b.Evidence {
			r := x.obs(i).Ref
			k := r.Kind + "\x00" + r.Namespace
			x.kindNS[k] = append(x.kindNS[k], i)
		}
	}
	return x.kindNS[kind+"\x00"+namespace]
}

// changeSet is the changes index of the part of the snapshot timing
// reads, built once: every resource that is not a Pod or an Event, the
// members and at most maxScope Pods of the other resource that can carry
// a failure signal, and the Events about all of them.
func (c *correlator) changeSet() *changes.Set {
	if c.set != nil {
		return c.set
	}
	x := c.x
	// Only Pods that can carry a failure signal (a warning or critical
	// finding, or an Event about them) are needed as evidence; Events
	// about every Pod of the other resource are kept for its changes.
	keep := map[int]bool{}
	names := map[string]bool{}
	for _, i := range c.pos {
		if x.signals(i) {
			keep[i] = true
		}
	}
	own := c.ownPods()
	if len(own) > maxScope {
		own = own[:maxScope]
	}
	for _, i := range own {
		r := x.obs(i).Ref
		names[nameID(r.Kind, r.Namespace, r.Name)] = true
		if x.signals(i) {
			keep[i] = true
		}
	}
	sub := domain.Bundle{SchemaVersion: x.b.SchemaVersion, Cluster: x.b.Cluster, Namespace: x.b.Namespace, CollectedAt: x.b.CollectedAt, Coverage: x.b.Coverage}
	var pos []int
	for i := range x.b.Evidence {
		k := x.obs(i).Ref.Kind
		if k == "Event" || (k == "Pod" && !keep[i]) {
			continue
		}
		pos = append(pos, i)
		r := x.obs(i).Ref
		names[nameID(r.Kind, r.Namespace, r.Name)] = true
	}
	for name := range names {
		pos = append(pos, x.events[name]...)
	}
	sort.Ints(pos)
	for _, i := range pos {
		sub.Evidence = append(sub.Evidence, x.b.Evidence[i])
	}
	var findings []domain.Finding
	for _, f := range x.r.Findings {
		if names[nameID(f.Resource.Kind, f.Resource.Namespace, f.Resource.Name)] || f.Resource.Kind == "Event" {
			findings = append(findings, f)
		}
	}
	// The report's topology covers the whole snapshot; the Set reads
	// evidence only from sub.
	c.graph = x.r.Topology
	if len(c.graph.Nodes) == 0 {
		c.graph = graph.Build(sub)
	}
	c.set = changes.NewSet(sub, c.graph, findings)
	return c.set
}

// signals reports whether the resource at i can have a failure signal:
// a warning or critical finding about it, or an Event about it.
func (x *index) signals(i int) bool {
	k := nameID(x.obs(i).Ref.Kind, x.obs(i).Ref.Namespace, x.obs(i).Ref.Name)
	return x.sevMax[k] >= sevWarning || len(x.events[k]) > 0
}

// failures are the dated first failure signals of the members at pos,
// oldest first.
func (x *index) failures(set *changes.Set, pos []int) []memberFailed {
	var failed []memberFailed
	for _, i := range pos {
		if !x.signals(i) {
			continue
		}
		if at, ids, ok := set.FirstFailure(x.obs(i).Ref.Key()); ok {
			failed = append(failed, memberFailed{pos: i, at: at, ids: ids})
		}
	}
	sort.SliceStable(failed, func(i, j int) bool { return failed[i].at.Before(failed[j].at) })
	return failed
}

// timing relates the other resource's changes, Events and own failure to
// the members' first failure signals.
func (c *correlator) timing() {
	x := c.x
	set := c.changeSet()
	failed := x.failures(set, c.pos)
	c.out.FailingMembers = len(failed)
	c.checked(fmt.Sprintf("timing: changes, Events and failures of %s from %s before the members' first failure signals to %s after them", c.withLabel(), human(c.window), human(aroundAfter)))
	if len(failed) == 0 {
		c.unobservable("No member has a dated failure signal (a warning or critical finding with a condition transition or failure Event time), so timing cannot be related.")
		return
	}
	first, last := failed[0].at, failed[len(failed)-1].at
	c.out.FirstFailureAt, c.out.LastFailureAt = first.Format(time.RFC3339), last.Format(time.RFC3339)
	from, to := first.Add(-c.window), last.Add(aroundAfter)
	var rels []Relation
	covered := map[string]bool{}
	withKey := ""
	if c.observed {
		withKey = x.obs(c.wi).Ref.Key()
	}
	if withKey != "" {
		for _, ch := range set.Timeline(withKey, from, to) {
			if i, ok := x.lookup(ch.Resource); ok && c.in[i] {
				continue
			}
			at, ok := parseTime(ch.At)
			if !ok {
				continue
			}
			for _, id := range ch.EvidenceRefs {
				covered[id] = true
			}
			if r, ok := c.timed(failed, at, refLabel(ch.Resource)+" "+ch.Summary, ch.Kind, RelChangeBefore, RelChangeAfter, ch.EvidenceRefs); ok {
				rels = append(rels, r)
			}
		}
	}
	// Other Events about the other resource itself.
	for _, ei := range x.events[nameID(c.with.Kind, c.with.Namespace, c.with.Name)] {
		id := x.b.Evidence[ei].ID
		if covered[id] {
			continue
		}
		e := x.obs(ei)
		at, ok := parseTime(e.EventTime)
		if !ok || at.Before(from) || at.After(to) {
			continue
		}
		what := "Event " + e.EventReason
		if e.EventCategory != "" {
			what += " (" + e.EventCategory + ")"
		}
		if e.EventCount > 1 {
			what += fmt.Sprintf(", %d occurrences", e.EventCount)
		}
		what += " about " + c.withLabel()
		if r, ok := c.timed(failed, at, what, "event", RelEventBefore, RelEventAfter, []string{id}); ok {
			rels = append(rels, r)
		}
	}
	// The other resource's own first failure (or of what it owns).
	if withKey != "" {
		if r, ok := c.ownFailure(set, withKey, failed); ok {
			rels = append(rels, r)
		}
	}
	sort.SliceStable(rels, func(i, j int) bool {
		if rels[i].Holds != rels[j].Holds {
			return rels[i].Holds > rels[j].Holds
		}
		return rels[i].BeforeSeconds < rels[j].BeforeSeconds
	})
	if len(rels) > maxTiming {
		c.checked(fmt.Sprintf("%d timing relations found; the %d holding for the most members are listed", len(rels), maxTiming))
		rels = rels[:maxTiming]
	}
	c.out.Relations = append(c.out.Relations, rels...)
}

// ownFailure dates the earliest failure signal of the other resource or
// of what it owns, selects or routes to, members excluded.
func (c *correlator) ownFailure(set *changes.Set, withKey string, failed []memberFailed) (Relation, bool) {
	x := c.x
	var own memberFailed
	var ownRef domain.ResourceRef
	found := false
	keys := make([]string, 0)
	for key := range set.Related(withKey) {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > maxScope {
		keys = keys[:maxScope]
	}
	for _, key := range keys {
		i, inSnap := c.keyPos(key)
		if inSnap && c.in[i] {
			continue
		}
		at, ids, ok := set.FirstFailure(key)
		if !ok {
			continue
		}
		if !found || at.Before(own.at) {
			own, found = memberFailed{at: at, ids: ids}, true
			ownRef = domain.ResourceRef{}
			if inSnap {
				ownRef = x.obs(i).Ref
			}
		}
	}
	if !found {
		return Relation{}, false
	}
	what := "first failure signal of " + c.withLabel()
	if ownRef.Name != "" && refID(ownRef) != refID(c.with) {
		what += " (on " + refLabel(ownRef) + ")"
	}
	return c.timed(failed, own.at, what, "failure", RelFailedBefore, RelFailedAfter, own.ids)
}

// keyPos finds the evidence of a domain.ResourceRef.Key among what
// changeSet indexed.
func (c *correlator) keyPos(key string) (int, bool) {
	c.changeSet()
	if c.keys == nil {
		c.keys = make(map[string]domain.ResourceRef, len(c.graph.Nodes))
		for _, n := range c.graph.Nodes {
			c.keys[n.ID] = n.Resource
		}
	}
	r, ok := c.keys[key]
	if !ok {
		return 0, false
	}
	return c.x.lookup(r)
}

// timed relates one dated thing of the other resource to the members'
// failures: members failing within the window after it ("before"), or,
// when none, members failing shortly before it ("after").
func (c *correlator) timed(failed []memberFailed, at time.Time, what, changeKind, before, after string, ids []string) (Relation, bool) {
	var hold []memberFailed
	for _, f := range failed {
		if !f.at.Before(at) && f.at.Sub(at) <= c.window {
			hold = append(hold, f)
		}
	}
	kind := before
	if len(hold) == 0 {
		for _, f := range failed {
			if f.at.Before(at) && at.Sub(f.at) <= aroundAfter {
				hold = append(hold, f)
			}
		}
		kind = after
	}
	if len(hold) == 0 {
		return Relation{}, false
	}
	gaps := make([]time.Duration, 0, len(hold))
	for _, f := range hold {
		d := f.at.Sub(at)
		if d < 0 {
			d = -d
		}
		gaps = append(gaps, d)
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
	nearest, median := gaps[0], gaps[len(gaps)/2]
	r := Relation{Kind: kind, Type: TypeTiming, Holds: len(hold), Of: len(failed), At: at.Format(time.RFC3339), ChangeKind: changeKind, BeforeSeconds: int64(nearest / time.Second), MedianSeconds: int64(median / time.Second), Proximity: changes.Proximity(nearest), Sample: []domain.ResourceRef{}}
	r.Coverage = fmt.Sprintf("%d of %d failing members", r.Holds, r.Of)
	if kind == before {
		r.Summary = fmt.Sprintf("%s at %s: %s before the first member failure after it; %d of %d failing members failed within %s after it (median %s)", what, r.At, human(nearest), len(hold), len(failed), human(c.window), human(median))
	} else {
		r.Summary = fmt.Sprintf("%s at %s: %s after the last member failure before it; %d of %d failing members failed within %s before it", what, r.At, human(nearest), len(hold), len(failed), human(aroundAfter))
	}
	r.Summary = evidence.SafeText(r.Summary, 400)
	var memberIDs []string
	for _, f := range hold {
		memberIDs = append(memberIDs, f.ids...)
		if len(r.Sample) < MaxSample {
			r.Sample = append(r.Sample, safeRef(c.x.obs(f.pos).Ref))
		}
	}
	r.EvidenceRefs = c.ids(nil, append(append([]string{}, ids...), memberIDs...))
	return r, true
}

// coverageResources are the lists relations are read from.
var coverageResources = map[string]bool{"pods": true, "events": true, "nodes": true, "services": true, "endpointslices": true, "networkpolicies": true, "persistentvolumeclaims": true, "replicasets": true, "deployments": true, "statefulsets": true, "daemonsets": true}

// coverage names partial or missing lists and expired Events.
func (c *correlator) coverage() {
	seen := map[string]bool{}
	for _, cv := range c.x.b.Coverage {
		_, resource, _ := strings.Cut(cv.Resource, "Resource=")
		if !coverageResources[resource] {
			continue
		}
		seen[resource] = true
		if cv.Status != "complete" {
			line := resource + " were collected " + cv.Status
			if cv.Reason != "" {
				line += " (" + cv.Reason + ")"
			}
			c.unobservable(evidence.SafeText(line+"; relations through them may be missing.", 240))
		}
	}
	if !seen["nodes"] && len(c.x.nodes) == 0 {
		c.unobservable("Nodes were not collected (they need cluster-scoped read): Node conditions, zones and their changes cannot be shown.")
	}
	var oldest time.Time
	for _, i := range c.x.byKind("Event") {
		if t, ok := parseTime(c.x.obs(i).EventTime); ok && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	if first, ok := parseTime(c.out.FirstFailureAt); ok && !oldest.IsZero() && first.Add(-c.window).Before(oldest) {
		c.unobservable("Events older than " + oldest.Format(time.RFC3339) + " are not in the snapshot (Events expire, by default after 1h): earlier event-based changes cannot be shown.")
	}
}

// byKind returns the evidence of kind in any namespace.
func (x *index) byKind(kind string) []int {
	var out []int
	for ns := range x.nsSeen {
		out = append(out, x.byKindNS(kind, ns)...)
	}
	out = append(out, x.byKindNS(kind, "")...)
	sort.Ints(out)
	return out
}

func uniq(xs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range xs {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// human writes a duration in words: "45 seconds", "4 minutes",
// "1 hour 5 minutes".
func human(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d < time.Minute:
		return plural(int64(d/time.Second), "second")
	case d < time.Hour:
		return plural(int64(d/time.Minute), "minute")
	}
	h, m := int64(d/time.Hour), int64((d%time.Hour)/time.Minute)
	if m == 0 {
		return plural(h, "hour")
	}
	return plural(h, "hour") + " " + plural(m, "minute")
}
