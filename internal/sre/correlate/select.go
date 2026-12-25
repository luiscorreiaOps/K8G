package correlate

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
)

// Bounds of a selection.
const (
	// DefaultLimit is the member cap when Query.Limit is 0.
	DefaultLimit = 5000
	// MaxLimit is the highest Query.Limit accepted.
	MaxLimit = 20000
	// MaxRefs bounds Query.Refs.
	MaxRefs = 20000
	// MaxSample bounds every sample of members in a result.
	MaxSample = 10
	// maxQueryText bounds each text field of a Query.
	maxQueryText = 1024
)

// Status values (Query.Status, comma-separated for "any of"). A member can
// be in several at once.
const (
	// StatusFailing: a Pod in phase Failed, with a container waiting in a
	// failure state (CrashLoopBackOff, ImagePullBackOff, ErrImagePull,
	// CreateContainerConfigError, CreateContainerError, InvalidImageName,
	// RunContainerError, ContainerCannotRun, PreCreateHookError,
	// PostStartHookError) or terminated in one (Error, OOMKilled,
	// ContainerCannotRun, DeadlineExceeded, StartError) outside phase
	// Succeeded; or any resource with a critical finding.
	StatusFailing = "failing"
	// StatusRestarting: containers restarted at least once (any kind with
	// containers).
	StatusRestarting = "restarting"
	// StatusPending: a Pod in phase Pending.
	StatusPending = "pending"
	// StatusNotReady: a Running Pod with a regular container reporting
	// ready "False".
	StatusNotReady = "not-ready"
	// StatusHealthy: a Pod Running or Succeeded that is not failing, not
	// not-ready and has no warning or critical finding; another kind
	// without a warning or critical finding.
	StatusHealthy = "healthy"
	// StatusWithFindings: at least one warning or critical finding about
	// the resource itself.
	StatusWithFindings = "with-findings"
)

// Statuses lists the Status values in display order.
var Statuses = []string{StatusFailing, StatusPending, StatusNotReady, StatusRestarting, StatusHealthy, StatusWithFindings}

// ErrInvalid marks a Query or reference that cannot be used (a bad label
// selector, an unknown status, an ambiguous owner): callers exit 2.
var ErrInvalid = errors.New("invalid selection")

// ErrEmpty is returned by Correlate for a Selection without members:
// callers exit 3.
var ErrEmpty = errors.New("the selection has no members")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, evidence.Safe(fmt.Sprintf(format, args...)))
}

// Query says which resources of a snapshot to select. Every criterion that
// is set must hold (AND); the zero Query selects every Pod.
type Query struct {
	// Namespace is one namespace or a comma-separated list; "" means every
	// observed namespace.
	Namespace string `json:"namespace,omitempty"`
	// Kinds are matched without regard to case ("pod", "Deployment"), with
	// the short names po, deploy, rs, sts, ds, svc, cm, pvc, pv, no, ep and
	// netpol. Empty means Pod, unless Refs are given (then any kind). "*"
	// means every kind except Event.
	Kinds []string `json:"kinds,omitempty"`
	// Labels is a Kubernetes label selector (labels.Parse): "app=web",
	// "tier in (a,b)", "!canary". Labels are collected hashed, so "gt" and
	// "lt" are refused.
	Labels string `json:"labels,omitempty"`
	// Owner is a workload "Kind/name" or "namespace/Kind/name": members
	// owned by it directly or through ReplicaSets and other owners.
	Owner string `json:"owner,omitempty"`
	// Node is the exact name of the Node members run on.
	Node string `json:"node,omitempty"`
	// Name holds search words: matched without regard to case against the
	// member's name, where space, "-", "_", "." and "/" are the same
	// separator; every word must appear.
	Name string `json:"name,omitempty"`
	// Status is one of Statuses, or several separated by commas (any of).
	Status string `json:"status,omitempty"`
	// Refs are explicit members, for example from a console multi-select
	// or a file. Kind is matched without regard to case; an empty
	// Namespace matches the name in any namespace (and cluster-scoped
	// kinds); Cluster and UID, when set, must match.
	Refs []domain.ResourceRef `json:"refs,omitempty"`
	// Limit caps the members kept, in namespace, kind and name order:
	// DefaultLimit when 0, at most MaxLimit.
	Limit int `json:"limit,omitempty"`
}

// Selection is the result of Select. Members are sorted by namespace,
// kind, name and UID; Total counts every match before Limit.
type Selection struct {
	Query     Query                `json:"query"`
	Members   []domain.ResourceRef `json:"members"`
	Truncated bool                 `json:"truncated"`
	Total     int                  `json:"total"`
	// Unresolved are the Query.Refs that matched no observed resource.
	Unresolved []domain.ResourceRef `json:"unresolved,omitempty"`
}

// kindAliases are the lower-case and short kind names accepted in
// Query.Kinds, Query.Owner, refs and the other resource.
var kindAliases = func() map[string]string {
	m := map[string]string{}
	for _, k := range []string{"Pod", "Deployment", "ReplicaSet", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service", "EndpointSlice", "ConfigMap", "Secret", "PersistentVolumeClaim", "PersistentVolume", "Node", "Namespace", "NetworkPolicy", "Ingress", "HorizontalPodAutoscaler", "PodDisruptionBudget", "Event"} {
		m[strings.ToLower(k)] = k
	}
	for k, v := range shortKinds {
		m[k] = v
	}
	return m
}()

// shortKinds are kubectl-style short names.
var shortKinds = map[string]string{"po": "Pod", "pods": "Pod", "deploy": "Deployment", "deployments": "Deployment", "rs": "ReplicaSet", "sts": "StatefulSet", "ds": "DaemonSet", "svc": "Service", "services": "Service", "cm": "ConfigMap", "pvc": "PersistentVolumeClaim", "pv": "PersistentVolume", "no": "Node", "nodes": "Node", "ep": "Endpoints", "netpol": "NetworkPolicy", "job": "Job", "jobs": "Job", "cj": "CronJob", "hpa": "HorizontalPodAutoscaler", "secrets": "Secret", "configmaps": "ConfigMap", "statefulsets": "StatefulSet", "daemonsets": "DaemonSet", "replicasets": "ReplicaSet", "persistentvolumeclaims": "PersistentVolumeClaim", "networkpolicies": "NetworkPolicy", "cronjobs": "CronJob"}

// compiled is a validated Query.
type compiled struct {
	namespaces map[string]bool
	kinds      map[string]bool // lower-case kinds; nil = any but Event
	allKinds   bool
	labels     []hashedRequirement
	owner      *ownerQuery
	node       string
	words      []string
	statuses   []string
	refs       map[string][]domain.ResourceRef // by nameID
	limit      int
}

type ownerQuery struct{ namespace, kind, name string }

// hashedRequirement is one label selector requirement with its key and
// values hashed the way the collector hashes labels.
type hashedRequirement struct {
	key    string
	op     selection.Operator
	values map[string]bool
}

func (r hashedRequirement) matches(l map[string]string) bool {
	v, has := l[r.key]
	switch r.op {
	case selection.Equals, selection.DoubleEquals, selection.In:
		return has && r.values[v]
	case selection.NotEquals, selection.NotIn:
		return !has || !r.values[v]
	case selection.Exists:
		return has
	case selection.DoesNotExist:
		return !has
	}
	return false
}

// parseLabels validates a label selector and hashes it for matching.
func parseLabels(s string) ([]hashedRequirement, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	if len(s) > maxQueryText {
		return nil, invalid("label selector longer than %d bytes", maxQueryText)
	}
	sel, err := labels.Parse(s)
	if err != nil {
		return nil, invalid("label selector: %s", err.Error())
	}
	reqs, _ := sel.Requirements()
	out := make([]hashedRequirement, 0, len(reqs))
	for _, r := range reqs {
		switch r.Operator() {
		case selection.GreaterThan, selection.LessThan:
			return nil, invalid("label selector: %q compares numbers, but labels are collected hashed; use =, !=, in, notin or exists", r.Key()+" "+string(r.Operator()))
		}
		h := hashedRequirement{key: domain.Hash(r.Key()), op: r.Operator(), values: map[string]bool{}}
		for _, v := range r.ValuesUnsorted() {
			h.values[domain.Hash(v)] = true
		}
		out = append(out, h)
	}
	return out, nil
}

// NameWords splits a name search into lower-case words: space, "-", "_",
// "." and "/" separate words.
func NameWords(s string) []string {
	return strings.Fields(normalizeName(s))
}

func normalizeName(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', '.', '/':
			return ' '
		}
		return r
	}, strings.ToLower(s))
}

// nameMatches reports whether every word appears in name (normalized).
func nameMatches(words []string, name string) bool {
	if len(words) == 0 {
		return true
	}
	n := normalizeName(name)
	for _, w := range words {
		if !strings.Contains(n, w) {
			return false
		}
	}
	return true
}

// ParseStatus validates a Status value: one of Statuses or several,
// comma-separated.
func ParseStatus(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		ok := false
		for _, known := range Statuses {
			if p == known {
				ok = true
			}
		}
		if !ok {
			return nil, invalid("unknown status %q; use %s", p, strings.Join(Statuses, ", "))
		}
		out = append(out, p)
	}
	return out, nil
}

// parseOwner reads "Kind/name" or "namespace/Kind/name".
func parseOwner(s string) (*ownerQuery, error) {
	if s == "" {
		return nil, nil
	}
	ns, kind, name, err := domain.ParseTarget(s)
	if err != nil {
		return nil, invalid("owner: %s", err.Error())
	}
	if k, ok := kindAliases[strings.ToLower(kind)]; ok {
		kind = k
	}
	return &ownerQuery{namespace: ns, kind: kind, name: name}, nil
}

func (x *index) compile(q Query) (*compiled, error) {
	c := &compiled{namespaces: map[string]bool{}, node: q.Node}
	for _, f := range []string{q.Namespace, q.Labels, q.Owner, q.Node, q.Name, q.Status} {
		if len(f) > maxQueryText {
			return nil, invalid("a query field is longer than %d bytes", maxQueryText)
		}
	}
	switch {
	case q.Limit == 0:
		c.limit = DefaultLimit
	case q.Limit < 0 || q.Limit > MaxLimit:
		return nil, invalid("limit must be between 1 and %d", MaxLimit)
	default:
		c.limit = q.Limit
	}
	for _, n := range domain.SplitNamespaces(q.Namespace) {
		c.namespaces[n] = true
	}
	if len(q.Refs) > MaxRefs {
		return nil, invalid("at most %d refs", MaxRefs)
	}
	switch {
	case len(q.Kinds) == 0 && len(q.Refs) == 0:
		c.kinds = map[string]bool{"pod": true}
	case len(q.Kinds) == 0:
		c.allKinds = true
	}
	for _, k := range q.Kinds {
		k = strings.TrimSpace(k)
		switch {
		case k == "*" || strings.EqualFold(k, "all"):
			c.allKinds = true
			continue
		case !refKind.MatchString(k):
			return nil, invalid("kind must be 1 to 63 letters and digits, starting with a letter")
		}
		if a, ok := kindAliases[strings.ToLower(k)]; ok {
			k = a
		}
		if c.kinds == nil {
			c.kinds = map[string]bool{}
		}
		c.kinds[strings.ToLower(k)] = true
	}
	if c.allKinds {
		c.kinds = nil
	}
	var err error
	if c.labels, err = parseLabels(q.Labels); err != nil {
		return nil, err
	}
	if c.owner, err = parseOwner(q.Owner); err != nil {
		return nil, err
	}
	if c.statuses, err = ParseStatus(q.Status); err != nil {
		return nil, err
	}
	c.words = NameWords(q.Name)
	if len(q.Refs) > 0 {
		c.refs = map[string][]domain.ResourceRef{}
		for _, r := range q.Refs {
			if r.Kind == "" || r.Name == "" {
				return nil, invalid("a ref needs a kind and a name")
			}
			k := nameID(r.Kind, r.Namespace, r.Name)
			c.refs[k] = append(c.refs[k], r)
		}
	}
	return c, nil
}

// Select returns the members of b that q selects. r is the report built
// from b; its findings decide the "with-findings", "failing" and
// "healthy" statuses. An invalid q returns an error wrapping ErrInvalid; a
// query that matches nothing returns an empty Selection and no error.
func Select(b domain.Bundle, r domain.Report, q Query) (Selection, error) {
	return newIndex(b, r).selectMembers(q)
}

func (x *index) selectMembers(q Query) (Selection, error) {
	c, err := x.compile(q)
	if err != nil {
		return Selection{Query: q}, err
	}
	sel := Selection{Query: q, Members: []domain.ResourceRef{}}
	hits, matchedRefs, ownerNS := x.match(c)
	if len(ownerNS) > 1 && c.owner.namespace == "" {
		var list []string
		for n := range ownerNS {
			list = append(list, n)
		}
		sort.Strings(list)
		return Selection{Query: q}, invalid("owner %s/%s exists in several namespaces (%s); name it as namespace/Kind/name", c.owner.kind, c.owner.name, strings.Join(list, ", "))
	}
	sort.Slice(hits, func(a, b int) bool { return lessRef(x.obs(hits[a]).Ref, x.obs(hits[b]).Ref) })
	sel.Total = len(hits)
	if len(hits) > c.limit {
		hits, sel.Truncated = hits[:c.limit], true
	}
	for _, i := range hits {
		sel.Members = append(sel.Members, x.obs(i).Ref)
	}
	for _, r := range q.Refs {
		if !matchedRefs[refID(r)] {
			sel.Unresolved = append(sel.Unresolved, safeRef(r))
		}
	}
	return sel, nil
}

// match returns every evidence position c selects, before the limit, in
// evidence order; the refs that matched; and, with an owner, the
// namespaces it was found in.
func (x *index) match(c *compiled) (hits []int, matchedRefs, ownerNS map[string]bool) {
	if c.owner != nil {
		ownerNS = map[string]bool{}
	}
	matchedRefs = map[string]bool{}
	seen := map[string]bool{}
	for i := range x.b.Evidence {
		o := x.obs(i)
		ref := o.Ref
		lk := strings.ToLower(ref.Kind)
		if c.kinds != nil && !c.kinds[lk] {
			continue
		}
		if c.kinds == nil && ref.Kind == "Event" {
			continue
		}
		if len(c.namespaces) > 0 && !c.namespaces[ref.Namespace] {
			continue
		}
		if c.refs != nil {
			hit := false
			wants := c.refs[nameID(ref.Kind, ref.Namespace, ref.Name)]
			if ref.Namespace != "" {
				wants = append(wants, c.refs[nameID(ref.Kind, "", ref.Name)]...)
			}
			for _, want := range wants {
				if (want.Cluster == "" || want.Cluster == ref.Cluster) && (want.UID == "" || want.UID == ref.UID) {
					hit = true
					matchedRefs[refID(want)] = true
				}
			}
			if !hit {
				continue
			}
		}
		if c.node != "" && o.Node != c.node {
			continue
		}
		if !nameMatches(c.words, ref.Name) {
			continue
		}
		if !labelsMatch(c.labels, o.Labels) {
			continue
		}
		if c.owner != nil {
			ns, ok := ownedBy(x.ancestors(i), *c.owner, ref.Namespace)
			if !ok {
				continue
			}
			ownerNS[ns] = true
		}
		if len(c.statuses) > 0 && !hasStatus(x.facts(i), c.statuses) {
			continue
		}
		id := refID(ref)
		if seen[id] {
			continue
		}
		seen[id] = true
		hits = append(hits, i)
	}
	return hits, matchedRefs, ownerNS
}

func labelsMatch(reqs []hashedRequirement, l map[string]string) bool {
	for _, r := range reqs {
		if !r.matches(l) {
			return false
		}
	}
	return true
}

// ownedBy reports whether an owner chain contains the queried owner, and
// the namespace it was found in.
func ownedBy(chain []domain.ResourceRef, q ownerQuery, memberNS string) (string, bool) {
	for _, a := range chain {
		ns := a.Namespace
		if ns == "" {
			ns = memberNS
		}
		if strings.EqualFold(a.Kind, q.kind) && a.Name == q.name && (q.namespace == "" || q.namespace == ns) {
			return ns, true
		}
	}
	return "", false
}

func hasStatus(f facts, statuses []string) bool {
	for _, s := range statuses {
		if f.is(s) {
			return true
		}
	}
	return false
}

func (f facts) is(status string) bool {
	switch status {
	case StatusFailing:
		return f.failing
	case StatusRestarting:
		return f.restarting
	case StatusPending:
		return f.pending
	case StatusNotReady:
		return f.notReady
	case StatusHealthy:
		return f.healthy
	case StatusWithFindings:
		return f.withFindings
	}
	return false
}

// members resolves a Selection's members to evidence positions, in order,
// skipping members not in the snapshot.
func (x *index) members(s Selection) []int {
	out := make([]int, 0, len(s.Members))
	seen := map[int]bool{}
	for _, m := range s.Members {
		if i, ok := x.lookup(m); ok && !seen[i] {
			seen[i] = true
			out = append(out, i)
		}
	}
	return out
}
