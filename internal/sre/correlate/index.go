package correlate

import (
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// refID is a cheap, exact identity of a ResourceRef (no hashing), used
// for lookups inside one snapshot.
func refID(r domain.ResourceRef) string {
	return r.Cluster + "\x00" + r.Kind + "\x00" + r.Namespace + "\x00" + r.Name + "\x00" + r.UID
}

// nameID identifies a resource by kind (lower case), namespace and name,
// ignoring cluster, API version and UID.
func nameID(kind, namespace, name string) string {
	return strings.ToLower(kind) + "\x00" + namespace + "\x00" + name
}

// zoneLabels are the Node labels that name its zone, compared by hash
// like every collected label.
var zoneLabels = []string{domain.Hash("topology.kubernetes.io/zone"), domain.Hash("failure-domain.beta.kubernetes.io/zone")}

// revisionLabel is the controller-revision-hash Pod label of StatefulSet
// and DaemonSet Pods, compared by hash.
var revisionLabel = domain.Hash("controller-revision-hash")

// index is a snapshot looked up by resource: built once per call, cheap
// enough for a 10,000-Pod bundle.
type index struct {
	b       domain.Bundle
	r       domain.Report
	byID    map[string]int   // evidence position by refID
	byName  map[string][]int // evidence positions by nameID
	kinds   map[string]string
	nodes   map[string]int      // Node evidence position by name
	events  map[string][]int    // Event positions by nameID of the regarded resource
	finding map[string][]int    // finding positions by nameID of their resource
	sevMax  map[string]int      // worst finding severity (sevRank) by nameID
	owned   map[string][]int    // positions of resources by refID of a direct owner
	nsSeen  map[string]struct{} // namespaces with evidence
	kindNS  map[string][]int    // positions by kind and namespace, built on first use
}

func newIndex(b domain.Bundle, r domain.Report) *index {
	x := &index{b: b, r: r, byID: make(map[string]int, len(b.Evidence)), byName: make(map[string][]int, len(b.Evidence)), kinds: map[string]string{}, nodes: map[string]int{}, events: map[string][]int{}, finding: map[string][]int{}, sevMax: map[string]int{}, owned: map[string][]int{}, nsSeen: map[string]struct{}{}}
	for i := range b.Evidence {
		o := &b.Evidence[i].Observation
		ref := o.Ref
		x.byID[refID(ref)] = i
		n := nameID(ref.Kind, ref.Namespace, ref.Name)
		x.byName[n] = append(x.byName[n], i)
		x.kinds[strings.ToLower(ref.Kind)] = ref.Kind
		if ref.Namespace != "" {
			x.nsSeen[ref.Namespace] = struct{}{}
		}
		switch ref.Kind {
		case "Node":
			x.nodes[ref.Name] = i
		case "Event":
			if o.Regarding != nil {
				k := nameID(o.Regarding.Kind, o.Regarding.Namespace, o.Regarding.Name)
				x.events[k] = append(x.events[k], i)
			}
		}
		for _, ow := range o.Owners {
			id := refID(ow)
			x.owned[id] = append(x.owned[id], i)
		}
	}
	for i, f := range r.Findings {
		k := nameID(f.Resource.Kind, f.Resource.Namespace, f.Resource.Name)
		x.finding[k] = append(x.finding[k], i)
		if rank := sevRank(f.Severity); rank > x.sevMax[k] {
			x.sevMax[k] = rank
		}
	}
	return x
}

func (x *index) obs(i int) *domain.Observation { return &x.b.Evidence[i].Observation }

// lookup finds the observed evidence of ref: by exact identity, else by
// kind, namespace and name when that is unambiguous.
func (x *index) lookup(ref domain.ResourceRef) (int, bool) {
	if i, ok := x.byID[refID(ref)]; ok {
		return i, true
	}
	ps := x.byName[nameID(ref.Kind, ref.Namespace, ref.Name)]
	if len(ps) == 1 && (ref.UID == "" || x.obs(ps[0]).Ref.UID == ref.UID) {
		return ps[0], true
	}
	return 0, false
}

// ancestors returns the owner chain of the resource at i, nearest first:
// every owner reference, followed upward through observed owners, at most
// eight levels and 32 entries. Unobserved owners are kept as referenced.
func (x *index) ancestors(i int) []domain.ResourceRef {
	var out []domain.ResourceRef
	seen := map[string]bool{}
	level := x.obs(i).Owners
	for depth := 0; depth < 8 && len(level) > 0 && len(out) < 32; depth++ {
		var next []domain.ResourceRef
		for _, ow := range level {
			id := refID(ow)
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, ow)
			if j, ok := x.lookup(ow); ok {
				next = append(next, x.obs(j).Owners...)
			}
		}
		level = next
	}
	return out
}

// root is the ownership root of the resource at i: owner references are
// followed upward while each step has exactly one owner (as
// changes.Root does). A resource without owners is its own root.
func (x *index) root(i int) (domain.ResourceRef, bool) {
	o := x.obs(i)
	if len(o.Owners) != 1 {
		return o.Ref, false
	}
	cur := o.Owners[0]
	seen := map[string]bool{}
	for depth := 0; depth < 8; depth++ {
		id := refID(cur)
		if seen[id] {
			break
		}
		seen[id] = true
		j, ok := x.lookup(cur)
		if !ok {
			break
		}
		owners := x.obs(j).Owners
		if len(owners) != 1 {
			cur = x.obs(j).Ref
			break
		}
		cur = owners[0]
	}
	if j, ok := x.lookup(cur); ok {
		cur = x.obs(j).Ref
	}
	return cur, true
}

// zone is the hashed zone label of a Node, shortened for display, or "".
func (x *index) zone(node string) string {
	i, ok := x.nodes[node]
	if !ok {
		return ""
	}
	labels := x.obs(i).Labels
	for _, k := range zoneLabels {
		if v := labels[k]; len(v) >= 10 {
			return "zone#" + v[:10]
		}
	}
	return ""
}

// version names what a Pod runs: its owning ReplicaSet (with revision),
// or its StatefulSet or DaemonSet revision when the Pod's
// controller-revision-hash label matches one the owner reports. images
// are the template's container image hashes, shortened ("app=img#…").
func (x *index) version(i int) (name string, images []string) {
	o := x.obs(i)
	if o.Ref.Kind != "Pod" {
		return "", nil
	}
	if len(o.Owners) == 0 {
		return "no owner", podImages(o.Containers)
	}
	ow := o.Owners[0]
	j, ok := x.lookup(ow)
	if !ok {
		return ow.Kind + " " + ow.Name + " (not collected)", podImages(o.Containers)
	}
	owner := x.obs(j)
	switch owner.Ref.Kind {
	case "ReplicaSet":
		name = "ReplicaSet " + owner.Ref.Name
		if owner.Revision != "" {
			name += " (revision " + owner.Revision + ")"
		}
		return name, podImages(owner.Containers)
	case "StatefulSet", "DaemonSet":
		h := o.Labels[revisionLabel]
		switch {
		case h != "" && owner.UpdateRevision != "" && h == domain.Hash(owner.UpdateRevision):
			return owner.Ref.Kind + " " + owner.Ref.Name + " revision " + owner.UpdateRevision, podImages(owner.Containers)
		case h != "" && owner.CurrentRevision != "" && h == domain.Hash(owner.CurrentRevision):
			return owner.Ref.Kind + " " + owner.Ref.Name + " revision " + owner.CurrentRevision, nil
		}
		return owner.Ref.Kind + " " + owner.Ref.Name + " (revision not known)", nil
	}
	return owner.Ref.Kind + " " + owner.Ref.Name, podImages(o.Containers)
}

// podImages lists container image hashes as "name=img#<12 hex>", sorted.
// Only the hash of the image reference is collected, never the reference.
func podImages(cs []domain.Container) []string {
	var out []string
	for _, c := range cs {
		if c.ImageHash != "" && len(c.ImageHash) >= 12 && !c.IsInit {
			out = append(out, c.Name+"=img#"+c.ImageHash[:12])
		}
	}
	sort.Strings(out)
	return out
}

// facts are a member's derived states (see Status*).
type facts struct {
	failing, pending, restarting, notReady, healthy, withFindings bool
	restarts                                                      int64
}

// failWaiting and failTerminated are container states that make a Pod
// failing.
var (
	failWaiting = map[string]bool{"CrashLoopBackOff": true, "ImagePullBackOff": true, "ErrImagePull": true, "CreateContainerConfigError": true, "CreateContainerError": true, "InvalidImageName": true, "RunContainerError": true, "ContainerCannotRun": true, "PreCreateHookError": true, "PostStartHookError": true}
	failTerm    = map[string]bool{"Error": true, "OOMKilled": true, "ContainerCannotRun": true, "DeadlineExceeded": true, "StartError": true}
)

// sevRank is a finding severity as stored in index.sevMax: 0 none or
// unknown, 1 info, 2 warning, 3 critical.
func sevRank(s string) int {
	switch s {
	case "critical":
		return sevCritical
	case "warning":
		return sevWarning
	case "info":
		return 1
	}
	return 0
}

const (
	sevWarning  = 2
	sevCritical = 3
)

func (x *index) facts(i int) facts {
	o := x.obs(i)
	worst := x.sevMax[nameID(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)]
	f := facts{withFindings: worst >= sevWarning}
	for _, c := range o.Containers {
		f.restarts += int64(c.Restarts)
	}
	f.restarting = f.restarts > 0
	if o.Ref.Kind != "Pod" {
		f.failing = worst >= sevCritical
		f.healthy = worst < sevWarning
		return f
	}
	f.pending = o.Phase == "Pending"
	f.failing = o.Phase == "Failed" || worst >= sevCritical
	for _, c := range o.Containers {
		if failWaiting[c.Waiting] || (failTerm[c.Terminated] && o.Phase != "Succeeded") {
			f.failing = true
		}
		if !c.IsInit && c.Ready == "False" && o.Phase == "Running" {
			f.notReady = true
		}
	}
	f.healthy = (o.Phase == "Running" || o.Phase == "Succeeded") && !f.failing && !f.notReady && worst < sevWarning
	return f
}

// parseTime reads an RFC3339 time from collected evidence.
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

// safeRef returns r with its text fields sanitized for output.
func safeRef(r domain.ResourceRef) domain.ResourceRef {
	r.Cluster, r.APIVersion, r.Kind = evidence.Safe(r.Cluster), evidence.Safe(r.APIVersion), evidence.Safe(r.Kind)
	r.Namespace, r.Name, r.UID, r.ResourceVersion = evidence.Safe(r.Namespace), evidence.Safe(r.Name), evidence.Safe(r.UID), evidence.Safe(r.ResourceVersion)
	return r
}

// refLabel is "Kind namespace/name" for summaries, sanitized.
func refLabel(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return evidence.Safe(r.Kind) + " " + evidence.Safe(r.Name)
	}
	return evidence.Safe(r.Kind) + " " + evidence.Safe(r.Namespace) + "/" + evidence.Safe(r.Name)
}

func lessRef(a, b domain.ResourceRef) bool {
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.UID < b.UID
}

func safeText(s string) string { return evidence.Safe(s) }
