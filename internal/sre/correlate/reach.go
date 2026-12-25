package correlate

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/netreach"
)

// Bounds of the reachability check: members are grouped by namespace and
// labels (Pods of one ReplicaSet share both), and each group's verdict
// holds for all its members.
const (
	maxReachGroups = 4
	maxReachPorts  = 2
)

// reach asks netreach whether NetworkPolicies allow traffic from the
// members to the other resource, and back, on its declared ports.
func (c *correlator) reach(pods []int) {
	x := c.x
	if !c.observed || len(pods) == 0 {
		return
	}
	policies := false
	for i := range x.b.Evidence {
		if domain.NetworkPolicyEngine(x.obs(i).Ref) != "" {
			policies = true
			break
		}
	}
	if !policies {
		c.checked("NetworkPolicy reachability: no network policy was collected, so none isolates the members or " + c.withLabel())
		return
	}
	theirs := c.ownPods()
	// netreach evaluates at most 50 Pod pairs.
	if len(theirs) > 50 {
		theirs = theirs[:50]
	}
	// Groups of members with the same namespace and labels, largest first.
	type group struct {
		rep     int
		members []int
	}
	byKey := map[string]*group{}
	var groups []*group
	for _, i := range pods {
		o := x.obs(i)
		k := o.Ref.Namespace + "\x00" + labelKey(o.Labels)
		g := byKey[k]
		if g == nil {
			g = &group{rep: i}
			byKey[k] = g
			groups = append(groups, g)
		}
		g.members = append(g.members, i)
	}
	sort.SliceStable(groups, func(a, b int) bool { return len(groups[a].members) > len(groups[b].members) })
	evaluated := 0
	if len(groups) > maxReachGroups {
		groups = groups[:maxReachGroups]
	}
	for _, g := range groups {
		evaluated += len(g.members)
	}
	// A smaller bundle: every non-Pod, non-Event resource, the group
	// representatives and the other resource's Pods.
	sub := domain.Bundle{SchemaVersion: x.b.SchemaVersion, Cluster: x.b.Cluster, ClusterIdentity: x.b.ClusterIdentity, Namespace: x.b.Namespace, CollectedAt: x.b.CollectedAt, Coverage: x.b.Coverage, NetworkPolicyEnforcement: x.b.NetworkPolicyEnforcement}
	keep := map[int]bool{}
	for _, g := range groups {
		keep[g.rep] = true
	}
	for _, i := range theirs {
		keep[i] = true
	}
	if c.with.Kind == "Pod" {
		keep[c.wi] = true
	}
	for i := range x.b.Evidence {
		k := x.obs(i).Ref.Kind
		if (k != "Pod" && k != "Event") || keep[i] {
			sub.Evidence = append(sub.Evidence, x.b.Evidence[i])
		}
	}
	complete := func(resource string) bool { return collector.Complete(x.b, resource) }
	to := netreach.Endpoint{Kind: c.with.Kind, Namespace: c.with.Namespace, Name: c.with.Name}
	type port struct {
		n     int64
		proto string
	}
	// Ports are evaluated once per number and protocol: two containers
	// (or two Service ports) declaring TCP/8080 are one port.
	var toPorts []port
	seen := map[port]bool{}
	addPort := func(n int64, proto string) {
		pp := port{n, orValue(proto, "TCP")}
		if !seen[pp] {
			seen[pp] = true
			toPorts = append(toPorts, pp)
		}
	}
	if c.with.Kind == "Service" {
		for _, p := range c.withObs().ServicePorts {
			addPort(p.Port, p.Protocol)
		}
	} else {
		for _, i := range theirs {
			for _, p := range x.obs(i).PodPorts {
				addPort(p.Port, p.Protocol)
			}
		}
		sort.Slice(toPorts, func(a, b int) bool { return toPorts[a].n < toPorts[b].n })
	}
	if len(toPorts) > maxReachPorts {
		toPorts = toPorts[:maxReachPorts]
	}
	// Holders of a verdict are a set: a member counts once per verdict,
	// direction and port.
	type verdictKey struct{ kind, verdict, port string }
	holders := map[verdictKey][]int{}
	held := map[verdictKey]map[int]bool{}
	policyIDs := map[verdictKey][]string{}
	var order []verdictKey
	record := func(k verdictKey, members []int, res netreach.Result) {
		if _, ok := held[k]; !ok {
			order = append(order, k)
			held[k] = map[int]bool{}
		}
		for _, i := range members {
			if !held[k][i] {
				held[k][i] = true
				holders[k] = append(holders[k], i)
			}
		}
		policyIDs[k] = append(policyIDs[k], x.policyEvidence(res)...)
	}
	if len(toPorts) == 0 {
		c.unobservable(c.withLabel() + " declares no port in the snapshot, so reachability to it cannot be checked.")
	}
	for _, p := range toPorts {
		label := p.proto + "/" + strconv.FormatInt(p.n, 10)
		c.checked("NetworkPolicy reachability from the members to " + c.withLabel() + " on " + label)
		for _, g := range groups {
			rep := x.obs(g.rep).Ref
			res := netreach.Evaluate(sub, complete, netreach.Query{From: netreach.Endpoint{Kind: "Pod", Namespace: rep.Namespace, Name: rep.Name}, To: to, Port: p.n, Protocol: p.proto})
			record(verdictKey{RelReachTo, res.Verdict, label}, g.members, res)
		}
	}
	if c.with.Kind != "Service" {
		for _, g := range groups {
			rep := x.obs(g.rep)
			var ports []port
			mine := map[port]bool{}
			for _, p := range rep.PodPorts {
				pp := port{p.Port, orValue(p.Protocol, "TCP")}
				if !mine[pp] && len(ports) < maxReachPorts {
					mine[pp] = true
					ports = append(ports, pp)
				}
			}
			for _, pp := range ports {
				label := pp.proto + "/" + strconv.FormatInt(pp.n, 10)
				c.checked("NetworkPolicy reachability from " + c.withLabel() + " to the members on " + label)
				res := netreach.Evaluate(sub, complete, netreach.Query{From: to, To: netreach.Endpoint{Kind: "Pod", Namespace: rep.Ref.Namespace, Name: rep.Ref.Name}, Port: pp.n, Protocol: pp.proto})
				record(verdictKey{RelReachFrom, res.Verdict, label}, g.members, res)
			}
		}
	}
	if evaluated < len(pods) {
		c.unobservable(fmt.Sprintf("Reachability was evaluated for %d of %d members (the %d largest groups of Pods with the same labels).", evaluated, len(pods), maxReachGroups))
	}
	for _, k := range order {
		dir := "from the members to " + c.withLabel()
		if k.kind == RelReachFrom {
			dir = "from " + c.withLabel() + " to the members"
		}
		hs := holders[k]
		before := len(c.out.Relations)
		c.add(k.kind, fmt.Sprintf("NetworkPolicy verdict %s for %d of %d members, %s on %s", strings.ToUpper(k.verdict), len(hs), len(c.pos), dir, k.port), hs, policyIDs[k])
		if len(c.out.Relations) > before {
			r := &c.out.Relations[len(c.out.Relations)-1]
			r.Verdict, r.Port = evidence.Safe(k.verdict), k.port
		}
	}
}

// labelKey is a stable text of a hashed label map.
func labelKey(l map[string]string) string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + l[k] + ";")
	}
	return b.String()
}

// policyEvidence maps the policy names a verdict cites to their evidence.
func (x *index) policyEvidence(r netreach.Result) []string {
	names := map[string]bool{}
	for _, p := range r.Pairs {
		for _, s := range []netreach.Side{p.Egress, p.Ingress} {
			for _, n := range append(append(append([]string{}, s.Policies...), s.AllowedBy...), s.DeniedBy...) {
				names[n] = true
			}
		}
	}
	var out []string
	for i := range x.b.Evidence {
		ref := x.obs(i).Ref
		if domain.NetworkPolicyEngine(ref) != "" && names[ref.Name] {
			out = append(out, x.b.Evidence[i].ID)
		}
	}
	return out
}
