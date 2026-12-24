package rightsize

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/apimachinery/pkg/util/validation"
)

// NormalizeKind maps a kind or its short name (deploy, sts, ds) to a
// kind rightsize reads; ok is false for any other.
func NormalizeKind(k string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "deployment", "deployments", "deploy":
		return KindDeployment, true
	case "statefulset", "statefulsets", "sts":
		return KindStatefulSet, true
	case "daemonset", "daemonsets", "ds":
		return KindDaemonSet, true
	}
	return "", false
}

// ValidName reports whether s is a valid object name (a DNS-1123
// subdomain), as Kubernetes requires of workloads.
func ValidName(s string) bool { return len(validation.IsDNS1123Subdomain(s)) == 0 }

// ValidLabel reports whether s is a valid namespace or container name (a
// DNS-1123 label).
func ValidLabel(s string) bool { return len(validation.IsDNS1123Label(s)) == 0 }

// WorkloadsFromBundle reads the Deployments, StatefulSets and DaemonSets
// of a snapshot: their pod templates' requests and memory limits (a
// snapshot does not keep CPU limits), desired replicas, the HPA that
// targets each, and the restarts and termination reasons of their current
// pods. They come back sorted by namespace, kind and name.
func WorkloadsFromBundle(b domain.Bundle) []Workload {
	var out []Workload
	index := map[string]int{}
	key := func(kind, ns, name string) string { return kind + "/" + ns + "/" + name }
	rsOwner := map[string]string{} // ReplicaSet ns/name -> Deployment workload key
	var pods, hpas []domain.Observation
	podSpecs := map[string][][]ContainerSpec{}
	for _, e := range b.Evidence {
		o := e.Observation
		switch o.Ref.Kind {
		case KindDeployment, KindStatefulSet, KindDaemonSet:
			w := Workload{Cluster: b.Cluster, Kind: o.Ref.Kind, Namespace: o.Ref.Namespace, Name: o.Ref.Name, Labels: o.Labels}
			if o.Ref.Kind != KindDaemonSet {
				n := int(o.Desired)
				w.Replicas = &n
			}
			for _, c := range o.Containers {
				if c.IsInit {
					continue
				}
				w.Containers = append(w.Containers, specOf(c))
			}
			index[key(o.Ref.Kind, o.Ref.Namespace, o.Ref.Name)] = len(out)
			out = append(out, w)
		case "ReplicaSet":
			for _, ow := range o.Owners {
				if ow.Kind == KindDeployment {
					rsOwner[o.Ref.Namespace+"/"+o.Ref.Name] = key(KindDeployment, o.Ref.Namespace, ow.Name)
				}
			}
		case "Pod":
			pods = append(pods, o)
		case "HorizontalPodAutoscaler":
			hpas = append(hpas, o)
		}
	}
	for _, p := range pods {
		for _, ow := range p.Owners {
			k := key(ow.Kind, p.Ref.Namespace, ow.Name)
			if ow.Kind == "ReplicaSet" {
				k = rsOwner[p.Ref.Namespace+"/"+ow.Name]
			}
			i, ok := index[k]
			if !ok {
				continue
			}
			ps := PodState{Name: p.Ref.Name}
			var specs []ContainerSpec
			for _, c := range p.Containers {
				if !c.IsInit {
					ps.Containers = append(ps.Containers, PodContainerState{Name: c.Name, Restarts: int(c.Restarts), LastTermination: c.PreviousTermination, Terminated: c.Terminated})
					specs = append(specs, specOf(c))
				}
			}
			if len(specs) > 0 {
				podSpecs[k] = append(podSpecs[k], specs)
			}
			out[i].Pods = append(out[i].Pods, ps)
		}
	}
	// A workload whose template was not collected takes its containers
	// from its first pod (requests and memory limit as the pod has them).
	for i := range out {
		if len(out[i].Containers) > 0 {
			continue
		}
		for _, p := range podSpecs[key(out[i].Kind, out[i].Namespace, out[i].Name)] {
			out[i].Containers = p
			break
		}
	}
	for _, h := range hpas {
		t := h.HPATargetRef
		if t == nil {
			continue
		}
		ns := t.Namespace
		if ns == "" {
			ns = h.Ref.Namespace
		}
		i, ok := index[key(t.Kind, ns, t.Name)]
		if !ok || out[i].HPA != nil {
			continue
		}
		hpa := &HPA{Name: h.Ref.Name, MinReplicas: int(h.HPAMinReplicas), MaxReplicas: int(h.HPAMaxReplicas)}
		if h.HPAObservedReplicas {
			n := int(h.HPACurrentReplicas)
			hpa.CurrentReplicas = &n
		}
		for _, m := range h.HPAResourceMetrics {
			if m.TargetAverageUtilization == nil {
				continue
			}
			v := int(*m.TargetAverageUtilization)
			switch m.Resource {
			case "cpu":
				hpa.TargetCPUUtilization = &v
			case "memory":
				hpa.TargetMemoryUtilization = &v
			}
		}
		out[i].HPA = hpa
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	return out
}

// specOf reads a template container's requests and memory limit; an
// unreadable quantity is left unset.
func specOf(c domain.Container) ContainerSpec {
	s := ContainerSpec{Name: c.Name}
	if v, err := ParseCPU(c.CPURequest); c.CPURequest != "" && err == nil {
		s.Requests.CPU = &v
	}
	if v, err := ParseMemory(c.MemoryRequest); c.MemoryRequest != "" && err == nil {
		s.Requests.Memory = &v
	}
	if v, err := ParseMemory(c.MemoryLimit); c.MemoryLimit != "" && err == nil {
		s.Limits.Memory = &v
	}
	return s
}

// Selector is a parsed equality label selector.
type Selector []requirement

type requirement struct {
	key, value string
	op         string // =, !=, exists, !exists
}

// ParseSelector reads an equality selector: key=value, key==value,
// key!=value, key and !key, comma separated. Set-based forms (in, notin)
// are refused.
func ParseSelector(s string) (Selector, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if len(s) > 1024 {
		return nil, errors.New("the selector is longer than 1024 bytes")
	}
	var out Selector
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		var r requirement
		switch {
		case strings.Contains(part, "!="):
			k, v, _ := strings.Cut(part, "!=")
			r = requirement{strings.TrimSpace(k), strings.TrimSpace(v), "!="}
		case strings.Contains(part, "=="):
			k, v, _ := strings.Cut(part, "==")
			r = requirement{strings.TrimSpace(k), strings.TrimSpace(v), "="}
		case strings.Contains(part, "="):
			k, v, _ := strings.Cut(part, "=")
			r = requirement{strings.TrimSpace(k), strings.TrimSpace(v), "="}
		case strings.HasPrefix(part, "!"):
			r = requirement{key: strings.TrimSpace(part[1:]), op: "!exists"}
		default:
			if strings.ContainsAny(part, " ()") {
				return nil, fmt.Errorf("selector %q: only equality selectors (a=b, a!=b, a, !a) are supported", part)
			}
			r = requirement{key: part, op: "exists"}
		}
		if errs := validation.IsQualifiedName(r.key); len(errs) > 0 {
			return nil, fmt.Errorf("selector key %q is not a valid label key", r.key)
		}
		if r.op == "=" || r.op == "!=" {
			if errs := validation.IsValidLabelValue(r.value); len(errs) > 0 {
				return nil, fmt.Errorf("selector value %q is not a valid label value", r.value)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// Matches says whether labels as a snapshot keeps them (hashed keys and
// values, see domain.Hash) satisfy the selector.
func (s Selector) Matches(hashed map[string]string) bool {
	for _, r := range s {
		v, ok := hashed[domain.Hash(r.key)]
		switch r.op {
		case "=":
			if !ok || v != domain.Hash(r.value) {
				return false
			}
		case "!=":
			if ok && v == domain.Hash(r.value) {
				return false
			}
		case "exists":
			if !ok {
				return false
			}
		case "!exists":
			if ok {
				return false
			}
		}
	}
	return true
}
