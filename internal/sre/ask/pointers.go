package ask

import (
	"regexp"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// pointing are the questions whose answers point to resources: every
// Kind/namespace/name (or Node/name) they write is checked against the
// subject's resources.
var pointing = map[string]bool{"workload/why-down": true, "selection/correlation": true}

// maxPointers bounds Answer.Pointers.
const maxPointers = 3

// RemovedResource replaces, in an answer's line, a resource that is not in
// the data sent.
const RemovedResource = "[resource not in the data removed]"

var (
	// namespacedRef is Kind/namespace/name; clusterRef is Kind/name for the
	// cluster-scoped kinds an answer may point to.
	namespacedRef = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9]{1,62})/([A-Za-z0-9](?:[-A-Za-z0-9]{0,61}[A-Za-z0-9])?)/([A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?)`)
	clusterRef    = regexp.MustCompile(`(?i)\b(node|nodes|persistentvolume|pv)/([A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?)\b(?:[^/]|$)`)
	pointsTo      = regexp.MustCompile(`(?i)^\W*(points? to|aponta para)\b`)
	// namespaceFirst is namespace/Kind/name; spaced is "Kind namespace/name",
	// the way the data itself writes resources, with Kind written exactly
	// as its canonical name (Deployment, Pod, ConfigMap, ...).
	namespaceFirst = regexp.MustCompile(`\b([a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?)/([A-Za-z][A-Za-z0-9]{1,62})/([A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?)`)
	spaced         = regexp.MustCompile(`\b([A-Z][A-Za-z]{1,62})[ \t]+([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)/([A-Za-z0-9](?:[A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?)`)
)

// clusterKinds are kinds named without a namespace.
var clusterKinds = map[string]bool{"Node": true, "PersistentVolume": true}

// point checks the resources a's lines name against refs: known ones
// become Pointers (those on a "Points to:" line first), unknown ones are
// removed and marked. A resource is recognized as Kind/namespace/name,
// namespace/Kind/name, "Kind namespace/name" or Node/name (and
// PersistentVolume/name). A "Kind namespace/name" or namespace/Kind/name
// that is not in refs but is written as is in data, the text sent, is
// left alone and is not a pointer. It returns a refusal reason when most
// named resources are unknown.
func (a *Answer) point(refs []domain.ResourceRef, data string) string {
	known := map[string]domain.ResourceRef{}
	for _, r := range refs {
		known[pointerKey(r.Kind, r.Namespace, r.Name)] = r
	}
	var first, rest []domain.ResourceRef
	seen := map[string]bool{}
	good, bad := 0, 0
	for i, line := range a.Lines {
		primary := pointsTo.MatchString(line)
		check := func(kind, ns, name string) (domain.ResourceRef, bool) {
			k, ok := correlate.CanonicalKind(kind)
			if !ok {
				return domain.ResourceRef{}, false
			}
			r, ok := known[pointerKey(k, ns, name)]
			return r, ok
		}
		keep := func(r domain.ResourceRef) {
			good++
			key := pointerKey(r.Kind, r.Namespace, r.Name)
			if seen[key] {
				return
			}
			seen[key] = true
			r = domain.ResourceRef{Kind: evidence.Safe(r.Kind), Namespace: evidence.Safe(r.Namespace), Name: evidence.Safe(r.Name)}
			if primary {
				first = append(first, r)
			} else {
				rest = append(rest, r)
			}
		}
		line = namespacedRef.ReplaceAllStringFunc(line, func(m string) string {
			p := namespacedRef.FindStringSubmatch(m)
			if _, isKind := correlate.CanonicalKind(p[1]); !isKind {
				return m // a path or a ratio, not a resource
			}
			if r, ok := check(p[1], p[2], p[3]); ok {
				keep(r)
				return m
			}
			bad++
			return RemovedResource
		})
		line = clusterRef.ReplaceAllStringFunc(line, func(m string) string {
			p := clusterRef.FindStringSubmatch(m)
			tail := m[len(p[1])+1+len(p[2]):]
			k, _ := correlate.CanonicalKind(p[1])
			if !clusterKinds[k] {
				return m
			}
			if r, ok := check(p[1], "", p[2]); ok {
				keep(r)
				return m
			}
			bad++
			return RemovedResource + tail
		})
		// The other spellings: the kind must be a kind, and a string that
		// is also a Kind/namespace/name (a namespace named like a kind) was
		// read above.
		other := func(m, kind, ns, name string) string {
			k, isKind := correlate.CanonicalKind(kind)
			if !isKind || clusterKinds[k] {
				return m
			}
			if r, ok := check(kind, ns, name); ok {
				keep(r)
				return m
			}
			if strings.Contains(data, m) {
				return m
			}
			bad++
			return RemovedResource
		}
		line = namespaceFirst.ReplaceAllStringFunc(line, func(m string) string {
			p := namespaceFirst.FindStringSubmatch(m)
			if _, ambiguous := correlate.CanonicalKind(p[1]); ambiguous {
				return m
			}
			return other(m, p[2], p[1], p[3])
		})
		line = spaced.ReplaceAllStringFunc(line, func(m string) string {
			p := spaced.FindStringSubmatch(m)
			if k, _ := correlate.CanonicalKind(p[1]); k != p[1] {
				return m // prose ("Pods 3/5"), not a kind's own name
			}
			return other(m, p[1], p[2], p[3])
		})
		a.Lines[i] = line
	}
	a.UnknownResources = bad
	if bad >= 2 && bad > good {
		return "most resources the answer names are not in the data sent"
	}
	a.Pointers = append(first, rest...)
	if len(a.Pointers) > maxPointers {
		a.Pointers = a.Pointers[:maxPointers]
	}
	return ""
}

func pointerKey(kind, ns, name string) string {
	if clusterKinds[kind] {
		ns = ""
	}
	return strings.ToLower(kind) + "/" + strings.ToLower(ns) + "/" + strings.ToLower(name)
}

// resourceName is how a subject lists a resource an answer may point to:
// Kind/namespace/name, or Kind/name for a cluster-scoped kind.
func resourceName(r domain.ResourceRef) string {
	if r.Namespace == "" || clusterKinds[r.Kind] {
		return r.Kind + "/" + r.Name
	}
	return r.Kind + "/" + r.Namespace + "/" + r.Name
}
