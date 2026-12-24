package correlate

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// MaxRefsFileBytes bounds a refs file (one ref per line).
const MaxRefsFileBytes = 1 << 20

var (
	refKind      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,62}$`)
	refNamespace = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	refName      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._:-]{0,251}[A-Za-z0-9])?$`)
)

// ParseRef reads one member reference, "Kind/name" or
// "namespace/Kind/name", strictly: a Kubernetes kind, a DNS-label
// namespace and a name of letters, digits, ".", "_", ":" and "-" (at most
// 253). The short form takes defaultNamespace, which may be "" for
// cluster-scoped kinds such as Node.
func ParseRef(s, defaultNamespace string) (domain.ResourceRef, error) {
	s = strings.TrimSpace(s)
	if len(s) > 330 {
		return domain.ResourceRef{}, invalid("ref longer than 330 bytes")
	}
	parts := strings.Split(s, "/")
	ns := defaultNamespace
	switch len(parts) {
	case 2:
	case 3:
		ns, parts = parts[0], parts[1:]
		if !refNamespace.MatchString(ns) {
			return domain.ResourceRef{}, invalid("ref %q: namespace must be a DNS label", s)
		}
	default:
		return domain.ResourceRef{}, invalid("ref %q must be Kind/name or namespace/Kind/name", s)
	}
	kind, name := parts[0], parts[1]
	if a, ok := kindAliases[strings.ToLower(kind)]; ok {
		kind = a
	}
	if !refKind.MatchString(kind) {
		return domain.ResourceRef{}, invalid("ref %q: kind must be letters and digits", s)
	}
	if !refName.MatchString(name) {
		return domain.ResourceRef{}, invalid("ref %q: name has characters a Kubernetes name cannot have", s)
	}
	return domain.ResourceRef{Kind: kind, Namespace: ns, Name: name}, nil
}

// ParseRefs reads a refs file's content: one ref per line (see ParseRef),
// blank lines and lines starting with "#" ignored. It refuses content
// over MaxRefsFileBytes, more than MaxRefs refs, NUL bytes and any line
// that is not a valid ref, naming the line. Repeated refs count once.
func ParseRefs(content []byte, defaultNamespace string) ([]domain.ResourceRef, error) {
	if len(content) > MaxRefsFileBytes {
		return nil, invalid("refs file larger than %d bytes", MaxRefsFileBytes)
	}
	if bytes.IndexByte(content, 0) >= 0 {
		return nil, invalid("refs file is not text")
	}
	var out []domain.ResourceRef
	seen := map[string]bool{}
	for n, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := ParseRef(line, defaultNamespace)
		if err != nil {
			return nil, invalid("refs file line %d: %s", n+1, strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
		}
		id := refID(r)
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(out) == MaxRefs {
			return nil, invalid("refs file lists more than %d refs", MaxRefs)
		}
		out = append(out, r)
	}
	return out, nil
}

// FormatRef writes a ref as ParseRef reads it, sanitized.
func FormatRef(r domain.ResourceRef) string {
	if r.Namespace == "" {
		return evidence.Safe(r.Kind) + "/" + evidence.Safe(r.Name)
	}
	return evidence.Safe(r.Namespace) + "/" + evidence.Safe(r.Kind) + "/" + evidence.Safe(r.Name)
}

// CanonicalKind is the Kind a lower-case, short or plural kind name stands
// for ("deploy", "pods", "configmap"), and whether it is known.
func CanonicalKind(kind string) (string, bool) {
	k, ok := kindAliases[strings.ToLower(strings.TrimSpace(kind))]
	return k, ok
}

// Workload is the ownership root of ref in b (a Pod's Deployment, through
// its ReplicaSet), and whether ref is in b. A ref without a namespace
// matches a name found in exactly one namespace. A resource without a single
// owner chain is its own workload.
func Workload(b domain.Bundle, ref domain.ResourceRef) (domain.ResourceRef, bool) {
	x := newIndex(b, domain.Report{})
	i, ok := x.lookup(ref)
	if !ok {
		for _, j := range x.byName[nameID(ref.Kind, ref.Namespace, ref.Name)] {
			i, ok = j, true
			break
		}
	}
	if !ok && ref.Namespace == "" {
		// Without a namespace, a name found in exactly one namespace.
		if ps := x.byNameAnyNS(ref.Kind, ref.Name); len(ps) == 1 {
			i, ok = ps[0], true
		}
	}
	if !ok {
		return ref, false
	}
	root, _ := x.root(i)
	return root, true
}
