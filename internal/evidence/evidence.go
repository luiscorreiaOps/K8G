package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const MaxBundleBytes = 10 << 20

func Safe(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s)
	if runes := []rune(s); len(runes) > 256 {
		s = string(runes[:256]) + "..."
	}
	return s
}
func New(o domain.Observation, now time.Time) domain.Evidence {
	e := domain.Evidence{SchemaVersion: domain.Version, Source: "kubernetes-api", Collector: "k8g/minimized-v1", ObservedAt: now, IngestedAt: now, Redaction: "allowlisted-status; labels/selectors hashed; free-text omitted", Observation: o}
	e.ID = Digest(e)
	return e
}
func Digest(e domain.Evidence) string { e.ID = ""; return domain.Hash(e) }
func Validate(b domain.Bundle) error {
	if b.SchemaVersion != domain.Version || b.Cluster == "" || b.Namespace == "" || b.CollectedAt.IsZero() {
		return errors.New("invalid bundle version, identity, scope or timestamp")
	}
	if len(b.Coverage) == 0 {
		return errors.New("bundle has no coverage")
	}
	seen := map[string]bool{}
	for _, e := range b.Evidence {
		r := e.Observation.Ref
		// clusterScopedKinds mirrors every Kind
		// internal/collect/kubernetes.ClusterScopedResources collects
		// regardless of --namespace/--all-namespaces (Node, PersistentVolume,
		// StorageClass, ClusterRole, ClusterRoleBinding): none of these
		// belong to any one namespace, so their Ref.Namespace is always ""
		// no matter what namespace scope the rest of the bundle was
		// collected under -- that is the correct shape for these Kinds,
		// not a cross-scope leak. A real cluster with RBAC broad enough to
		// read any of them (the common case for an admin kubeconfig) was
		// otherwise rejected by Validate/Save/Load for every bundle that
		// actually collected one, which is a real gap this literal set
		// closes: only "Node" was recognized before, so StorageClass/
		// PersistentVolume/ClusterRole/ClusterRoleBinding evidence always
		// failed validation despite being collected and exported correctly.
		clusterScopedKinds := map[string]bool{"Node": true, "PersistentVolume": true, "StorageClass": true, "ClusterRole": true, "ClusterRoleBinding": true}
		clusterScopedRef := r.Namespace == "" && clusterScopedKinds[r.Kind]
		if e.SchemaVersion != domain.Version || e.ID != Digest(e) || seen[e.ID] || r.Cluster != b.Cluster || r.Kind == "" || r.Name == "" || r.APIVersion == "" || e.ObservedAt.IsZero() || e.IngestedAt.IsZero() || (b.Namespace != "*" && r.Namespace != b.Namespace && !clusterScopedRef) {
			return errors.New("invalid evidence hash, duplicate, identity or scope")
		}
		for _, owner := range e.Observation.Owners {
			if owner.Cluster != b.Cluster || owner.Namespace != r.Namespace {
				return errors.New("cross-scope owner reference")
			}
		}
		if x := e.Observation.Regarding; x != nil && (x.Cluster != b.Cluster || (x.Namespace != r.Namespace && !(x.Namespace == "" && clusterScopedKinds[x.Kind]))) {
			return errors.New("cross-scope event reference")
		}
		seen[e.ID] = true
	}
	coverageSeen := map[string]bool{}
	for _, c := range b.Coverage {
		key := domain.Hash([]string{c.Resource, c.Namespace})
		if c.Resource == "" || coverageSeen[key] || (c.Status == "complete" && c.ContinuationRemaining) {
			return errors.New("duplicate or contradictory coverage")
		}
		coverageSeen[key] = true
		if c.Namespace != b.Namespace || (c.Status != "complete" && c.Status != "partial" && c.Status != "unavailable") || c.Objects < 0 || c.Pages < 0 {
			return errors.New("invalid coverage")
		}
	}
	return nil
}
func Decode(r io.Reader) (domain.Bundle, error) {
	var b domain.Bundle
	raw, err := io.ReadAll(io.LimitReader(r, MaxBundleBytes+1))
	if err != nil {
		return b, err
	}
	if len(raw) > MaxBundleBytes {
		return b, errors.New("bundle exceeds 10 MiB")
	}
	if err = RejectDuplicates(raw); err != nil {
		return b, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&b); err != nil {
		return b, errors.New("invalid bundle JSON")
	}
	if d.Decode(new(any)) != io.EOF {
		return b, errors.New("trailing JSON")
	}
	return b, Validate(b)
}
func Load(path string) (domain.Bundle, error) {
	var b domain.Bundle
	st, err := os.Lstat(path)
	if err != nil {
		return b, err
	}
	if !st.Mode().IsRegular() {
		return b, errors.New("bundle must be a regular file, not a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return b, err
	}
	defer f.Close()
	return Decode(f)
}
func Save(path string, b domain.Bundle) error {
	if err := Validate(b); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if len(raw) > MaxBundleBytes {
		return errors.New("bundle exceeds 10 MiB")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// RejectDuplicates rejects ambiguous security configuration before typed decoding.
func RejectDuplicates(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				if err != nil {
					return err
				}
				s, ok := k.(string)
				if !ok || keys[s] {
					return errors.New("duplicate JSON key")
				}
				keys[s] = true
				if err = walk(); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
