package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"k8s.io/apimachinery/pkg/util/validation"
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
	if b.SchemaVersion != domain.Version || b.Cluster == "" || !validScope(b.Namespace) || b.CollectedAt.IsZero() {
		return errors.New("invalid bundle version, identity, scope or timestamp")
	}
	if len(b.Coverage) == 0 {
		return errors.New("bundle has no coverage")
	}
	seen := map[string]bool{}
	for _, e := range b.Evidence {
		r := e.Observation.Ref
		// clusterScopedKinds lists the Kinds that
		// internal/collect/kubernetes.ClusterScopedResources collects under any
		// namespace scope. Their empty Ref.Namespace is not a cross-scope leak.
		clusterScopedKinds := map[string]bool{"Node": true, "PersistentVolume": true, "StorageClass": true, "ClusterRole": true, "ClusterRoleBinding": true}
		clusterScopedRef := r.Namespace == "" && clusterScopedKinds[r.Kind]
		if e.SchemaVersion != domain.Version || e.ID != Digest(e) || seen[e.ID] || r.Cluster != b.Cluster || r.Kind == "" || r.Name == "" || r.APIVersion == "" || e.ObservedAt.IsZero() || e.IngestedAt.IsZero() || (!domain.InScope(b.Namespace, r.Namespace) && !clusterScopedRef) {
			return errors.New("invalid evidence hash, duplicate, identity or scope")
		}
		for _, owner := range e.Observation.Owners {
			if owner.Cluster != b.Cluster || owner.Namespace != r.Namespace {
				return errors.New("cross-scope owner reference")
			}
		}
		// The Events API records the namespace of every namespaced object, so
		// an empty regarding namespace names a cluster-scoped object, including
		// custom resources (e.g. Karpenter NodeClaim) that clusterScopedKinds
		// cannot enumerate. A reference into another namespace is rejected.
		if x := e.Observation.Regarding; x != nil && (x.Cluster != b.Cluster || (x.Namespace != r.Namespace && x.Namespace != "")) {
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

// validScope accepts "*" or one to domain.MaxNamespaces DNS-1123 namespace
// names, comma-separated and without repeats, exactly as the collector
// writes them.
func validScope(scope string) bool {
	if scope == "*" {
		return true
	}
	names := domain.SplitNamespaces(scope)
	if len(names) == 0 || len(names) > domain.MaxNamespaces || strings.Join(names, ",") != scope {
		return false
	}
	for _, n := range names {
		if len(validation.IsDNS1123Label(n)) > 0 {
			return false
		}
	}
	return true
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

// Save writes b to path as indented JSON, mode 0600, and never replaces an
// existing file. The bytes go to a temporary file in the same directory
// first, are synced, and only then are linked into place, so a failed
// write (a full disk, a size limit) leaves no empty or partial file at
// path that would block the retry; the temporary file is removed on every
// path.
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
	return writeNew(path, append(raw, '\n'))
}

// writeData writes b to f; a variable so tests can simulate a full disk.
var writeData = func(f *os.File, b []byte) (int, error) { return f.Write(b) }

// writeNew creates path with data and mode 0600, failing when path exists,
// through a synced temporary file in the same directory that is linked
// into place.
func writeNew(path string, data []byte) (err error) {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s: %w", path, os.ErrExist)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if f != nil {
			_ = f.Close()
		}
		_ = os.Remove(tmp)
	}()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if _, err = writeData(f, data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	err = f.Close()
	f = nil
	if err != nil {
		return err
	}
	// A hard link fails when path exists, like O_EXCL, and never exposes
	// a partial file.
	if err = os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return err
		}
		// A file system without hard links: rename, after checking again
		// that nothing appeared at path meanwhile.
		if _, serr := os.Lstat(path); serr == nil {
			return fmt.Errorf("%s: %w", path, os.ErrExist)
		}
		if err = os.Rename(tmp, path); err != nil {
			return err
		}
	}
	if d, derr := os.Open(filepath.Dir(path)); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// MaxJSONDepth is the deepest object/array nesting RejectDuplicates
// accepts. K8G documents nest a few levels; the cap keeps a hostile
// document from exhausting the stack.
const MaxJSONDepth = 64

// RejectDuplicates rejects ambiguous security configuration before typed decoding.
func RejectDuplicates(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	var walk func(depth int) error
	walk = func(depth int) error {
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if depth >= MaxJSONDepth {
			return fmt.Errorf("JSON nested deeper than %d levels", MaxJSONDepth)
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
				if err = walk(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for d.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
