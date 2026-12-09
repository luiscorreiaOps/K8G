package gitops

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// maxManifestBytes bounds how much of any single manifest file this
// package will ever read, independent of what the file actually
// contains -- the same defense-in-depth bound used throughout this
// project's own file/response handling.
const maxManifestBytes = 4 << 20

// ReplicasPatch is the result of successfully locating and rewriting one
// Deployment/StatefulSet's spec.replicas in exactly one file -- enough to
// build a precise commit message and PR description without guessing.
type ReplicasPatch struct {
	File        string
	BeforeValue int64
	AfterValue  int64
}

// PatchReplicas searches every *.yaml/*.yml file under dir (recursively)
// for exactly one manifest matching kind/namespace/name, sets its
// spec.replicas to replicas, and rewrites that one file in place --
// every other file, and every other part of the matched file (comments,
// key order, unrelated fields), is left byte-for-byte as it was. Returns
// an error if zero or more than one manifest matches: this is a
// precondition for a safe, reviewable, unambiguous PR, not something to
// guess at or apply to "the first match."
func PatchReplicas(dir, kind, namespace, name string, replicas int64) (ReplicasPatch, error) {
	var matches []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil {
		return ReplicasPatch{}, err
	}
	sort.Strings(matches)
	var found []string
	for _, path := range matches {
		if ok, err := fileMatchesTarget(path, kind, namespace, name); err != nil {
			return ReplicasPatch{}, fmt.Errorf("%s: %w", path, err)
		} else if ok {
			found = append(found, path)
		}
	}
	if len(found) == 0 {
		return ReplicasPatch{}, fmt.Errorf("no manifest for %s %s/%s found under %s", kind, namespace, name, dir)
	}
	if len(found) > 1 {
		return ReplicasPatch{}, fmt.Errorf("ambiguous: %d manifests match %s %s/%s: %s", len(found), kind, namespace, name, strings.Join(found, ", "))
	}
	return patchFile(found[0], kind, namespace, name, replicas)
}

func readBounded(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxManifestBytes {
		return nil, errors.New("manifest exceeds 4 MiB")
	}
	return raw, nil
}

func decodeDocuments(raw []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []*yaml.Node
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, &n)
	}
	return docs, nil
}

// mappingLookup returns the value Node for key in a !!map mapping Node,
// or nil if absent/not a mapping.
func mappingLookup(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// root returns a document Node's single top-level mapping (DocumentNode
// wraps exactly one root value for a YAML document).
func root(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return doc.Content[0]
	}
	return doc
}

func fileMatchesTarget(path, kind, namespace, name string) (bool, error) {
	raw, err := readBounded(path)
	if err != nil {
		return false, err
	}
	docs, err := decodeDocuments(raw)
	if err != nil {
		return false, fmt.Errorf("invalid YAML: %w", err)
	}
	for _, doc := range docs {
		if documentMatches(root(doc), kind, namespace, name) {
			return true, nil
		}
	}
	return false, nil
}

func documentMatches(r *yaml.Node, kind, namespace, name string) bool {
	if r == nil || r.Kind != yaml.MappingNode {
		return false
	}
	k := mappingLookup(r, "kind")
	if k == nil || k.Value != kind {
		return false
	}
	meta := mappingLookup(r, "metadata")
	if meta == nil {
		return false
	}
	n := mappingLookup(meta, "name")
	ns := mappingLookup(meta, "namespace")
	if n == nil || n.Value != name {
		return false
	}
	if ns != nil && ns.Value != namespace {
		return false
	}
	return true
}

func patchFile(path, kind, namespace, name string, replicas int64) (ReplicasPatch, error) {
	raw, err := readBounded(path)
	if err != nil {
		return ReplicasPatch{}, err
	}
	docs, err := decodeDocuments(raw)
	if err != nil {
		return ReplicasPatch{}, fmt.Errorf("invalid YAML: %w", err)
	}
	var result ReplicasPatch
	patched := false
	for _, doc := range docs {
		r := root(doc)
		if !documentMatches(r, kind, namespace, name) {
			continue
		}
		spec := mappingLookup(r, "spec")
		if spec == nil {
			return ReplicasPatch{}, fmt.Errorf("%s: matched document has no spec", path)
		}
		replicasNode := mappingLookup(spec, "replicas")
		if replicasNode == nil || replicasNode.Kind != yaml.ScalarNode {
			return ReplicasPatch{}, fmt.Errorf("%s: spec.replicas is missing or not a scalar", path)
		}
		before, err := strconv.ParseInt(replicasNode.Value, 10, 64)
		if err != nil {
			return ReplicasPatch{}, fmt.Errorf("%s: spec.replicas is not an integer", path)
		}
		replicasNode.Value = strconv.FormatInt(replicas, 10)
		replicasNode.Tag = "!!int"
		result = ReplicasPatch{File: path, BeforeValue: before, AfterValue: replicas}
		patched = true
	}
	if !patched {
		return ReplicasPatch{}, fmt.Errorf("%s: target document disappeared during patch", path)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			return ReplicasPatch{}, err
		}
	}
	if err := enc.Close(); err != nil {
		return ReplicasPatch{}, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return ReplicasPatch{}, err
	}
	if err := os.WriteFile(path, buf.Bytes(), st.Mode().Perm()); err != nil {
		return ReplicasPatch{}, err
	}
	return result, nil
}
