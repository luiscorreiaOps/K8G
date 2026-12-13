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

	apiresource "k8s.io/apimachinery/pkg/api/resource"

	yaml "go.yaml.in/yaml/v3"
)

// maxManifestBytes bounds how much of any single manifest file this
// package will ever read, independent of what the file actually
// contains -- the same defense-in-depth bound used throughout this
// project's own file/response handling.
const maxManifestBytes = 4 << 20

// These mirror the identical bounded-delta/ceiling constants in
// internal/actionplan/plan.go -- a GitOps-delivered draft must be exactly
// as bounded as the direct-cluster-write equivalent it substitutes for.
const probeFixFailureThresholdDelta = 2
const maxLivenessFailureThreshold = 10
const memoryBumpNumerator = 3
const memoryBumpDenominator = 2
const maxMemoryLimitBytes = 4 << 30 // 4Gi
const cpuRequestBumpNumerator = 3
const cpuRequestBumpDenominator = 2
const maxCPURequestMillis = 8000 // 8 cores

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
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ReplicasPatch{}, err
	}
	return patchFile(path, kind, namespace, name, replicas)
}

// locateManifest searches every *.yaml/*.yml file under dir (recursively,
// skipping .git) for exactly one manifest matching kind/namespace/name and
// returns its path. Every Patch* function in this package shares this same
// unambiguous-match precondition -- a safe, reviewable PR can never guess
// at "the first match."
func locateManifest(dir, kind, namespace, name string) (string, error) {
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
		return "", err
	}
	sort.Strings(matches)
	var found []string
	for _, path := range matches {
		if ok, err := fileMatchesTarget(path, kind, namespace, name); err != nil {
			return "", fmt.Errorf("%s: %w", path, err)
		} else if ok {
			found = append(found, path)
		}
	}
	if len(found) == 0 {
		return "", fmt.Errorf("no manifest for %s %s/%s found under %s", kind, namespace, name, dir)
	}
	if len(found) > 1 {
		return "", fmt.Errorf("ambiguous: %d manifests match %s %s/%s: %s", len(found), kind, namespace, name, strings.Join(found, ", "))
	}
	return found[0], nil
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

// loadMatchedDoc re-reads path, decodes it, and returns both the full
// document list (so unrelated documents in the same file can be written
// back untouched) and the root mapping Node of the one document matching
// kind/namespace/name.
func loadMatchedDoc(path, kind, namespace, name string) ([]*yaml.Node, *yaml.Node, error) {
	raw, err := readBounded(path)
	if err != nil {
		return nil, nil, err
	}
	docs, err := decodeDocuments(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid YAML: %w", err)
	}
	for _, doc := range docs {
		if r := root(doc); documentMatches(r, kind, namespace, name) {
			return docs, r, nil
		}
	}
	return nil, nil, fmt.Errorf("%s: target document disappeared during patch", path)
}

// writeManifest re-encodes every document (preserving the formatting of
// every node that wasn't mutated in place) and rewrites path, keeping its
// original file mode.
func writeManifest(path string, docs []*yaml.Node) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	for _, doc := range docs {
		if err := enc.Encode(doc); err != nil {
			return err
		}
	}
	if err := enc.Close(); err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), st.Mode().Perm())
}

// podContainers returns spec.template.spec.containers, or nil if any step
// of that path is absent -- mappingLookup already tolerates a nil input,
// so this is safe to chain even against a bare or malformed spec.
func podContainers(specNode *yaml.Node) *yaml.Node {
	template := mappingLookup(specNode, "template")
	podSpec := mappingLookup(template, "spec")
	return mappingLookup(podSpec, "containers")
}

func findContainer(containers *yaml.Node, name string) *yaml.Node {
	if containers == nil || containers.Kind != yaml.SequenceNode {
		return nil
	}
	for _, c := range containers.Content {
		if n := mappingLookup(c, "name"); n != nil && n.Value == name {
			return c
		}
	}
	return nil
}

// findTargetContainer resolves one named container inside the matched
// document's own spec, with error messages precise enough to explain
// exactly which step of spec.template.spec.containers[name] failed.
func findTargetContainer(r *yaml.Node, containerName, path string) (*yaml.Node, error) {
	spec := mappingLookup(r, "spec")
	if spec == nil {
		return nil, fmt.Errorf("%s: matched document has no spec", path)
	}
	container := findContainer(podContainers(spec), containerName)
	if container == nil {
		return nil, fmt.Errorf("%s: container %q not found in spec.template.spec.containers", path, containerName)
	}
	return container, nil
}

// ensureMapping returns the mapping Node at key under parent, creating an
// empty one in place if absent. parent must already be a mapping Node
// (every caller in this package only invokes it after confirming that).
func ensureMapping(parent *yaml.Node, key string) (*yaml.Node, error) {
	if v := mappingLookup(parent, key); v != nil {
		if v.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s is not a mapping", key)
		}
		return v, nil
	}
	valNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		valNode,
	)
	return valNode, nil
}

// setMappingValue adds or overwrites a plain string key/value pair in a
// mapping Node.
func setMappingValue(mapping *yaml.Node, key, value string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
			return
		}
	}
	mapping.Content = append(mapping.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
	)
}

// RestartPatch is the result of successfully bumping one workload's
// spec.template restart annotation.
type RestartPatch struct {
	File        string
	RestartedAt string
}

// PatchRestart sets spec.template.metadata.annotations["kubectl.kubernetes.io/restartedAt"]
// to restartedAt -- the exact same pod-template annotation mechanism
// `kubectl rollout restart` itself uses, mirroring
// internal/actionplan/plan.go's BuildRestart.
func PatchRestart(dir, kind, namespace, name, restartedAt string) (RestartPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return RestartPatch{}, err
	}
	docs, r, err := loadMatchedDoc(path, kind, namespace, name)
	if err != nil {
		return RestartPatch{}, err
	}
	spec := mappingLookup(r, "spec")
	if spec == nil {
		return RestartPatch{}, fmt.Errorf("%s: matched document has no spec", path)
	}
	template := mappingLookup(spec, "template")
	if template == nil || template.Kind != yaml.MappingNode {
		return RestartPatch{}, fmt.Errorf("%s: spec.template is missing", path)
	}
	meta, err := ensureMapping(template, "metadata")
	if err != nil {
		return RestartPatch{}, fmt.Errorf("%s: spec.template.%w", path, err)
	}
	annotations, err := ensureMapping(meta, "annotations")
	if err != nil {
		return RestartPatch{}, fmt.Errorf("%s: spec.template.metadata.%w", path, err)
	}
	setMappingValue(annotations, "kubectl.kubernetes.io/restartedAt", restartedAt)
	if err := writeManifest(path, docs); err != nil {
		return RestartPatch{}, err
	}
	return RestartPatch{File: path, RestartedAt: restartedAt}, nil
}

// ProbeFixPatch is the result of successfully bumping one container's
// liveness probe failureThreshold.
type ProbeFixPatch struct {
	File                   string
	ContainerName          string
	BeforeFailureThreshold int64
	AfterFailureThreshold  int64
}

// PatchProbeFix increases one named container's livenessProbe.failureThreshold
// by probeFixFailureThresholdDelta, never past maxLivenessFailureThreshold,
// mirroring internal/actionplan/plan.go's BuildProbeFix exactly. The
// manifest must already configure a positive failureThreshold for that
// container -- there is nothing to "fix" on a container with no liveness
// probe at all, so that is rejected rather than inventing one.
func PatchProbeFix(dir, kind, namespace, name, containerName string) (ProbeFixPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ProbeFixPatch{}, err
	}
	docs, r, err := loadMatchedDoc(path, kind, namespace, name)
	if err != nil {
		return ProbeFixPatch{}, err
	}
	container, err := findTargetContainer(r, containerName, path)
	if err != nil {
		return ProbeFixPatch{}, err
	}
	probe := mappingLookup(container, "livenessProbe")
	if probe == nil {
		return ProbeFixPatch{}, fmt.Errorf("%s: container %q has no livenessProbe configured; nothing to fix", path, containerName)
	}
	thresholdNode := mappingLookup(probe, "failureThreshold")
	if thresholdNode == nil || thresholdNode.Kind != yaml.ScalarNode {
		return ProbeFixPatch{}, fmt.Errorf("%s: container %q livenessProbe has no failureThreshold configured; nothing to fix", path, containerName)
	}
	before, err := strconv.ParseInt(thresholdNode.Value, 10, 64)
	if err != nil || before < 1 {
		return ProbeFixPatch{}, fmt.Errorf("%s: container %q livenessProbe failureThreshold is not a positive integer", path, containerName)
	}
	after := before + probeFixFailureThresholdDelta
	if after > maxLivenessFailureThreshold {
		return ProbeFixPatch{}, fmt.Errorf("liveness failureThreshold is already at or above the safe ceiling of %d", maxLivenessFailureThreshold)
	}
	thresholdNode.Value = strconv.FormatInt(after, 10)
	thresholdNode.Tag = "!!int"
	if err := writeManifest(path, docs); err != nil {
		return ProbeFixPatch{}, err
	}
	return ProbeFixPatch{File: path, ContainerName: containerName, BeforeFailureThreshold: before, AfterFailureThreshold: after}, nil
}

// ResourceBumpPatch is the result of successfully bumping one container's
// memory limit or CPU request.
type ResourceBumpPatch struct {
	File          string
	ContainerName string
	Before        string
	After         string
}

// PatchBumpMemoryLimit increases one named container's resources.limits.memory
// by memoryBumpNumerator/memoryBumpDenominator, never past
// maxMemoryLimitBytes, mirroring internal/actionplan/plan.go's
// BuildBumpMemoryLimit exactly. The manifest must already configure a
// parseable, positive memory limit for that container -- there is nothing
// bounded to increase against an unset (effectively unbounded) limit, so
// that is rejected rather than inventing one.
func PatchBumpMemoryLimit(dir, kind, namespace, name, containerName string) (ResourceBumpPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	docs, r, err := loadMatchedDoc(path, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	container, err := findTargetContainer(r, containerName, path)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	resources := mappingLookup(container, "resources")
	limits := mappingLookup(resources, "limits")
	memNode := mappingLookup(limits, "memory")
	if memNode == nil || memNode.Kind != yaml.ScalarNode {
		return ResourceBumpPatch{}, fmt.Errorf("%s: container %q has no memory limit configured; nothing to bump", path, containerName)
	}
	before, err := apiresource.ParseQuantity(memNode.Value)
	if err != nil || before.Sign() <= 0 {
		return ResourceBumpPatch{}, fmt.Errorf("%s: container %q has no memory limit configured; nothing to bump", path, containerName)
	}
	afterValue := before.Value() * memoryBumpNumerator / memoryBumpDenominator
	if afterValue <= before.Value() {
		return ResourceBumpPatch{}, errors.New("memory limit is too small to bump by a meaningful amount")
	}
	if afterValue > maxMemoryLimitBytes {
		return ResourceBumpPatch{}, errors.New("memory limit is already at or above the safe ceiling")
	}
	after := apiresource.NewQuantity(afterValue, apiresource.BinarySI)
	memNode.Value = after.String()
	if err := writeManifest(path, docs); err != nil {
		return ResourceBumpPatch{}, err
	}
	return ResourceBumpPatch{File: path, ContainerName: containerName, Before: before.String(), After: after.String()}, nil
}

// PatchBumpCPURequest increases one named container's resources.requests.cpu
// by cpuRequestBumpNumerator/cpuRequestBumpDenominator, never past
// maxCPURequestMillis, mirroring internal/actionplan/plan.go's
// BuildBumpCPURequest exactly (including that it never touches any CPU or
// memory *limit*). The manifest must already configure a parseable,
// positive CPU request for that container -- there is nothing bounded to
// increase against an unset request, so that is rejected rather than
// inventing one.
func PatchBumpCPURequest(dir, kind, namespace, name, containerName string) (ResourceBumpPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	docs, r, err := loadMatchedDoc(path, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	container, err := findTargetContainer(r, containerName, path)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	resources := mappingLookup(container, "resources")
	requests := mappingLookup(resources, "requests")
	cpuNode := mappingLookup(requests, "cpu")
	if cpuNode == nil || cpuNode.Kind != yaml.ScalarNode {
		return ResourceBumpPatch{}, fmt.Errorf("%s: container %q has no CPU request configured; nothing to bump", path, containerName)
	}
	before, err := apiresource.ParseQuantity(cpuNode.Value)
	if err != nil || before.Sign() <= 0 {
		return ResourceBumpPatch{}, fmt.Errorf("%s: container %q has no CPU request configured; nothing to bump", path, containerName)
	}
	afterValue := before.MilliValue() * cpuRequestBumpNumerator / cpuRequestBumpDenominator
	if afterValue <= before.MilliValue() {
		return ResourceBumpPatch{}, errors.New("CPU request is too small to bump by a meaningful amount")
	}
	if afterValue > maxCPURequestMillis {
		return ResourceBumpPatch{}, errors.New("CPU request is already at or above the safe ceiling")
	}
	after := apiresource.NewMilliQuantity(afterValue, apiresource.DecimalSI)
	cpuNode.Value = after.String()
	if err := writeManifest(path, docs); err != nil {
		return ResourceBumpPatch{}, err
	}
	return ResourceBumpPatch{File: path, ContainerName: containerName, Before: before.String(), After: after.String()}, nil
}
