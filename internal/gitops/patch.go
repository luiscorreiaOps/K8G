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

// maxManifestBytes bounds how much of one manifest file is read.
const maxManifestBytes = 4 << 20

// These match the bounds in internal/actionplan: a GitOps draft must be as
// bounded as the direct-write operation it replaces.
const probeFixFailureThresholdDelta = 2
const maxLivenessFailureThreshold = 10
const memoryBumpNumerator = 3
const memoryBumpDenominator = 2
const maxMemoryLimitBytes = 4 << 30 // 4Gi
const cpuRequestBumpNumerator = 3
const cpuRequestBumpDenominator = 2
const maxCPURequestMillis = 8000 // 8 cores

// ReplicasPatch describes one rewritten spec.replicas value.
type ReplicasPatch struct {
	File        string
	BeforeValue int64
	AfterValue  int64
}

// PatchReplicas finds the one manifest under dir matching
// kind/namespace/name and sets its spec.replicas. Other files are not
// touched. The matched file is re-encoded from the YAML node tree, which
// keeps comments, key order and unrelated fields but normalizes
// indentation to two spaces.
func PatchReplicas(dir, kind, namespace, name string, replicas int64) (ReplicasPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ReplicasPatch{}, err
	}
	return patchFile(dir, path, kind, namespace, name, replicas)
}

// locateManifest returns the one *.yaml/*.yml file under dir (recursive,
// skipping .git) containing a manifest for kind/namespace/name. Zero or
// several matches are an error: a reviewable PR must not guess.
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
		if ok, err := fileMatchesTarget(dir, path, kind, namespace, name); err != nil {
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

// openRepo opens dir as an os.Root and returns path relative to it. Every
// manifest read and write goes through the Root, so a symlink or a path
// that leads outside the cloned repository is refused.
func openRepo(dir, path string) (*os.Root, string, error) {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	return root, rel, nil
}

func readBounded(dir, path string) ([]byte, error) {
	root, rel, err := openRepo(dir, path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) {
		return nil, errors.New("manifest changed while it was being opened")
	}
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

// mappingLookup returns the value Node for key in a mapping Node, or nil.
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

// root returns the top-level value of a DocumentNode.
func root(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return doc.Content[0]
	}
	return doc
}

func fileMatchesTarget(dir, path, kind, namespace, name string) (bool, error) {
	raw, err := readBounded(dir, path)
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

func patchFile(dir, path, kind, namespace, name string, replicas int64) (ReplicasPatch, error) {
	raw, err := readBounded(dir, path)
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
	if err := writeManifest(dir, path, docs); err != nil {
		return ReplicasPatch{}, err
	}
	return result, nil
}

// loadMatchedDoc decodes path and returns all documents (so unrelated ones
// are written back unchanged) plus the root of the matching document.
func loadMatchedDoc(dir, path, kind, namespace, name string) ([]*yaml.Node, *yaml.Node, error) {
	raw, err := readBounded(dir, path)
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

// writeManifest re-encodes docs and rewrites path, keeping its file mode.
func writeManifest(dir, path string, docs []*yaml.Node) error {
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
	root, rel, err := openRepo(dir, path)
	if err != nil {
		return err
	}
	defer root.Close()
	st, err := root.Lstat(rel)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return root.WriteFile(rel, buf.Bytes(), st.Mode().Perm())
}

// podContainers returns spec.template.spec.containers, or nil if any step
// is absent.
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

// findTargetContainer returns the named container from the document's
// spec.template.spec.containers.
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

// ensureMapping returns the mapping at key under parent, creating it if
// absent. parent must be a mapping Node.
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

// setMappingValue sets a string key/value pair in a mapping Node.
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

// RestartPatch describes one updated restart annotation.
type RestartPatch struct {
	File        string
	RestartedAt string
}

// PatchRestart sets the kubectl.kubernetes.io/restartedAt pod-template
// annotation to restartedAt, as `kubectl rollout restart` does.
func PatchRestart(dir, kind, namespace, name, restartedAt string) (RestartPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return RestartPatch{}, err
	}
	docs, r, err := loadMatchedDoc(dir, path, kind, namespace, name)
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
	if err := writeManifest(dir, path, docs); err != nil {
		return RestartPatch{}, err
	}
	return RestartPatch{File: path, RestartedAt: restartedAt}, nil
}

// ProbeFixPatch describes one updated liveness failureThreshold.
type ProbeFixPatch struct {
	File                   string
	ContainerName          string
	BeforeFailureThreshold int64
	AfterFailureThreshold  int64
}

// PatchProbeFix raises one container's livenessProbe.failureThreshold by
// probeFixFailureThresholdDelta, up to maxLivenessFailureThreshold. The
// manifest must already set a positive failureThreshold; a missing probe is
// rejected rather than added.
func PatchProbeFix(dir, kind, namespace, name, containerName string) (ProbeFixPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ProbeFixPatch{}, err
	}
	docs, r, err := loadMatchedDoc(dir, path, kind, namespace, name)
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
	if err := writeManifest(dir, path, docs); err != nil {
		return ProbeFixPatch{}, err
	}
	return ProbeFixPatch{File: path, ContainerName: containerName, BeforeFailureThreshold: before, AfterFailureThreshold: after}, nil
}

// ResourceBumpPatch describes one updated memory limit or CPU request.
type ResourceBumpPatch struct {
	File          string
	ContainerName string
	Before        string
	After         string
}

// PatchBumpMemoryLimit raises one container's resources.limits.memory by
// memoryBumpNumerator/memoryBumpDenominator, up to maxMemoryLimitBytes. The
// manifest must already set a positive memory limit; an unset limit is
// rejected rather than invented.
func PatchBumpMemoryLimit(dir, kind, namespace, name, containerName string) (ResourceBumpPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	docs, r, err := loadMatchedDoc(dir, path, kind, namespace, name)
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
	if err := writeManifest(dir, path, docs); err != nil {
		return ResourceBumpPatch{}, err
	}
	return ResourceBumpPatch{File: path, ContainerName: containerName, Before: before.String(), After: after.String()}, nil
}

// PatchBumpCPURequest raises one container's resources.requests.cpu by
// cpuRequestBumpNumerator/cpuRequestBumpDenominator, up to
// maxCPURequestMillis. The manifest must already set a positive CPU
// request; an unset request is rejected. Limits are never touched.
func PatchBumpCPURequest(dir, kind, namespace, name, containerName string) (ResourceBumpPatch, error) {
	path, err := locateManifest(dir, kind, namespace, name)
	if err != nil {
		return ResourceBumpPatch{}, err
	}
	docs, r, err := loadMatchedDoc(dir, path, kind, namespace, name)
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
	if err := writeManifest(dir, path, docs); err != nil {
		return ResourceBumpPatch{}, err
	}
	return ResourceBumpPatch{File: path, ContainerName: containerName, Before: before.String(), After: after.String()}, nil
}
