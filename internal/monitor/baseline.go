package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/luiscorreiaOps/K8G/internal/anomaly"
	"github.com/luiscorreiaOps/K8G/internal/anomaly/mlforest"
)

// BaselineSchemaVersion guards against loading a baseline file written by an
// incompatible shape of this struct.
const BaselineSchemaVersion = "k8g.monitor.baseline/v1"

// maxBaselineBytes bounds a baseline file read or written, guarding against
// an oversized or corrupted --baseline-file.
const maxBaselineBytes = 8 << 20

// Baseline is the persisted state of every detector a Classifier
// maintains, so a restarted watch with the same --baseline-file resumes
// instead of re-warming.
type Baseline struct {
	SchemaVersion string `json:"schemaVersion"`
	// Cluster is the domain.Bundle.Cluster the state was learned from. Run
	// refuses a baseline whose Cluster differs from the sampled cluster, so
	// one cluster's history is never applied to same-named resources
	// elsewhere. Empty (older files) counts as a mismatch.
	Cluster   string                      `json:"cluster,omitempty"`
	Detectors map[string]anomaly.State    `json:"detectors,omitempty"`
	Resources map[string]ResourceBaseline `json:"resources,omitempty"`
}

// ResourceBaseline pairs a resource's detector state with the UID it was
// captured from, so a recreated resource resets instead of resuming.
type ResourceBaseline struct {
	UID   string        `json:"uid"`
	State anomaly.State `json:"state"`
	// MLForest is the resource's mlforest state; nil (older files) starts
	// a fresh Forest.
	MLForest *mlforest.State `json:"mlForest,omitempty"`
}

// LoadBaseline reads a file written by SaveBaseline. A missing file returns
// nil, nil; any other read, parse or schema-version failure is an error so
// the operator sees why persisted state did not load.
func LoadBaseline(path string) (*Baseline, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("baseline file must be a regular file, not a symlink")
	}
	if st.Size() > maxBaselineBytes {
		return nil, errors.New("baseline file exceeds 8 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return nil, errors.New("invalid baseline JSON")
	}
	if b.SchemaVersion != BaselineSchemaVersion {
		return nil, errors.New("baseline file schema version mismatch")
	}
	return &b, nil
}

// SaveBaseline writes atomically: a temp file in the same directory is
// written and fsynced, then renamed into place.
func SaveBaseline(path string, b Baseline) error {
	b.SchemaVersion = BaselineSchemaVersion
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if len(raw) > maxBaselineBytes {
		return errors.New("baseline exceeds 8 MiB")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".baseline-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
