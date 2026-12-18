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

// maxBaselineBytes bounds how large a baseline file this package will ever
// read back -- independent of maxTrackedResources, which already bounds how
// many distinct resource keys ever get written to begin with -- as a floor
// against loading an unbounded or corrupted file handed in via
// --baseline-file.
const maxBaselineBytes = 8 << 20

// Baseline is the full, serializable snapshot of every anomaly.Detector Run
// maintains for one --baseline-file path, so a watch invocation that stops
// and later restarts with the same flag resumes classifying against the
// same learned mean/deviation/CUSUM state instead of silently re-warming
// up from scratch every time the process happens to restart.
type Baseline struct {
	SchemaVersion string `json:"schemaVersion"`
	// Cluster is the domain.Bundle.Cluster identity this baseline's
	// learned detector state was built from. Run refuses to reuse a
	// baseline file whose Cluster does not match the cluster actually
	// being sampled -- without this, --baseline-file pointed at the same
	// path across two different clusters (e.g. two kind clusters sharing
	// the same lab fixture resource names) would silently apply one
	// cluster's mean/deviation/CUSUM history to a different cluster's
	// resources, matched purely by coincidental "Kind/namespace/name" key
	// collision. Empty only for a file written before this field existed;
	// treated the same as a mismatch, since it cannot be verified.
	Cluster   string                      `json:"cluster,omitempty"`
	Detectors map[string]anomaly.State    `json:"detectors,omitempty"`
	Resources map[string]ResourceBaseline `json:"resources,omitempty"`
}

// ResourceBaseline pairs one per-resource anomaly.State with the UID it was
// captured from, mirroring trackedResource: loading a baseline whose UID no
// longer matches the resource currently seen under the same
// "Kind/namespace/name" key still resets rather than silently resuming a
// stale series, exactly as an intra-process UID change already does.
type ResourceBaseline struct {
	UID   string        `json:"uid"`
	State anomaly.State `json:"state"`
	// MLForest is the same resource's multivariate mlforest.Forest state,
	// nil for a baseline written before this field existed -- Classifier
	// treats a nil the same as "never built one yet" and starts a fresh
	// Forest rather than failing to load the rest of the baseline.
	MLForest *mlforest.State `json:"mlForest,omitempty"`
}

// LoadBaseline reads a file previously written by SaveBaseline. A missing
// file is not an error -- the first run with a given --baseline-file has
// nothing to load yet -- but any other read, parse, or schema-version
// failure is: silently discarding a baseline that failed to load would be
// indistinguishable from one that never existed, when the operator should
// instead see why their persisted state did not come back.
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

// SaveBaseline writes atomically: a private temp file in the same directory
// is fully written and fsynced, then renamed into place, so a crash mid-write
// never leaves a half-written file for a subsequent LoadBaseline to choke on.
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
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
