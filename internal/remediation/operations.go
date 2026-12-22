package remediation

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Status struct {
	PolicyDigest      string   `json:"policyDigest"`
	Enabled           bool     `json:"enabled"`
	StateID           string   `json:"stateID"`
	ConsumedApprovals int      `json:"consumedApprovals"`
	ActiveLocks       int      `json:"activeLocks"`
	Truncated         bool     `json:"truncated"`
	Results           []Result `json:"results"`
}

// Status returns a bounded local audit view, not a tamper-proof audit assertion.
func (s *State) Status(p Policy) (Status, error) {
	result := Status{PolicyDigest: p.Digest(), Enabled: p.Enabled, StateID: s.id, Results: []Result{}}
	dir, err := s.root.Open(".")
	if err != nil {
		return result, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(1001)
	if err != nil && err != io.EOF {
		return result, err
	}
	if len(entries) > 1000 {
		result.Truncated = true
		entries = entries[:1000]
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "nonce-") {
			result.ConsumedApprovals++
		}
		if strings.HasPrefix(name, "lock-") {
			result.ActiveLocks++
		}
		if !strings.HasPrefix(name, "audit-") || !strings.HasSuffix(name, "-result.json") {
			continue
		}
		info, err := s.root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return result, errors.New("audit file permissions or type rejected")
		}
		f, err := s.root.Open(name)
		if err != nil {
			return result, err
		}
		raw, err := io.ReadAll(io.LimitReader(f, 65537))
		_ = f.Close()
		if err != nil || len(raw) > 65536 {
			return result, errors.New("invalid audit file size")
		}
		var record Result
		if json.Unmarshal(raw, &record) != nil || record.Version != "k8g-lab-execution-v2" {
			return result, errors.New("invalid audit record")
		}
		result.Results = append(result.Results, record)
	}
	sort.Slice(result.Results, func(i, j int) bool { return result.Results[i].StartedAt.After(result.Results[j].StartedAt) })
	if len(result.Results) > 100 {
		result.Results = result.Results[:100]
		result.Truncated = true
	}
	return result, nil
}

// Revoke atomically disables the policy and changes its signed revision. Merely
// restoring enabled=true cannot revive approvals issued before this revocation.
func Revoke(path string) (Policy, error) {
	var p Policy
	if err := ReadPrivate(path, &p); err != nil {
		return p, err
	}
	if err := p.ValidateIdentity(); err != nil {
		return p, err
	}
	revision, err := randomID()
	if err != nil {
		return p, err
	}
	p.Revision = revision
	p.Enabled = false
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return p, err
	}
	defer root.Close()
	temporary := ".policy-" + revision + ".json"
	state := State{root: root}
	if err = state.write(temporary, p); err != nil {
		return p, err
	}
	defer root.Remove(temporary)
	if err = root.Rename(temporary, filepath.Base(path)); err != nil {
		return p, err
	}
	dir, err := root.Open(".")
	if err != nil {
		return p, err
	}
	defer dir.Close()
	return p, dir.Sync()
}
