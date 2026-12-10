package remediation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

type State struct {
	root *os.Root
	id   string
}
type stateIdentity struct {
	ID string `json:"id"`
}

func Initialize(directory, cluster, namespace string, targets []Target, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, enableBreakGlass bool) (Policy, error) {
	var p Policy
	abs, err := filepath.Abs(directory)
	if err != nil {
		return p, err
	}
	if err = os.Mkdir(abs, 0700); err != nil {
		return p, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return p, err
	}
	id, err := randomID()
	if err != nil {
		return p, err
	}
	stateDir := filepath.Join(abs, "state")
	if err = os.Mkdir(stateDir, 0700); err != nil {
		return p, err
	}
	p = Policy{Version: PolicyVersion, Revision: id, Enabled: true, Cluster: cluster, Namespace: namespace, Targets: targets, ApproverPublicKey: base64.StdEncoding.EncodeToString(pub), StateDirectory: stateDir, StateID: id, AutoCooldown: autoCooldown, AutoBudgetWindow: autoBudgetWindow, AutoBudgetMax: autoBudgetMax}
	var breakGlassPriv ed25519.PrivateKey
	if enableBreakGlass {
		// A SEPARATE keypair, deliberately never the same one Sign/approve
		// uses -- a compromised normal approver key must not also grant
		// break-glass, and every break-glass approval must be
		// cryptographically distinguishable (by which key verifies it)
		// from an ordinary one, not just by a self-reported flag.
		breakGlassPub, bgPriv, bgErr := ed25519.GenerateKey(rand.Reader)
		if bgErr != nil {
			return Policy{}, bgErr
		}
		breakGlassPriv = bgPriv
		p.BreakGlassPublicKey = base64.StdEncoding.EncodeToString(breakGlassPub)
	}
	if err = p.Validate(); err != nil {
		return Policy{}, err
	}
	if err = WritePrivate(filepath.Join(stateDir, "identity.json"), stateIdentity{id}); err != nil {
		return Policy{}, err
	}
	if err = WritePrivate(filepath.Join(abs, "approver-key.json"), SigningKey{base64.StdEncoding.EncodeToString(priv.Seed())}); err != nil {
		return Policy{}, err
	}
	if enableBreakGlass {
		if err = WritePrivate(filepath.Join(abs, "breakglass-key.json"), SigningKey{base64.StdEncoding.EncodeToString(breakGlassPriv.Seed())}); err != nil {
			return Policy{}, err
		}
	}
	if err = WritePrivate(filepath.Join(abs, "policy.json"), p); err != nil {
		return Policy{}, err
	}
	return p, nil
}
func OpenState(p Policy) (*State, error) {
	if err := p.ValidateIdentity(); err != nil {
		return nil, err
	}
	st, err := os.Lstat(p.StateDirectory)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("state directory must be a private real directory")
	}
	root, err := os.OpenRoot(p.StateDirectory)
	if err != nil {
		return nil, err
	}
	fail := func() (*State, error) { root.Close(); return nil, errors.New("state identity rejected") }
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(st, current) {
		return fail()
	}
	meta, err := root.Lstat("identity.json")
	if err != nil || !meta.Mode().IsRegular() || meta.Mode().Perm()&0077 != 0 {
		return fail()
	}
	f, err := root.Open("identity.json")
	if err != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	f.Close()
	if err != nil || len(raw) > 1024 {
		return fail()
	}
	var identity stateIdentity
	if json.Unmarshal(raw, &identity) != nil || identity.ID != p.StateID {
		return fail()
	}
	return &State{root: root, id: p.StateID}, nil
}
func (s *State) Close() error { return s.root.Close() }
func (s *State) write(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func (s *State) Consume(a Approval) error {
	if !hexID(a.Nonce, 32) {
		return errors.New("invalid nonce")
	}
	if err := s.write("nonce-"+a.Nonce+".json", struct {
		PlanID     string    `json:"planID"`
		ConsumedAt time.Time `json:"consumedAt"`
	}{a.PlanID, time.Now().UTC()}); err != nil {
		return errors.New("approval nonce already consumed or cannot be durably reserved")
	}
	return nil
}
func (s *State) Lock(cluster, kind, namespace, name string) (func(), error) {
	lockName := "lock-" + domain.Hash([]string{cluster, kind, namespace, name}) + ".json"
	if err := s.write(lockName, struct {
		PID int `json:"pid"`
	}{os.Getpid()}); err != nil {
		return nil, errors.New("target is locked; stale locks require explicit operator investigation")
	}
	return func() { s.root.Remove(lockName) }, nil
}

// lastAuditHash returns the sha256 hex digest of the most recently
// (by file modification time) written audit-*.json record in this
// State's own directory, or "" if none exists yet (this State's first
// ever audit record, the chain's genesis). Hashes the exact bytes on
// disk, not a re-marshaled struct, so verification never depends on Go's
// own JSON field-ordering staying stable across versions.
func (s *State) lastAuditHash() (string, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return "", err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return "", err
	}
	var latestName string
	var latestMod time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "audit-") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return "", err
		}
		if latestName == "" || info.ModTime().After(latestMod) {
			latestMod = info.ModTime()
			latestName = e.Name()
		}
	}
	if latestName == "" {
		return "", nil
	}
	f, err := s.root.Open(latestName)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// recordAutoAttempt persists a durable, append-only marker that an
// automatic sign-and-execute (see AutoApprove) was attempted for this
// exact (cluster,kind,namespace,name) target at now -- autoAttemptsSince
// scans these same markers to enforce cooldown/budget purely from
// already-persisted state, never an in-memory counter a process restart
// would silently reset. Never overwritten, exactly like every other
// record this package writes.
func (s *State) recordAutoAttempt(cluster, kind, namespace, name string, now time.Time) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	fileName := "auto-" + domain.Hash([]string{cluster, kind, namespace, name}) + "-" + now.UTC().Format("20060102T150405.000000000Z") + "-" + id[:16] + ".json"
	return s.write(fileName, struct {
		At time.Time `json:"at"`
	}{now.UTC()})
}

// autoAttemptsSince returns every recordAutoAttempt timestamp for this
// exact target at or after since, and the most recent one (zero if
// none) -- AutoApprove uses the count against AutoBudgetMax and the most
// recent timestamp against AutoCooldown.
func (s *State) autoAttemptsSince(cluster, kind, namespace, name string, since time.Time) (count int, last time.Time, err error) {
	prefix := "auto-" + domain.Hash([]string{cluster, kind, namespace, name}) + "-"
	dir, err := s.root.Open(".")
	if err != nil {
		return 0, time.Time{}, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return 0, time.Time{}, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		f, err := s.root.Open(e.Name())
		if err != nil {
			return 0, time.Time{}, err
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, 1025))
		f.Close()
		if readErr != nil || len(raw) > 1024 {
			return 0, time.Time{}, errors.New("cannot read automatic-remediation attempt record")
		}
		var marker struct {
			At time.Time `json:"at"`
		}
		if json.Unmarshal(raw, &marker) != nil || marker.At.IsZero() {
			return 0, time.Time{}, errors.New("corrupt automatic-remediation attempt record")
		}
		if marker.At.After(last) {
			last = marker.At
		}
		if !marker.At.Before(since) {
			count++
		}
	}
	return count, last, nil
}

func (s *State) Audit(result Result, stage string) error {
	prevHash, err := s.lastAuditHash()
	if err != nil {
		return errors.New("cannot compute audit hash chain: " + err.Error())
	}
	result.PrevHash = prevHash
	return s.write("audit-"+result.AttemptID+"-"+stage+".json", result)
}
