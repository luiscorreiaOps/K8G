package remediation

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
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

func Initialize(directory, cluster, namespace string, targets []Target) (Policy, error) {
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
	p = Policy{Version: PolicyVersion, Revision: id, Enabled: true, Cluster: cluster, Namespace: namespace, Targets: targets, ApproverPublicKey: base64.StdEncoding.EncodeToString(pub), StateDirectory: stateDir, StateID: id}
	if err = p.Validate(); err != nil {
		return Policy{}, err
	}
	if err = WritePrivate(filepath.Join(stateDir, "identity.json"), stateIdentity{id}); err != nil {
		return Policy{}, err
	}
	if err = WritePrivate(filepath.Join(abs, "approver-key.json"), SigningKey{base64.StdEncoding.EncodeToString(priv.Seed())}); err != nil {
		return Policy{}, err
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
func (s *State) Audit(result Result, stage string) error {
	return s.write("audit-"+result.AttemptID+"-"+stage+".json", result)
}
