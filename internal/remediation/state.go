package remediation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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

func Initialize(directory, cluster, namespace, node string, targets []Target, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, enableBreakGlass bool) (Policy, error) {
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
	p = Policy{Version: PolicyVersion, Revision: id, Enabled: true, Cluster: cluster, Namespace: namespace, Node: node, Targets: targets, ApproverPublicKey: base64.StdEncoding.EncodeToString(pub), StateDirectory: stateDir, StateID: id, AutoCooldown: autoCooldown, AutoBudgetWindow: autoBudgetWindow, AutoBudgetMax: autoBudgetMax}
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

type lockRecord struct {
	PID int `json:"pid"`
}

// Lock is crash-recoverable: if the existing lock file's recorded PID is
// no longer a running process (pidAlive), it is a crash leftover, not a
// still-active execution, and is reclaimed automatically instead of
// permanently stranding the target locked for a human to clear by hand.
// A lock whose PID IS alive -- a genuinely in-flight execution, whether in
// this process or another -- is never touched, regardless of caller or
// restart. See acquireLock/staleLock for the mechanics.
func (s *State) Lock(cluster, kind, namespace, name string) (func(), error) {
	lockName := "lock-" + domain.Hash([]string{cluster, kind, namespace, name}) + ".json"
	if err := s.acquireLock(lockName); err != nil {
		return nil, err
	}
	return func() { s.root.Remove(lockName) }, nil
}

func (s *State) acquireLock(lockName string) error {
	if err := s.write(lockName, lockRecord{PID: os.Getpid()}); err != nil {
		if !os.IsExist(err) {
			return errors.New("cannot persist target lock: " + err.Error())
		}
		if !s.staleLock(lockName) {
			return errors.New("target is locked; stale locks require explicit operator investigation")
		}
		// Reclaim: remove the crash-stale lock and retry exactly once. If
		// a concurrent caller wins the recreate race, O_EXCL fails again
		// and that is reported as a genuine (new, live) lock -- this never
		// loops, so a real race never silently resolves itself quietly.
		s.root.Remove(lockName)
		if err := s.write(lockName, lockRecord{PID: os.Getpid()}); err != nil {
			return errors.New("target is locked; stale locks require explicit operator investigation")
		}
	}
	return nil
}

// staleLock reports whether lockName's recorded holder PID is definitely
// not running right now -- the only condition Lock ever reclaims
// automatically on. Any read/parse failure, or a platform where liveness
// cannot be determined at all (pidAlive's own !unix fallback), reports
// "not stale" rather than guessing.
func (s *State) staleLock(lockName string) bool {
	f, err := s.root.Open(lockName)
	if err != nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1024))
	f.Close()
	if err != nil {
		return false
	}
	var rec lockRecord
	if json.Unmarshal(raw, &rec) != nil || rec.PID <= 0 {
		return false
	}
	return !pidAlive(rec.PID)
}

// auditFilePattern matches an audit record's on-disk name, capturing its
// monotonic chain sequence number (always 12 zero-padded digits, assigned
// once by Audit under auditChainLock and never reused). Ordering the
// chain by this captured, caller-assigned sequence -- instead of
// filesystem modification time -- is deliberate: mtime resolution varies
// by filesystem and clock, and under concurrent writers (several targets'
// executions, or several replicas sharing this State directory) it is not
// guaranteed to agree with write order at all.
var auditFilePattern = regexp.MustCompile(`^audit-(\d{12})-.*\.json$`)

const auditChainLockName = "audit-chain.lock"

// lockChainAppend serializes the read-tip/compute-next-seq/write sequence
// in Audit against every other caller of this exact State directory,
// including a different OS process (a separate replica sharing the same
// directory) -- OpenFile's O_EXCL is filesystem-atomic, the same property
// Lock already relies on for cross-process target mutual exclusion.
// Contention here is routine (two different targets' executions racing to
// append to the same shared chain), unlike Lock's single-target case, so
// this retries for a bounded window instead of failing on first contact;
// only a lock that is still held after that window is treated as
// possibly stale, surfaced for explicit operator investigation rather
// than silently broken through.
func (s *State) lockChainAppend() (func(), error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		f, err := s.root.OpenFile(auditChainLockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
			return func() { s.root.Remove(auditChainLockName) }, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, errors.New("audit hash chain lock held; stale lock requires explicit operator investigation if no attempt is genuinely in flight")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// chainTip returns the highest chain sequence number written so far (-1
// if this State has no audit record yet) and the sha256 hex digest of
// that exact record's bytes on disk, hashed raw rather than re-marshaled
// so verification never depends on Go's own JSON field-ordering staying
// stable across versions. Callers appending a new record must hold
// lockChainAppend while reading this and writing the next file, or two
// concurrent callers could compute the same tip and produce two sibling
// records claiming the same PrevHash/sequence.
func (s *State) chainTip() (seq int, hash string, err error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return 0, "", err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return 0, "", err
	}
	latestSeq := -1
	var latestName string
	for _, e := range entries {
		m := auditFilePattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			continue
		}
		if n > latestSeq {
			latestSeq = n
			latestName = e.Name()
		}
	}
	if latestName == "" {
		return -1, "", nil
	}
	f, err := s.root.Open(latestName)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return 0, "", err
	}
	sum := sha256.Sum256(raw)
	return latestSeq, hex.EncodeToString(sum[:]), nil
}

// lastAuditHash returns chainTip's hash alone; kept for callers (and
// tests) that only ever cared about the hash, never the sequence number.
func (s *State) lastAuditHash() (string, error) {
	_, hash, err := s.chainTip()
	return hash, err
}

// VerifyChain re-derives the entire audit hash chain from the raw bytes
// of every audit-*.json record still on disk and confirms it is genuinely
// unbroken: sequence numbers are contiguous from 0 with no gap, no
// duplicate, and no reordering, and each record's own PrevHash equals the
// real sha256 of whichever record immediately precedes it (the genesis
// record must have PrevHash ""). It returns the count of records
// verified, or an error identifying exactly where the chain breaks --
// a deleted, reordered, or edited-in-place historical file, or a
// corrupted/non-JSON record. Independent of Audit/lockChainAppend: it
// only ever reads, so it is safe to run against a live State.
func (s *State) VerifyChain() (int, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return 0, err
	}
	type file struct {
		seq  int
		name string
	}
	var files []file
	for _, e := range entries {
		m := auditFilePattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			continue
		}
		files = append(files, file{n, e.Name()})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].seq < files[j].seq })
	expectedPrevHash := ""
	for i, fl := range files {
		if fl.seq != i {
			return i, fmt.Errorf("audit hash chain has a gap or duplicate sequence: expected seq %d, found %q with seq %d", i, fl.name, fl.seq)
		}
		f, err := s.root.Open(fl.name)
		if err != nil {
			return i, err
		}
		raw, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			return i, err
		}
		var record Result
		if json.Unmarshal(raw, &record) != nil {
			return i, fmt.Errorf("audit record %q is not valid JSON", fl.name)
		}
		if record.PrevHash != expectedPrevHash {
			return i, fmt.Errorf("audit hash chain broken at %q: recorded prevHash %q does not match the real hash of the prior record %q", fl.name, record.PrevHash, expectedPrevHash)
		}
		sum := sha256.Sum256(raw)
		expectedPrevHash = hex.EncodeToString(sum[:])
	}
	return len(files), nil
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

// SuspendRecord is the durable kill-switch marker Suspend writes: an
// operator-facing "this identity is blocked" state, independent of and
// orthogonal to the hash-chained Audit trail (a suspension can be lifted;
// an audit record never changes).
type SuspendRecord struct {
	Identity    string    `json:"identity"`
	Reason      string    `json:"reason"`
	SuspendedAt time.Time `json:"suspendedAt"`
}

func suspendFileName(identity string) string {
	return "suspend-" + domain.Hash([]string{identity}) + ".json"
}

// Suspend durably kill-switches identity: execgateway's ServeHTTP checks
// Suspended for the caller's own identity before admitting /execute or
// /auto-execute, so every subsequent request from this identity is
// refused until an operator calls Resume. Idempotent -- re-suspending an
// already-suspended identity just replaces the reason/timestamp, it
// never errors.
func (s *State) Suspend(identity, reason string, now time.Time) error {
	name := suspendFileName(identity)
	s.root.Remove(name)
	return s.write(name, SuspendRecord{Identity: identity, Reason: reason, SuspendedAt: now.UTC()})
}

// Resume reverses Suspend. Resuming an identity that was never suspended
// is not an error -- it is the correct steady state.
func (s *State) Resume(identity string) error {
	if err := s.root.Remove(suspendFileName(identity)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Suspended reports whether identity is currently kill-switched.
func (s *State) Suspended(identity string) (bool, SuspendRecord, error) {
	f, err := s.root.Open(suspendFileName(identity))
	if err != nil {
		if os.IsNotExist(err) {
			return false, SuspendRecord{}, nil
		}
		return false, SuspendRecord{}, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, 1025))
	f.Close()
	if readErr != nil || len(raw) > 1024 {
		return false, SuspendRecord{}, errors.New("cannot read suspension record")
	}
	var rec SuspendRecord
	if json.Unmarshal(raw, &rec) != nil || rec.SuspendedAt.IsZero() {
		return false, SuspendRecord{}, errors.New("corrupt suspension record")
	}
	return true, rec, nil
}

// RecordIdentityAttempt durably marks that identity attempted an
// execution at now, independent of and in addition to the per-TARGET
// recordAutoAttempt tracking above -- this is the per-IDENTITY, cross-
// target history IdentityAttemptsSince reads back, letting a caller
// detect a single identity bursting attempts across many different
// targets (recordAutoAttempt alone would never see that: it is keyed by
// target, not caller).
func (s *State) RecordIdentityAttempt(identity string, now time.Time) error {
	id, err := randomID()
	if err != nil {
		return err
	}
	fileName := "identity-" + domain.Hash([]string{identity}) + "-" + now.UTC().Format("20060102T150405.000000000Z") + "-" + id[:16] + ".json"
	return s.write(fileName, struct {
		At time.Time `json:"at"`
	}{now.UTC()})
}

// IdentityAttemptsSince returns how many RecordIdentityAttempt markers
// exist for identity at or after since, and the most recent one (zero if
// none).
func (s *State) IdentityAttemptsSince(identity string, since time.Time) (count int, last time.Time, err error) {
	prefix := "identity-" + domain.Hash([]string{identity}) + "-"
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
			return 0, time.Time{}, errors.New("cannot read identity attempt record")
		}
		var marker struct {
			At time.Time `json:"at"`
		}
		if json.Unmarshal(raw, &marker) != nil || marker.At.IsZero() {
			return 0, time.Time{}, errors.New("corrupt identity attempt record")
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
	release, err := s.lockChainAppend()
	if err != nil {
		return err
	}
	defer release()
	seq, prevHash, err := s.chainTip()
	if err != nil {
		return errors.New("cannot compute audit hash chain: " + err.Error())
	}
	result.PrevHash = prevHash
	name := fmt.Sprintf("audit-%012d-%s-%s.json", seq+1, result.AttemptID, stage)
	return s.write(name, result)
}
