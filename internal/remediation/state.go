package remediation

import (
	"context"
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
	// sink, when set, receives a copy of every audit record (SetAuditSink).
	sink    AuditSink
	cluster string
	access  StateAccess
}
type stateIdentity struct {
	ID string `json:"id"`
}

// AuthorityKeys configures the approval keys of a new authority. Empty
// ApproverPublicKey generates a local approver key file, as Initialize
// does; a set one (for example a KMS key's public key) writes no key file.
// BreakGlassPublicKey, when set, enables break-glass with that external key.
type AuthorityKeys struct {
	ApproverPublicKey        string
	CoApproverPublicKeys     []string
	RequiredApprovals        int
	BreakGlassPublicKey      string
	BreakGlassBypassesQuorum bool
}

func Initialize(directory, cluster, namespace, node string, targets []Target, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, enableBreakGlass bool) (Policy, error) {
	return InitializeWithKeys(directory, cluster, namespace, node, targets, autoCooldown, autoBudgetWindow, autoBudgetMax, enableBreakGlass, AuthorityKeys{})
}

func InitializeWithKeys(directory, cluster, namespace, node string, targets []Target, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, enableBreakGlass bool, keys AuthorityKeys) (Policy, error) {
	var p Policy
	abs, err := filepath.Abs(directory)
	if err != nil {
		return p, err
	}
	if err = os.Mkdir(abs, 0700); err != nil {
		return p, err
	}
	// The directory is new (Mkdir refuses an existing one), so a failure
	// below removes only what this call created: a refused init leaves
	// nothing that would make the corrected retry fail with "file exists".
	p, err = initializeIn(abs, cluster, namespace, node, targets, autoCooldown, autoBudgetWindow, autoBudgetMax, enableBreakGlass, keys)
	if err != nil {
		_ = os.RemoveAll(abs)
		return Policy{}, err
	}
	return p, nil
}

func initializeIn(abs, cluster, namespace, node string, targets []Target, autoCooldown, autoBudgetWindow time.Duration, autoBudgetMax int, enableBreakGlass bool, keys AuthorityKeys) (Policy, error) {
	var p Policy
	id, err := randomID()
	if err != nil {
		return p, err
	}
	stateDir := filepath.Join(abs, "state")
	if err = os.Mkdir(stateDir, 0700); err != nil {
		return p, err
	}
	p = Policy{Version: PolicyVersion, Revision: id, Enabled: true, Cluster: cluster, Namespace: namespace, Node: node, Targets: targets, ApproverPublicKey: keys.ApproverPublicKey, StateDirectory: stateDir, StateID: id, AutoCooldown: autoCooldown, AutoBudgetWindow: autoBudgetWindow, AutoBudgetMax: autoBudgetMax, ApproverPublicKeys: keys.CoApproverPublicKeys, RequiredApprovals: keys.RequiredApprovals, BreakGlassPublicKey: keys.BreakGlassPublicKey, BreakGlassBypassesQuorum: keys.BreakGlassBypassesQuorum}
	var priv ed25519.PrivateKey
	if p.ApproverPublicKey == "" {
		pub, generated, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return Policy{}, genErr
		}
		priv = generated
		p.ApproverPublicKey = base64.StdEncoding.EncodeToString(pub)
	}
	var breakGlassPriv ed25519.PrivateKey
	if enableBreakGlass && p.BreakGlassPublicKey == "" {
		// Break-glass uses its own keypair so a compromised approver key
		// does not grant break-glass, and break-glass approvals are
		// distinguishable by the verifying key, not just a flag.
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
	// The head anchor exists from the start, so a missing one always means
	// the state was tampered with (see AuditHead).
	if err = WritePrivate(filepath.Join(stateDir, auditHeadName), AuditHead{Records: 0, UpdatedAt: time.Now().UTC()}); err != nil {
		return Policy{}, err
	}
	if priv != nil {
		if err = WritePrivate(filepath.Join(abs, "approver-key.json"), SigningKey{base64.StdEncoding.EncodeToString(priv.Seed())}); err != nil {
			return Policy{}, err
		}
	}
	if breakGlassPriv != nil {
		if err = WritePrivate(filepath.Join(abs, "breakglass-key.json"), SigningKey{base64.StdEncoding.EncodeToString(breakGlassPriv.Seed())}); err != nil {
			return Policy{}, err
		}
	}
	if err = WritePrivate(filepath.Join(abs, "policy.json"), p); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// GenerateSigningKey returns a new local approval key and its base64
// public key, for example for a co-approver of a quorum policy.
func GenerateSigningKey() (SigningKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SigningKey{}, "", err
	}
	return SigningKey{base64.StdEncoding.EncodeToString(priv.Seed())}, base64.StdEncoding.EncodeToString(pub), nil
}
func OpenState(p Policy) (*State, error) { return OpenStateWith(p, StrictStateAccess) }

// OpenStateWith is OpenState under access; see StateAccess.
func OpenStateWith(p Policy, access StateAccess) (*State, error) {
	if err := p.ValidateIdentity(); err != nil {
		return nil, err
	}
	if err := access.check(); err != nil {
		return nil, err
	}
	st, err := os.Lstat(p.StateDirectory)
	if err != nil || !st.IsDir() || !access.private(st) {
		if access.GroupID < 0 && err == nil && st.IsDir() && st.Mode().Perm()&0o007 == 0 {
			return nil, errors.New("state directory must be a private real directory; on a volume with a Pod fsGroup, declare that group (k8g-operator --remediation-state-group-id)")
		}
		return nil, errors.New("state directory must be a private real directory")
	}
	root, err := os.OpenRoot(p.StateDirectory)
	if err != nil {
		return nil, err
	}
	fail := func() (*State, error) { _ = root.Close(); return nil, errors.New("state identity rejected") }
	current, err := root.Stat(".")
	if err != nil || !os.SameFile(st, current) {
		return fail()
	}
	meta, err := root.Lstat("identity.json")
	if err != nil || !meta.Mode().IsRegular() || !access.private(meta) {
		return fail()
	}
	f, err := root.Open("identity.json")
	if err != nil {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	_ = f.Close()
	if err != nil || len(raw) > 1024 {
		return fail()
	}
	var identity stateIdentity
	if json.Unmarshal(raw, &identity) != nil || identity.ID != p.StateID {
		return fail()
	}
	return &State{root: root, id: p.StateID, cluster: p.Cluster, access: access}, nil
}
func (s *State) Close() error { return s.root.Close() }

// SetAuditSink ships every later audit record to sink after it is written
// locally. Nil keeps the records local only.
func (s *State) SetAuditSink(sink AuditSink) { s.sink = sink }

func (s *State) write(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return s.writeRaw(name, append(raw, '\n'))
}

func (s *State) writeRaw(name string, raw []byte) error {
	f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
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

// Lock takes a per-target lock file. A lock whose recorded PID is no longer
// running (pidAlive) is a crash leftover and is reclaimed; a lock held by a
// live process is never touched.
func (s *State) Lock(cluster, kind, namespace, name string) (func(), error) {
	lockName := "lock-" + domain.Hash([]string{cluster, kind, namespace, name}) + ".json"
	if err := s.acquireLock(lockName); err != nil {
		return nil, err
	}
	return func() { _ = s.root.Remove(lockName) }, nil
}

func (s *State) acquireLock(lockName string) error {
	if err := s.write(lockName, lockRecord{PID: os.Getpid()}); err != nil {
		if !os.IsExist(err) {
			return errors.New("cannot persist target lock: " + err.Error())
		}
		if !s.staleLock(lockName) {
			return errors.New("target is locked; stale locks require explicit operator investigation")
		}
		// Remove the stale lock and retry once. If a concurrent caller wins
		// the race, O_EXCL fails again and is reported as a live lock.
		_ = s.root.Remove(lockName)
		if err := s.write(lockName, lockRecord{PID: os.Getpid()}); err != nil {
			return errors.New("target is locked; stale locks require explicit operator investigation")
		}
	}
	return nil
}

// staleLock reports whether lockName's holder PID is definitely not
// running. Read or parse failures, and platforms without a liveness check,
// report not stale.
func (s *State) staleLock(lockName string) bool {
	f, err := s.root.Open(lockName)
	if err != nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1024))
	_ = f.Close()
	if err != nil {
		return false
	}
	var rec lockRecord
	if json.Unmarshal(raw, &rec) != nil || rec.PID <= 0 {
		return false
	}
	return !pidAlive(rec.PID)
}

// auditFilePattern matches an audit record file name and captures its
// 12-digit chain sequence number, assigned by Audit under the chain lock.
// The chain is ordered by this number rather than mtime, which is not
// reliable across filesystems or concurrent writers.
var auditFilePattern = regexp.MustCompile(`^audit-(\d{12})-.*\.json$`)

const auditChainLockName = "audit-chain.lock"

// chainLockWait is how long an append or a verification waits for the
// chain lock: the longest a holder keeps it is one append plus one
// shipment to the audit sink (auditShipTimeout), so a waiter outlasts
// a slow sink instead of failing as if the lock were abandoned.
const chainLockWait = auditShipTimeout + 15*time.Second

// lockChainAppend serializes Audit's read-tip, next-sequence and write
// steps across all users of this State directory, including other
// processes. On Unix it is an flock on a lock file that is never removed,
// polled every chainLockPoll until chainLockWait: the kernel drops the
// lock of a process that exits however it exits, so no lock is ever left
// behind, and a wait that times out leaves nothing open. Elsewhere it falls back to an O_EXCL lock file that a
// crash can leave behind, reported for operator investigation rather
// than broken.
func (s *State) lockChainAppend() (func(), error) {
	return s.lockChain(chainLockWait)
}

// chainLockOpenError is a chain lock file that could not be opened or
// created, as opposed to a lock another process holds.
type chainLockOpenError struct{ err error }

func (e *chainLockOpenError) Error() string {
	return "cannot open the audit chain lock: " + e.err.Error()
}
func (e *chainLockOpenError) Unwrap() error { return e.err }

// lockChainForVerify takes the chain lock for a verification. When the lock
// file cannot be created (a read-only copy of the state directory, or a
// directory without write permission), an existing one is locked through
// a read-only descriptor; when there is none, the verification goes on
// without the lock and unlocked says why. Writers never do this: they
// always require the lock.
func (s *State) lockChainForVerify() (release func(), unlocked string, err error) {
	release, err = s.lockChain(chainLockWait)
	var open *chainLockOpenError
	if err == nil || !errors.As(err, &open) {
		return release, "", err
	}
	created := open.err // why the lock file could not be created
	if release, err = s.lockChainReadOnly(chainLockWait); err == nil {
		return release, "", nil
	}
	if errors.As(err, &open) {
		return func() {}, "verified without the chain lock: " + created.Error(), nil
	}
	return nil, "", err
}

// auditFile is one audit record file and the chain sequence number in its
// name.
type auditFile struct {
	seq  int
	name string
}

// auditFiles lists the audit record files in the state directory, sorted
// by chain sequence number.
//
// It lists the whole state directory. Listing is cheap next to the
// execution each record describes (tens of thousands of entries list in
// tens of milliseconds), and the directory is the only source of truth for
// the tip: a cached tip could disagree with it after a crash or a restore.
func (s *State) auditFiles() ([]auditFile, error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var files []auditFile
	for _, e := range entries {
		m := auditFilePattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, convErr := strconv.Atoi(m[1])
		if convErr != nil {
			continue
		}
		files = append(files, auditFile{n, e.Name()})
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].seq < files[j].seq })
	return files, nil
}

// chainTip returns the highest chain sequence number (-1 if none) and the
// SHA-256 of that record's raw bytes, so verification does not depend on
// JSON re-marshaling. Callers appending a record must hold lockChainAppend,
// or concurrent callers could write two records with the same sequence.
func (s *State) chainTip() (seq int, hash string, err error) {
	files, err := s.auditFiles()
	if err != nil {
		return 0, "", err
	}
	return s.tipOf(files)
}

// tipOf is chainTip over a listing from auditFiles.
func (s *State) tipOf(files []auditFile) (seq int, hash string, err error) {
	if len(files) == 0 {
		return -1, "", nil
	}
	last := files[len(files)-1]
	hash, err = s.auditRecordHash(last.name)
	if err != nil {
		return 0, "", err
	}
	return last.seq, hash, nil
}

// auditRecordHash returns the SHA-256 of one audit record's raw bytes.
func (s *State) auditRecordHash(name string) (string, error) {
	raw, err := s.readAuditRecord(name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// recordHashAt returns the SHA-256 of the record with chain sequence seq,
// which must appear exactly once in files.
func (s *State) recordHashAt(files []auditFile, seq int) (string, error) {
	name := ""
	for _, f := range files {
		if f.seq != seq {
			continue
		}
		if name != "" {
			return "", fmt.Errorf("audit record %d, the one the head anchor points to, appears more than once (%q and %q)", seq, name, f.name)
		}
		name = f.name
	}
	if name == "" {
		return "", fmt.Errorf("audit record %d, the one the head anchor points to, is missing", seq)
	}
	return s.auditRecordHash(name)
}

// maxAuditRecordBytes caps how much of one audit record is read. Audit
// writes records of a few KiB; a larger file was not written by it, so it
// is reported instead of being read whole into memory.
const maxAuditRecordBytes = 1 << 20

// readAuditRecord returns the raw bytes of one audit record, or an error
// when it exceeds maxAuditRecordBytes.
func (s *State) readAuditRecord(name string) ([]byte, error) {
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxAuditRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxAuditRecordBytes {
		return nil, fmt.Errorf("audit record %q exceeds %d bytes; Audit never writes records that large, so inspect the state directory", name, maxAuditRecordBytes)
	}
	return raw, nil
}

// lastAuditHash returns the hash from chainTip.
func (s *State) lastAuditHash() (string, error) {
	_, hash, err := s.chainTip()
	return hash, err
}

// auditHeadName is the head anchor file, next to the records in the state
// directory. It does not match auditFilePattern, so it is never read as a
// record.
const auditHeadName = "audit-head.json"
const auditHeadTempName = "audit-head.json.tmp"

// AuditHead anchors the end of the audit hash chain: how many records it
// had and the SHA-256 of the last one, rewritten (temp file and rename,
// 0600) after every append while the chain lock is held. Without it,
// removing the last records leaves a shorter chain that still verifies;
// with it, the removal is reported. It is written by 'lab-remediate init',
// so a missing anchor means tampering, unless the state directory predates
// the anchor; AdoptAuditHead covers that case, explicitly and audited.
//
// The anchor is a local check only: someone who can write every file in
// the state directory can rewrite both the records and the anchor. Only an
// external audit sink, which keeps its own copy of every record, is a
// witness against that.
type AuditHead struct {
	Records   int       `json:"records"`
	LastHash  string    `json:"lastHash"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// errAuditHeadMissing reports a state whose head anchor was deleted.
var errAuditHeadMissing = errors.New(auditHeadName + " is missing: for a state directory older than the anchor, run 'lab-remediate adopt-audit-head'; otherwise it was deleted, possibly with the last records: restore from a backup or check the audit sink")

// readAuditHead reads and validates the head anchor.
func (s *State) readAuditHead() (AuditHead, error) {
	info, err := s.root.Lstat(auditHeadName)
	if os.IsNotExist(err) {
		return AuditHead{}, errAuditHeadMissing
	}
	if err != nil {
		return AuditHead{}, err
	}
	if !info.Mode().IsRegular() || !s.access.private(info) {
		return AuditHead{}, errors.New("the audit head anchor must be a private regular file")
	}
	f, err := s.root.Open(auditHeadName)
	if err != nil {
		return AuditHead{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	_ = f.Close()
	if err != nil || len(raw) > 4096 {
		return AuditHead{}, errors.New("cannot read the audit head anchor")
	}
	var head AuditHead
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(&head) != nil || head.Records < 0 || (head.Records == 0) != (head.LastHash == "") || (head.LastHash != "" && !hexID(head.LastHash, 64)) {
		return AuditHead{}, errors.New("the audit head anchor is corrupt")
	}
	return head, nil
}

// writeAuditHead replaces the head anchor atomically: a private temp file,
// synced, renamed over the old anchor, then the directory synced.
func (s *State) writeAuditHead(head AuditHead) error {
	raw, err := json.Marshal(head)
	if err != nil {
		return err
	}
	if err := s.root.Remove(auditHeadTempName); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := s.writeRaw(auditHeadTempName, append(raw, '\n')); err != nil {
		return err
	}
	if err := s.root.Rename(auditHeadTempName, auditHeadName); err != nil {
		return err
	}
	dir, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// checkAuditHead compares a chain of count records, whose hash at index
// head.Records-1 is anchoredHash, with the head anchor. The chain may be
// one record past the anchor (a crash between writing a record and its
// anchor); shorter, or a different record where the anchor points, means
// records were removed or replaced.
func checkAuditHead(head AuditHead, count int, anchoredHash string) error {
	switch {
	case count < head.Records:
		return fmt.Errorf("the audit log has %d records but its head anchor records %d: the last %d record(s) were removed", count, head.Records, head.Records-count)
	case count > head.Records+1:
		return fmt.Errorf("the audit log has %d records but its head anchor records %d: records were added without going through K8G", count, head.Records)
	case head.Records > 0 && anchoredHash != head.LastHash:
		return fmt.Errorf("audit record %d does not match the head anchor: the end of the log was replaced", head.Records-1)
	}
	return nil
}

// VerifyChain re-derives the audit hash chain from the raw bytes of every
// audit-*.json file: sequence numbers must be contiguous from 0, and each
// PrevHash must equal the SHA-256 of the previous record ("" for the first).
// It then checks the chain against the head anchor (AuditHead), so records
// removed from the end are reported too. It returns the number of records
// verified, or an error locating the break (deleted, reordered, edited or
// corrupt record, or a missing or mismatched anchor).
//
// It is safe on a live State: it holds the chain lock while it lists the
// records and reads the anchor, so both describe the same moment even while
// Audit appends. Records are never changed once written, so they are read
// after the lock is released; records appended meanwhile are not in the
// listing and are left for the next run. It writes nothing but the lock
// file, and on a state directory where that file cannot be created it
// verifies without the lock (see VerifyChainReport).
func (s *State) VerifyChain() (int, error) {
	r, err := s.VerifyChainReport()
	return r.Records, err
}

// ChainVerification is the result of VerifyChainReport.
type ChainVerification struct {
	// Records is the number of records verified.
	Records int
	// Unlocked is set when the chain lock could not be opened (a read-only
	// copy of the state directory): "verified without the chain lock:
	// <reason>". An append during such a run can only make it report a
	// mismatch at the end of the log (run it again), never pass a broken
	// chain.
	Unlocked string
}

// VerifyChainReport is VerifyChain that also says whether it ran without
// the chain lock.
func (s *State) VerifyChainReport() (ChainVerification, error) {
	var r ChainVerification
	release, unlocked, err := s.lockChainForVerify()
	if err != nil {
		return r, fmt.Errorf("cannot read a consistent end of the audit log: %w", err)
	}
	r.Unlocked = unlocked
	files, err := s.auditFiles()
	var head AuditHead
	if err == nil {
		head, err = s.readAuditHead()
	}
	release()
	if err != nil {
		return r, err
	}
	count, _, anchoredHash, err := s.walkChain(files, head.Records-1)
	r.Records = count
	if err != nil {
		return r, err
	}
	return r, checkAuditHead(head, count, anchoredHash)
}

// walkChain checks that files (from auditFiles) form one hash chain from
// sequence 0. It returns how many records it verified, the hash of the
// last one and the hash of the record at index anchor ("" when anchor is
// out of range), or the first break found.
func (s *State) walkChain(files []auditFile, anchor int) (count int, lastHash, anchoredHash string, err error) {
	for i, fl := range files {
		if fl.seq != i {
			return i, "", "", fmt.Errorf("audit hash chain has a gap or duplicate sequence: expected seq %d, found %q with seq %d", i, fl.name, fl.seq)
		}
		raw, err := s.readAuditRecord(fl.name)
		if err != nil {
			return i, "", "", err
		}
		var record Result
		if json.Unmarshal(raw, &record) != nil {
			return i, "", "", fmt.Errorf("audit record %q is not valid JSON", fl.name)
		}
		if record.PrevHash != lastHash {
			return i, "", "", fmt.Errorf("audit hash chain broken at %q: recorded prevHash %q does not match the real hash of the prior record %q", fl.name, record.PrevHash, lastHash)
		}
		sum := sha256.Sum256(raw)
		lastHash = hex.EncodeToString(sum[:])
		if i == anchor {
			anchoredHash = lastHash
		}
	}
	return len(files), lastHash, anchoredHash, nil
}

// AdoptAuditHeadAction is the admin audit action AdoptAuditHead records.
const AdoptAuditHeadAction = "adopt-audit-head"

// AdoptAuditHead writes the head anchor for a state directory created
// before the anchor existed, which every Audit otherwise refuses. Under the
// chain lock it refuses when an anchor is already there, verifies the
// whole chain as VerifyChain would, and writes an anchor naming its
// current end. It then appends an admin record with the requester from ctx,
// so adopting is itself on the record. It returns how many records the
// anchor covers, before that admin record.
//
// It cannot tell an old state directory from one whose anchor was deleted
// together with records from the end: whoever runs it vouches for that,
// after comparing with a backup or the external audit sink.
func (s *State) AdoptAuditHead(ctx context.Context, now time.Time) (int, error) {
	count, err := s.adoptAuditHead()
	if err != nil {
		return 0, err
	}
	if err := s.AuditAdmin(ctx, AdoptAuditHeadAction, fmt.Sprintf("audit head anchor written over %d existing record(s)", count), "", now); err != nil {
		return count, fmt.Errorf("the audit head anchor was written over %d record(s), but the adoption was not recorded: %w", count, err)
	}
	return count, nil
}

func (s *State) adoptAuditHead() (int, error) {
	release, err := s.lockChainAppend()
	if err != nil {
		return 0, err
	}
	defer release()
	if _, err := s.root.Lstat(auditHeadName); err == nil {
		return 0, errors.New("the audit head anchor (" + auditHeadName + ") already exists; nothing to adopt. Run 'lab-remediate verify-audit' to check the log against it")
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	files, err := s.auditFiles()
	if err != nil {
		return 0, err
	}
	count, lastHash, _, err := s.walkChain(files, -1)
	if err != nil {
		return count, fmt.Errorf("the audit log does not verify, so no anchor was written: %w", err)
	}
	if err := s.writeAuditHead(AuditHead{Records: count, LastHash: lastHash, UpdatedAt: time.Now().UTC()}); err != nil {
		return count, err
	}
	return count, nil
}

// recordAutoAttempt writes an append-only marker that an automatic
// sign-and-execute was attempted for the target at now. autoAttemptsSince
// reads these markers, so cooldown and budget survive restarts.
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

// autoAttemptsSince returns how many recordAutoAttempt markers exist for
// the target at or after since, and the most recent one (zero if none).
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
		_ = f.Close()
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

// SuspendRecord is the kill-switch marker written by Suspend. It is
// separate from the audit chain: a suspension can be lifted.
type SuspendRecord struct {
	Identity    string    `json:"identity"`
	Reason      string    `json:"reason"`
	SuspendedAt time.Time `json:"suspendedAt"`
}

func suspendFileName(identity string) string {
	return "suspend-" + domain.Hash([]string{identity}) + ".json"
}

// Suspend blocks identity: execgateway refuses its /execute and
// /auto-execute requests until Resume is called. Suspending again replaces
// the reason and timestamp.
func (s *State) Suspend(identity, reason string, now time.Time) error {
	name := suspendFileName(identity)
	_ = s.root.Remove(name)
	return s.write(name, SuspendRecord{Identity: identity, Reason: reason, SuspendedAt: now.UTC()})
}

// Resume reverses Suspend. Resuming an identity that is not suspended is
// not an error.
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
	_ = f.Close()
	if readErr != nil || len(raw) > 1024 {
		return false, SuspendRecord{}, errors.New("cannot read suspension record")
	}
	var rec SuspendRecord
	if json.Unmarshal(raw, &rec) != nil || rec.SuspendedAt.IsZero() {
		return false, SuspendRecord{}, errors.New("corrupt suspension record")
	}
	return true, rec, nil
}

// RecordIdentityAttempt marks that identity attempted an execution at now.
// Unlike recordAutoAttempt, which is keyed by target, this history is per
// identity, so bursts across many targets can be detected.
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
		_ = f.Close()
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

// ErrAuditNotShipped is wrapped by Audit when the record was written to the
// local hash chain and its anchor but the external audit sink did not
// accept it. The local record exists either way; callers that undo or
// refuse an action because of the error must say so, and may append a
// record that the action did not take effect.
var ErrAuditNotShipped = errors.New("not shipped to the external audit sink")

// Audit appends result to the hash chain under the chain lock, updates the
// head anchor and then ships the record to the audit sink, if one is set.
// It refuses to append when the log no longer matches its anchor.
func (s *State) Audit(result Result, stage string) error {
	release, err := s.lockChainAppend()
	if err != nil {
		return err
	}
	defer release()
	files, err := s.auditFiles()
	if err != nil {
		return errors.New("cannot compute audit hash chain: " + err.Error())
	}
	seq, prevHash, err := s.tipOf(files)
	if err != nil {
		return errors.New("cannot compute audit hash chain: " + err.Error())
	}
	// Refuse to extend a log whose end no longer matches its anchor: a
	// record appended now would hide that records were removed or
	// replaced, and would move the anchor past them.
	head, err := s.readAuditHead()
	if err != nil {
		return err
	}
	tipHash := prevHash
	if seq+1 == head.Records+1 && head.Records > 0 {
		// One record past the anchor (crash window): the anchored record is
		// the one before the tip, so its hash is read from disk and
		// compared, or replacing it and adding one record would pass.
		if tipHash, err = s.recordHashAt(files, head.Records-1); err != nil {
			return errors.New("audit log does not match its head anchor; run 'lab-remediate verify-audit': " + err.Error())
		}
	}
	if err := checkAuditHead(head, seq+1, tipHash); err != nil {
		return errors.New("audit log does not match its head anchor; run 'lab-remediate verify-audit': " + err.Error())
	}
	result.PrevHash = prevHash
	name := fmt.Sprintf("audit-%012d-%s-%s.json", seq+1, result.AttemptID, stage)
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := s.writeRaw(name, raw); err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if err := s.writeAuditHead(AuditHead{Records: seq + 2, LastHash: hex.EncodeToString(sum[:]), UpdatedAt: time.Now().UTC()}); err != nil {
		return fmt.Errorf("audit record %s was written but its head anchor was not updated: %w", name, err)
	}
	if s.sink == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditShipTimeout)
	defer cancel()
	if err := s.sink(ctx, AuditCopy{Cluster: s.cluster, StateID: s.id, Name: name, Sequence: seq + 1, SHA256: hex.EncodeToString(sum[:]), PrevHash: prevHash, Record: string(raw)}); err != nil {
		return fmt.Errorf("audit record %s was written locally but %w: %w", name, ErrAuditNotShipped, err)
	}
	return nil
}
