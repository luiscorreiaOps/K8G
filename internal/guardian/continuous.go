package guardian

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Continuous ingestion of audit, Falco and Tetragon logs. A durable byte
// offset (Checkpoint) lets a restarted process resume where it stopped,
// without re-reporting old events or skipping new ones. Because each Tick
// reads only past the offset, no event is decoded twice; the Detect
// functions also dedup signal IDs within one batch.

// Checkpoint is one audit log file's own durable read position.
type Checkpoint struct {
	// Offset is the byte position up to which complete, newline-terminated
	// lines have been processed. A trailing partial line is not counted,
	// so the next Tick re-reads it whole.
	Offset int64 `json:"offset"`
	// Dev and Ino identify the file Offset belongs to (see fileIdentity),
	// detecting a replaced file even when it is already >= Offset in size.
	// Zero means unknown (older checkpoint or unsupported platform); that
	// Tick falls back to the size check and records identity from then on.
	Dev uint64 `json:"dev,omitempty"`
	Ino uint64 `json:"ino,omitempty"`
}

// ErrUntrustedCheckpoint marks a checkpoint file that exists but that
// someone other than this user (or root) could have written: a symlink, a
// non-regular file, a file owned by another user, or a group- or
// other-writable file. Trusting its offset would let that writer hide
// events by advancing it past them, so callers should warn and start over
// from the beginning of the log; the next SaveCheckpoint replaces it.
var ErrUntrustedCheckpoint = errors.New("untrusted guardian checkpoint")

// ErrNoStateDir marks a default checkpoint location that cannot be used
// (no home or cache directory, or one that cannot be created, such as on a
// read-only root filesystem). It is a configuration problem: set
// K8G_STATE_DIR to a writable private directory or pass an explicit
// checkpoint file.
var ErrNoStateDir = errors.New("no usable K8G state directory for the default guardian checkpoint; set K8G_STATE_DIR to a writable private directory or pass an explicit checkpoint file")

// ErrUnsafeCheckpointDir marks a checkpoint directory that another user
// could write to without sticky-bit protection, or that another non-root
// user owns: they could swap the checkpoint at any time, so it is refused
// outright instead of being ignored once.
var ErrUnsafeCheckpointDir = errors.New("unsafe guardian checkpoint directory")

// maxCheckpointBytes bounds how much of a checkpoint file is read; a real
// one is well under 100 bytes.
const maxCheckpointBytes = 4096

// LoadCheckpoint returns a zero Checkpoint for a missing file. A corrupt
// checkpoint is an error rather than "start over", which would re-report
// every historical signal.
//
// The checkpoint's directory must pass CheckCheckpointDir (otherwise the
// error wraps ErrUnsafeCheckpointDir), and the file itself must be a
// regular file, not a symlink, owned by this user or root and not group-
// or other-writable (otherwise the error wraps ErrUntrustedCheckpoint and
// the returned Checkpoint is the zero value, a safe position to restart
// from). The file is opened without following symlinks and its identity
// is checked on the opened descriptor, so it cannot be swapped between
// the check and the read.
func LoadCheckpoint(path string) (Checkpoint, error) {
	if err := CheckCheckpointDir(filepath.Dir(path)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Checkpoint{}, nil
		}
		return Checkpoint{}, err
	}
	linfo, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Checkpoint{}, nil
	}
	if err != nil {
		return Checkpoint{}, err
	}
	if err := checkTrustedCheckpoint(linfo); err != nil {
		return Checkpoint{}, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|openNoFollowFlags, 0)
	if err != nil {
		if isSymlinkOpenError(err) {
			return Checkpoint{}, fmt.Errorf("%w: %s became a symlink", ErrUntrustedCheckpoint, path)
		}
		return Checkpoint{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Checkpoint{}, err
	}
	if !os.SameFile(linfo, info) {
		return Checkpoint{}, fmt.Errorf("%w: %s was replaced while being opened", ErrUntrustedCheckpoint, path)
	}
	if err := checkTrustedCheckpoint(info); err != nil {
		return Checkpoint{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return Checkpoint{}, err
	}
	var c Checkpoint
	if len(raw) > maxCheckpointBytes || json.Unmarshal(raw, &c) != nil || c.Offset < 0 {
		return Checkpoint{}, errors.New("corrupt guardian audit checkpoint")
	}
	return c, nil
}

// checkTrustedCheckpoint applies LoadCheckpoint's file rules to info.
func checkTrustedCheckpoint(info fs.FileInfo) error {
	return checkTrustedCheckpointWith(info, fileOwner)
}

// checkTrustedCheckpointWith is checkTrustedCheckpoint with the owner
// lookup injected. Where owner reports !ok (non-unix platforms, whose
// permission bits do not describe who may write: Windows reports every
// file as 0666), only the symlink and regular-file rules apply; access
// there is governed by ACLs this check does not read.
func checkTrustedCheckpointWith(info fs.FileInfo, owner func(fs.FileInfo) (uint32, bool)) error {
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink", ErrUntrustedCheckpoint, info.Name())
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUntrustedCheckpoint, info.Name())
	}
	uid, ok := owner(info)
	if !ok {
		return nil
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is group- or other-writable (mode %v)", ErrUntrustedCheckpoint, info.Name(), info.Mode().Perm())
	}
	if !trustedOwner(uid) {
		return fmt.Errorf("%w: %s is owned by uid %d, not this user or root", ErrUntrustedCheckpoint, info.Name(), uid)
	}
	return nil
}

// trustedOwner reports whether uid is root or this process's effective
// user.
func trustedOwner(uid uint32) bool {
	euid := os.Geteuid()
	return uid == 0 || (euid >= 0 && uint64(uid) == uint64(euid))
}

// CheckCheckpointDir refuses a checkpoint directory that is not a
// directory, that another non-root user owns, or that is group- or
// other-writable without the sticky bit: anyone who can rename entries in
// it could replace the checkpoint after it was checked. A sticky shared
// directory such as /tmp is accepted, because others can neither rename
// nor remove this user's files there. The returned error wraps
// ErrUnsafeCheckpointDir, or is the os.Stat error. On non-unix platforms
// only the is-a-directory rule applies (see checkTrustedCheckpointWith).
func CheckCheckpointDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	return checkCheckpointDirWith(dir, info, fileOwner)
}

// checkCheckpointDirWith is CheckCheckpointDir's rule set with the owner
// lookup injected.
func checkCheckpointDirWith(dir string, info fs.FileInfo, owner func(fs.FileInfo) (uint32, bool)) error {
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeCheckpointDir, dir)
	}
	uid, ok := owner(info)
	if !ok {
		return nil
	}
	if info.Mode().Perm()&0o022 != 0 && info.Mode()&fs.ModeSticky == 0 {
		return fmt.Errorf("%w: %s is group- or other-writable without the sticky bit (mode %v); pick a private directory for the checkpoint", ErrUnsafeCheckpointDir, dir, info.Mode().Perm())
	}
	if !trustedOwner(uid) {
		return fmt.Errorf("%w: %s is owned by uid %d, not this user or root", ErrUnsafeCheckpointDir, dir, uid)
	}
	return nil
}

// SaveCheckpoint writes c to a new, randomly named temp file in path's
// directory, syncs it and renames it over path, so a crash never leaves a
// half-written checkpoint. The temp file is created exclusively (it never
// opens an existing file or follows a planted symlink), and rename
// replaces a symlink at path instead of writing through it.
func SaveCheckpoint(path string, c Checkpoint) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

// syncDir makes a completed rename durable where the platform supports
// fsync on a directory; failures are ignored because the checkpoint file
// itself is already complete.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// lastNewline returns the index just past the last '\n' in raw, or 0 if
// raw contains no complete line at all yet.
func lastNewline(raw []byte) int {
	i := bytes.LastIndexByte(raw, '\n')
	return i + 1
}

// tickFile implements Tick, TickFalco and TickTetragon: it reads the
// complete new lines since checkpoint, at most maxBytes, passes them to
// detect and returns the signals and the next Checkpoint.
//
// The file counts as rotated when it is smaller than checkpoint.Offset or
// its (device, inode) differs from the checkpoint's; reading then
// restarts at byte 0.
func tickFile(path string, checkpoint Checkpoint, maxBytes int64, detect func([]byte) ([]Signal, error)) ([]Signal, Checkpoint, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, checkpoint, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, checkpoint, err
	}
	dev, ino, idOK := fileIdentity(info)
	identityKnown := checkpoint.Dev != 0 || checkpoint.Ino != 0
	rotated := info.Size() < checkpoint.Offset
	if idOK && identityKnown && (dev != checkpoint.Dev || ino != checkpoint.Ino) {
		rotated = true
	}
	offset := checkpoint.Offset
	if rotated {
		offset = 0 // rotated/truncated: start over from the new file's beginning
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, checkpoint, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, checkpoint, err
	}
	truncatedRead := false
	if int64(len(raw)) > maxBytes {
		raw = raw[:maxBytes]
		truncatedRead = true
	}
	// Only complete lines advance the checkpoint; a trailing partial line
	// is re-read whole next Tick.
	completeThrough := lastNewline(raw)
	if completeThrough == 0 && !truncatedRead {
		return nil, checkpoint, nil
	}
	if truncatedRead && completeThrough == 0 {
		// A single line longer than the budget: skip past it rather than
		// re-reading it forever.
		completeThrough = len(raw)
	}
	signals, err := detect(raw[:completeThrough])
	if err != nil {
		return nil, checkpoint, err
	}
	next := Checkpoint{Offset: offset + int64(completeThrough)}
	if idOK {
		next.Dev, next.Ino = dev, ino
	} else {
		next.Dev, next.Ino = checkpoint.Dev, checkpoint.Ino
	}
	return signals, next, nil
}

// Tick processes new complete audit log lines since checkpoint (bounded by
// MaxAuditBytes and MaxAuditEvents) and returns their signals and the next
// Checkpoint.
func Tick(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxAuditBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseAuditLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromAudit(events), nil
	})
}

// TickFalco is Tick for Falco JSON output.
func TickFalco(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxFalcoBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseFalcoLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromFalco(events), nil
	})
}

// TickTetragon is Tick for Tetragon JSON export.
func TickTetragon(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxTetragonBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseTetragonLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromTetragon(events), nil
	})
}

// StateDir returns K8G's private state directory: K8G_STATE_DIR when set,
// otherwise "k8g" under the user's cache directory. It is not created.
func StateDir() (string, error) {
	if dir := os.Getenv("K8G_STATE_DIR"); dir != "" {
		return dir, nil
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoStateDir, err)
	}
	return filepath.Join(cache, "k8g"), nil
}

// DefaultCheckpointPath returns the default checkpoint path for a log:
// "guardian-checkpoints/<hash>.checkpoint" under StateDir, where <hash>
// is derived from the log's absolute path, so two logs never share a
// checkpoint and nobody who can write next to the log can plant or
// redirect one. The directory is created 0700 and must pass
// CheckCheckpointDir.
func DefaultCheckpointPath(logPath string) (string, error) {
	abs, err := filepath.Abs(logPath)
	if err != nil {
		return "", err
	}
	base, err := StateDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "guardian-checkpoints")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoStateDir, err)
	}
	if err := CheckCheckpointDir(dir); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(dir, hex.EncodeToString(sum[:16])+".checkpoint"), nil
}

// LegacyCheckpointPathFor returns where releases before DefaultCheckpointPath
// kept the checkpoint: a hidden file next to the log. It is only read, to
// resume an existing watch after an upgrade, and only if LoadCheckpoint
// trusts it; it is never written again.
func LegacyCheckpointPathFor(auditLogPath string) string {
	return filepath.Join(filepath.Dir(auditLogPath), "."+filepath.Base(auditLogPath)+".k8g-checkpoint")
}
