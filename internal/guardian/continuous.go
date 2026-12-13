package guardian

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// This file implements CONTINUOUS ingestion of the same audit log file
// audit.go already reads once, statically: a durable, resumable byte
// offset (Checkpoint) so a restarted process picks up exactly where it
// left off instead of either re-processing the whole file (duplicate
// signals) or silently skipping whatever arrived while it was down.
//
// Dedup falls directly out of this design rather than needing its own
// separate tracked-ID set: Tick only ever reads bytes strictly after the
// last Checkpoint's own Offset, so the exact same audit event is never
// decoded, let alone turned into a Signal, more than once (ParseAuditLog
// itself still additionally dedups within one Tick's own batch via its
// "seen" signal-ID map, same as it always has).

// Checkpoint is one audit log file's own durable read position.
type Checkpoint struct {
	// Offset is the exact byte position up to which every COMPLETE,
	// newline-terminated audit log line has already been read and
	// turned into signals. A trailing, not-yet-newline-terminated
	// partial line is never counted toward Offset, so it is naturally
	// re-read complete on the next Tick rather than lost or duplicated.
	Offset int64 `json:"offset"`
	// Dev and Ino identify the actual file this Offset belongs to (see
	// fileIdentity), so Tick can tell a rename/copytruncate replacement
	// apart from the original file it started reading even when the
	// replacement happens to already be >= Offset in size -- the one
	// case the size-only heuristic alone cannot catch. Zero/zero means
	// "unknown" (a checkpoint persisted before this field existed, or a
	// platform fileIdentity has no implementation for): Tick then falls
	// back to the size-only heuristic for that one Tick and starts
	// recording real identity from then on.
	Dev uint64 `json:"dev,omitempty"`
	Ino uint64 `json:"ino,omitempty"`
}

// LoadCheckpoint is tolerant of a missing file (a fresh install's first
// ever Tick): that reports a zero Checkpoint (start from the beginning
// of the log), not an error. Any other read/decode failure IS an error
// -- a corrupt checkpoint must never be silently treated as "start over"
// (that would re-notify every historical signal in the log as if new).
func LoadCheckpoint(path string) (Checkpoint, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Checkpoint{}, nil
	}
	if err != nil {
		return Checkpoint{}, err
	}
	var c Checkpoint
	if json.Unmarshal(raw, &c) != nil || c.Offset < 0 {
		return Checkpoint{}, errors.New("corrupt guardian audit checkpoint")
	}
	return c, nil
}

// SaveCheckpoint writes atomically (temp file in the same directory,
// then rename) so a crash mid-write never leaves a half-written,
// corrupt checkpoint behind -- the previous checkpoint (or none) is
// always what a concurrent/subsequent LoadCheckpoint sees until the
// rename itself completes.
func SaveCheckpoint(path string, c Checkpoint) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err = f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// lastNewline returns the index just past the last '\n' in raw, or 0 if
// raw contains no complete line at all yet.
func lastNewline(raw []byte) int {
	i := bytes.LastIndexByte(raw, '\n')
	return i + 1
}

// tickFile is the shared rotation/offset/partial-line mechanics behind
// Tick, TickFalco and TickTetragon: it reads whatever COMPLETE new lines
// exist in the file at path since checkpoint, bounded to maxBytes, and
// hands those bytes to detect to turn into Signals plus the Checkpoint to
// persist next.
//
// Rotation is detected two ways: if the file at path is now SMALLER than
// checkpoint.Offset (truncated or replaced by a shorter file), or if its
// (device, inode) identity no longer matches the checkpoint's recorded
// one (renamed away and replaced -- "rename", "copytruncate", or a fresh
// file -- even when the replacement happens to already be >= Offset in
// size, the one case size alone cannot catch). Either way this Tick
// starts over from byte 0 of whatever is at path now instead of either
// erroring out or trying to seek past the end of a shorter file.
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
	// Only COMPLETE lines ever advance the checkpoint -- a trailing
	// partial line (the log is still being appended to, or this Tick's
	// own byte budget cut a line in half) is left unread so the NEXT
	// Tick re-reads it whole from the same starting offset.
	completeThrough := lastNewline(raw)
	if completeThrough == 0 && !truncatedRead {
		// No complete line at all yet in the new bytes -- nothing to do
		// this Tick, checkpoint unchanged.
		return nil, checkpoint, nil
	}
	if truncatedRead && completeThrough == 0 {
		// The byte budget was hit before even one newline appeared (an
		// implausibly long single line) -- advance past it anyway to
		// avoid getting permanently stuck re-reading the same
		// over-budget line forever.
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

// Tick reads whatever COMPLETE new lines exist in the audit log at path
// since checkpoint, bounded the same way ParseAuditLog's own one-shot
// read already is (MaxAuditBytes per Tick, MaxAuditEvents), and returns
// the Signals those lines produce plus the Checkpoint to persist next.
// See tickFile for the shared rotation/offset/partial-line mechanics.
func Tick(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxAuditBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseAuditLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromAudit(events), nil
	})
}

// TickFalco is Tick's Falco-log counterpart: see tickFile for the shared
// rotation/offset/partial-line mechanics, and falco.go for ParseFalcoLog/
// DetectFromFalco.
func TickFalco(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxFalcoBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseFalcoLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromFalco(events), nil
	})
}

// TickTetragon is Tick's Tetragon-export counterpart: see tickFile for the
// shared rotation/offset/partial-line mechanics, and tetragon.go for
// ParseTetragonLog/DetectFromTetragon.
func TickTetragon(path string, checkpoint Checkpoint) ([]Signal, Checkpoint, error) {
	return tickFile(path, checkpoint, MaxTetragonBytes, func(raw []byte) ([]Signal, error) {
		events, _, err := ParseTetragonLog(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		return DetectFromTetragon(events), nil
	})
}

// CheckpointPathFor derives a default checkpoint file path alongside the
// audit log itself when an operator does not supply one explicitly --
// keeps the common case ("just point me at the log") to one flag.
func CheckpointPathFor(auditLogPath string) string {
	return filepath.Join(filepath.Dir(auditLogPath), "."+filepath.Base(auditLogPath)+".k8g-checkpoint")
}
