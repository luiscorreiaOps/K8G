package guardian

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

// LoadCheckpoint returns a zero Checkpoint for a missing file. A corrupt
// checkpoint is an error rather than "start over", which would re-report
// every historical signal.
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

// SaveCheckpoint writes a temp file in the same directory and renames it,
// so a crash never leaves a half-written checkpoint.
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
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(tmp)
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

// CheckpointPathFor returns the default checkpoint path, a hidden file
// next to the log.
func CheckpointPathFor(auditLogPath string) string {
	return filepath.Join(filepath.Dir(auditLogPath), "."+filepath.Base(auditLogPath)+".k8g-checkpoint")
}
