package consolecfg

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Entry is one audit record. It never holds a secret: key sources are a
// variable's name or a file's path, and AI questions are recorded by
// question and target, never by content.
type Entry struct {
	Time  time.Time `json:"time"`
	Actor string    `json:"actor"`
	// Event is set, unset, reset, import, export, ask, run or
	// clear-history.
	Event   string `json:"event"`
	Setting string `json:"setting,omitempty"`
	Old     string `json:"old,omitempty"`
	New     string `json:"new,omitempty"`
	// Question, Target, Model, Status and DataLeftMachine describe an AI
	// question.
	Question        string `json:"question,omitempty"`
	Target          string `json:"target,omitempty"`
	Model           string `json:"model,omitempty"`
	Status          string `json:"status,omitempty"`
	DataLeftMachine *bool  `json:"dataLeftMachine,omitempty"`
	// Command and ExitCode describe a k8g command the console ran (its
	// arguments, never its output).
	Command  string `json:"command,omitempty"`
	ExitCode *int   `json:"exitCode,omitempty"`
	// Files describe a backup: kinds, paths and checksums.
	Files []FileRecord `json:"files,omitempty"`
	// File and Changes describe an edit of an SLO and SLA declarations
	// file (--sre-file): its path and the fields that changed.
	File    string   `json:"file,omitempty"`
	Changes []string `json:"changes,omitempty"`
	// Via is where the change was made: console or cli.
	Via string `json:"via,omitempty"`
}

// FileRecord is one file of a backup, for the audit.
type FileRecord struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// testAfterCheck runs between Append's checks and its open, for the
// test that swaps a link in there.
var testAfterCheck func(path string)

// Append adds e to the append-only audit log at path (mode 0600). A link
// at path is refused, so the log cannot be redirected, and so is a log
// others could rewrite: one group or others can write, or one another
// account owns, like the settings file.
func Append(path string, e Entry) error {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	e.Old, e.New, e.Target, e.Command, e.File = evidence.Safe(e.Old), evidence.Safe(e.New), evidence.Safe(e.Target), evidence.SafeText(e.Command, 4096), evidence.Safe(e.File)
	for i, c := range e.Changes {
		e.Changes[i] = evidence.Safe(c)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil {
		if err := trustedLog(st); err != nil {
			return err
		}
	}
	if testAfterCheck != nil {
		testAfterCheck(path)
	}
	// O_NOFOLLOW: a link put in place between the check above and this
	// open is refused, not followed.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|noFollow, 0o600)
	if err != nil {
		return err
	}
	// The file opened may not be the one checked: check it again.
	st, err := f.Stat()
	if err == nil {
		err = trustedLog(st)
	}
	if err != nil {
		_ = f.Close()
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		_ = f.Close()
		return err
	}
	_, err = f.Write(append(raw, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// trustedLog refuses an audit log that is not a regular file, that group
// or others can write, or that another account owns.
func trustedLog(st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return errors.New("the console audit log must be a regular file, not a link")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return errors.New("the console audit log is writable by group or others; run chmod 600 on it")
	}
	return ownedByUser(st, "the console audit log")
}
