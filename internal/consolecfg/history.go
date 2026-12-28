package consolecfg

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// The action log is what the console did for its user: each collection,
// investigation, command, AI question and AI test, when, for how long and
// how it ended. It is the user's own record, to read and to clear; the
// audit log (console-audit.log) is the record of changes and is never
// cleared from the console.
const (
	// HistoryMax is how many actions the log keeps: the newest.
	HistoryMax = 500
	// historyCompactAt is the size at which an append rewrites the file
	// with the newest HistoryMax actions, so it never grows without bound.
	historyCompactAt = 256 << 10
	// historyReadMax bounds what a read takes from the file's end.
	historyReadMax = 2 << 20
	// historyTextMax bounds an action's text fields.
	historyTextMax = 300
)

// Action kinds and statuses.
var (
	actionKinds    = map[string]bool{"scan": true, "investigate": true, "run": true, "ask": true, "test": true}
	actionStatuses = map[string]bool{"ok": true, "failed": true, "cancelled": true, "refused": true, "timeout": true}
)

// Action is one entry of the action log. It never holds a secret or what
// a command printed: What is the command or target, Detail a short
// outcome ("8 findings, 5 incidents", "exit 3", an error's first line).
type Action struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	What   string    `json:"what"`
	Status string    `json:"status"`
	TookMS int64     `json:"tookMs"`
	Detail string    `json:"detail,omitempty"`
}

// Took is the action's duration.
func (a Action) Took() time.Duration { return time.Duration(a.TookMS) * time.Millisecond }

// HistoryPath is the action log next to the settings file at path.
func HistoryPath(path string) string {
	return filepath.Join(filepath.Dir(path), "console-history.jsonl")
}

// clean makes an action safe to keep, or says why it cannot be kept.
func (a Action) clean() (Action, error) {
	if !actionKinds[a.Kind] {
		return a, errors.New("unknown action kind")
	}
	if !actionStatuses[a.Status] {
		return a, errors.New("unknown action status")
	}
	if a.Time.IsZero() {
		a.Time = time.Now()
	}
	a.Time = a.Time.UTC().Truncate(time.Second)
	a.TookMS = max(0, a.TookMS)
	a.What = evidence.SafeText(oneLine(a.What), historyTextMax)
	a.Detail = evidence.SafeText(oneLine(a.Detail), historyTextMax)
	return a, nil
}

// oneLine keeps the first line of s.
func oneLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}

// RecordAction appends a to the action log at path (mode 0600), and
// rewrites the log with its newest HistoryMax actions once it is large.
// A link at path, a log others could write and one another account owns
// are refused, as for the audit log.
func RecordAction(path string, a Action) error {
	a, err := a.clean()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := openHistory(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE)
	if err != nil {
		return err
	}
	// One write of a short line: appends of two consoles do not mix.
	_, err = f.Write(append(raw, '\n'))
	st, serr := f.Stat()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if serr == nil && st.Size() > historyCompactAt {
		return compactHistory(path)
	}
	return nil
}

// openHistory opens the log without following a link and refuses one that
// is not the user's own private regular file.
func openHistory(path string, flag int) (*os.File, error) {
	if st, err := os.Lstat(path); err == nil {
		if err := trustedHistory(st); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, flag|noFollow, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil {
		err = trustedHistory(st)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// trustedHistory refuses a log that is not a regular file, that group or
// others can write, or that another account owns.
func trustedHistory(st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return errors.New("the console action log must be a regular file, not a link")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return errors.New("the console action log is writable by group or others; run chmod 600 on it")
	}
	return ownedByUser(st, "the console action log")
}

// compactHistory rewrites the log with its newest HistoryMax actions.
func compactHistory(path string) error {
	acts, _, err := ReadActions(path)
	if err != nil {
		return err
	}
	return writeActions(path, acts)
}

// writeActions replaces the log with acts, atomically.
func writeActions(path string, acts []Action) error {
	var b bytes.Buffer
	for _, a := range acts {
		raw, err := json.Marshal(a)
		if err != nil {
			return err
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return WriteAtomic(path, b.Bytes())
}

// ReadActions returns the newest HistoryMax actions of the log at path,
// oldest first, and how many lines were skipped as unreadable: a damaged
// or hand-edited line costs that line, never the log. A missing log has
// no actions.
func ReadActions(path string) ([]Action, int, error) {
	f, err := openHistory(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	// Only the end of an oversize log is read; its first line there may
	// be cut and is dropped.
	partial := false
	if st.Size() > historyReadMax {
		if _, err := f.Seek(st.Size()-historyReadMax, io.SeekStart); err != nil {
			return nil, 0, err
		}
		partial = true
	}
	sc := bufio.NewScanner(io.LimitReader(f, historyReadMax))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	var acts []Action
	skipped := 0
	for sc.Scan() {
		if partial {
			partial = false
			continue
		}
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var a Action
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&a); err != nil {
			skipped++
			continue
		}
		if a, err = a.clean(); err != nil {
			skipped++
			continue
		}
		acts = append(acts, a)
	}
	if err := sc.Err(); err != nil {
		// A line past the scanner's limit ends the read; what was read
		// stands.
		skipped++
	}
	if len(acts) > HistoryMax {
		acts = acts[len(acts)-HistoryMax:]
	}
	return acts, skipped, nil
}

// ClearActions empties the action log at path. A missing log is already
// empty.
func ClearActions(path string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	f, err := openHistory(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	_ = f.Close()
	return WriteAtomic(path, nil)
}

// Level is an action's log level: INFO when it went through, WARN when
// it was refused or cancelled, ERROR when it failed or timed out.
func (a Action) Level() string {
	switch a.Status {
	case "failed", "timeout":
		return "ERROR"
	case "refused", "cancelled":
		return "WARN"
	}
	return "INFO"
}

// LogField is one key=value of an action's log line.
type LogField struct{ Key, Value string }

// LogFields are an action's log line after its time and level, in
// key=value form: what ran, on what, its status, how long it took and
// what came of it. A value with a space or a quote is quoted.
func (a Action) LogFields() []LogField {
	f := []LogField{{"action", a.Kind}, {"target", logValue(a.What)}, {"status", a.Status}, {"took", logTook(a.Took())}}
	if a.Detail != "" {
		f = append(f, LogField{"result", logValue(a.Detail)})
	}
	return f
}

// LogTime is an action's time as a log line opens with it, in loc.
func (a Action) LogTime(loc *time.Location) string {
	return a.Time.In(loc).Format("2006-01-02 15:04:05 MST")
}

func logValue(v string) string {
	if v == "" || strings.ContainsAny(v, " \"=") {
		return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
	}
	return v
}

func logTook(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}
