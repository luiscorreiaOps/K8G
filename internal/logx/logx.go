// Package logx is K8G's operational log: leveled (debug, info, warn, error),
// one event per line, readable by people in its pretty format and by log
// pipelines (Loki, Elasticsearch, CloudWatch) in its JSON format.
//
// Pretty lines look like:
//
//	2026-12-21T10:00:05.456Z  INFO   [mcp-http]       :: listening on 127.0.0.1:8110
//	2026-12-21T10:00:09.002Z  WARN   [mcp-http]       !! request rate limit reached
//
// Long-running commands open with a "===" banner listing their effective
// configuration and close with a "===" line carrying their uptime, so the
// start and end of every run stand out when scrolling a log.
//
// Limits that refuse work and timeouts that cut it short are reported with
// WarnEvery, at most once per interval per condition with a count of what was
// suppressed, so a flood that keeps hitting a limit cannot flood the log too.
//
// A nil *Logger discards everything, so components call it unconditionally.
package logx

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// Level orders log events by importance.
type Level int

// The zero Level is Info, so a zero Options logs at info.
const (
	Debug Level = iota - 1
	Info
	Warn
	Error
)

func (l Level) String() string {
	switch l {
	case Debug:
		return "debug"
	case Info:
		return "info"
	case Warn:
		return "warn"
	default:
		return "error"
	}
}

// ParseLevel accepts debug, info, warn (or warning) and error.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return Debug, nil
	case "", "info":
		return Info, nil
	case "warn", "warning":
		return Warn, nil
	case "error":
		return Error, nil
	}
	return Info, fmt.Errorf("unknown log level %q (use debug, info, warn or error)", s)
}

// Format selects how events are written.
type Format int

const (
	Pretty Format = iota
	JSON
)

// ParseFormat accepts pretty (or text) and json.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "pretty", "text":
		return Pretty, nil
	case "json":
		return JSON, nil
	}
	return Pretty, fmt.Errorf("unknown log format %q (use pretty or json)", s)
}

// DefaultInterval is the minimum time between two WarnEvery lines for one
// condition.
const DefaultInterval = time.Minute

const width = 72

type core struct {
	mu       sync.Mutex
	out      io.Writer
	level    Level
	format   Format
	color    bool
	interval time.Duration
	now      func() time.Time

	last       map[string]time.Time
	suppressed map[string]int
}

// Logger writes events for one component. Loggers derived with Named share
// their writer, level, format and WarnEvery bookkeeping.
type Logger struct {
	core      *core
	component string
}

// Options configures New.
type Options struct {
	Level  Level
	Format Format
	// Color adds ANSI colors to the pretty format's level column.
	Color bool
	// Interval is WarnEvery's per-condition interval; <= 0 uses DefaultInterval.
	Interval time.Duration
}

// New returns a Logger writing to out, or nil (discard) when out is nil.
func New(out io.Writer, o Options) *Logger {
	if out == nil {
		return nil
	}
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	return &Logger{core: &core{out: out, level: o.Level, format: o.Format, color: o.Color && o.Format == Pretty,
		interval: o.Interval, now: time.Now, last: map[string]time.Time{}, suppressed: map[string]int{}}, component: "k8g"}
}

// ColorFor reports whether f is an interactive terminal that should get
// colors: a character device, with NO_COLOR unset and TERM not "dumb".
func ColorFor(f *os.File) bool {
	if f == nil || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// Named returns a Logger for component, sharing l's configuration.
func (l *Logger) Named(component string) *Logger {
	if l == nil {
		return nil
	}
	return &Logger{core: l.core, component: component}
}

// SetOutput sends the events of l, and of every logger sharing its
// configuration, to w from now on and returns the previous writer, so a
// caller can route them through a terminal progress line and restore them
// afterwards. A nil logger returns nil.
func (l *Logger) SetOutput(w io.Writer) io.Writer {
	if l == nil {
		return nil
	}
	l.core.mu.Lock()
	defer l.core.mu.Unlock()
	prev := l.core.out
	l.core.out = w
	return prev
}

// Enabled reports whether events at level are written.
func (l *Logger) Enabled(level Level) bool {
	return l != nil && level >= l.core.level
}

func (l *Logger) Debugf(format string, args ...any) { l.log(Debug, format, args...) }
func (l *Logger) Infof(format string, args ...any)  { l.log(Info, format, args...) }
func (l *Logger) Warnf(format string, args ...any)  { l.log(Warn, format, args...) }
func (l *Logger) Errorf(format string, args ...any) { l.log(Error, format, args...) }

// WarnEvery logs a warning unless the same condition of this component was
// logged less than one interval ago; the next line that does get through
// says how many were suppressed. condition must be a fixed string (it keys
// the bookkeeping), never request data.
func (l *Logger) WarnEvery(condition, format string, args ...any) {
	l.every(Warn, condition, format, args...)
}

// InfoEvery is WarnEvery at info level, for a notable but expected
// condition (context trimmed to a budget) that can repeat on every request
// of a long-running process. It shares WarnEvery's bookkeeping, so use
// conditions distinct from WarnEvery's.
func (l *Logger) InfoEvery(condition, format string, args ...any) {
	l.every(Info, condition, format, args...)
}

func (l *Logger) every(level Level, condition, format string, args ...any) {
	if !l.Enabled(level) {
		return
	}
	c := l.core
	key := l.component + "\x00" + condition
	c.mu.Lock()
	now := c.now()
	if last, ok := c.last[key]; ok && now.Sub(last) < c.interval {
		c.suppressed[key]++
		c.mu.Unlock()
		return
	}
	suppressed := c.suppressed[key]
	c.last[key] = now
	delete(c.suppressed, key)
	c.mu.Unlock()
	msg := fmt.Sprintf(format, args...)
	if suppressed > 0 {
		msg += fmt.Sprintf(" (%d more in the last %s)", suppressed, c.interval)
	}
	l.write(level, msg, nil)
}

func (l *Logger) log(level Level, format string, args ...any) {
	if !l.Enabled(level) {
		return
	}
	l.write(level, fmt.Sprintf(format, args...), nil)
}

// Log writes one event with structured fields: separate keys in JSON,
// "key=value" pairs after the message in the pretty format.
func (l *Logger) Log(level Level, msg string, fields ...Field) {
	if !l.Enabled(level) {
		return
	}
	if l.core.format == JSON {
		l.write(level, msg, fields)
		return
	}
	var b strings.Builder
	b.WriteString(msg)
	for _, f := range fields {
		value := fmt.Sprint(f.Value)
		if strings.ContainsAny(value, " \t\"") {
			value = strconv.Quote(value)
		}
		fmt.Fprintf(&b, "  %s=%s", f.Key, value)
	}
	l.write(level, b.String(), nil)
}

// Field is one key/value pair for Log or Banner.
type Field struct {
	Key   string
	Value any
}

// F builds a Field.
func F(key string, value any) Field { return Field{Key: key, Value: value} }

// Banner opens a run: in the pretty format a "===" block with title and one
// aligned line per field; in JSON one info event carrying the fields.
func (l *Logger) Banner(title string, fields ...Field) {
	if !l.Enabled(Info) {
		return
	}
	if l.core.format == JSON {
		l.write(Info, title, fields)
		return
	}
	keyWidth := 0
	for _, f := range fields {
		keyWidth = max(keyWidth, len(f.Key))
	}
	var b strings.Builder
	b.WriteString(rule('=', " "+oneLine(title)+" "))
	for _, f := range fields {
		fmt.Fprintf(&b, "  %-*s  %s\n", keyWidth, oneLine(f.Key), oneLine(fmt.Sprint(f.Value)))
	}
	b.WriteString(strings.Repeat("=", width) + "\n")
	l.raw(Info, b.String())
}

// Section writes a "---" separator line with a message (an info event in
// JSON), marking a phase change such as a shutdown starting.
func (l *Logger) Section(format string, args ...any) {
	if !l.Enabled(Info) {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if l.core.format == JSON {
		l.write(Info, msg, nil)
		return
	}
	l.raw(Info, rule('-', " "+l.core.now().UTC().Format(time.RFC3339)+"  "+oneLine(msg)+" "))
}

// Closing writes a "===" line ending a run (an info event in JSON).
func (l *Logger) Closing(format string, args ...any) {
	if !l.Enabled(Info) {
		return
	}
	msg := fmt.Sprintf(format, args...)
	if l.core.format == JSON {
		l.write(Info, msg, nil)
		return
	}
	l.raw(Info, rule('=', " "+oneLine(msg)+" "))
}

func rule(ch byte, text string) string {
	pad := width - len(text)
	if pad < 6 {
		pad = 6
	}
	left := 3
	return strings.Repeat(string(ch), left) + text + strings.Repeat(string(ch), pad-left) + "\n"
}

var levelTags = map[Level]string{Debug: "DEBUG", Info: "INFO ", Warn: "WARN ", Error: "ERROR"}
var levelMarks = map[Level]string{Debug: "..", Info: "::", Warn: "!!", Error: "XX"}
var levelColors = map[Level]string{Debug: "\x1b[2m", Info: "\x1b[36m", Warn: "\x1b[33m", Error: "\x1b[31;1m"}

func (l *Logger) write(level Level, msg string, fields []Field) {
	c := l.core
	now := c.now().UTC()
	var line string
	if c.format == JSON {
		event := map[string]any{"time": now.Format(time.RFC3339Nano), "level": level.String(), "component": l.component, "msg": msg}
		for _, f := range fields {
			key := strings.ReplaceAll(f.Key, " ", "_")
			if _, taken := event[key]; !taken {
				event[key] = fmt.Sprint(f.Value)
			}
		}
		raw, err := json.Marshal(event)
		if err != nil {
			return
		}
		// encoding/json escapes C0 controls but not C1 controls or
		// format characters (U+202E), which a terminal tailing the log
		// would act on.
		line = string(evidence.EscapeJSON(raw)) + "\n"
	} else {
		tag := levelTags[level]
		if c.color {
			tag = levelColors[level] + tag + "\x1b[0m"
		}
		line = fmt.Sprintf("%s  %s  %-18s %s %s\n", now.Format("2006-01-02T15:04:05.000Z"), tag, "["+l.component+"]", levelMarks[level], oneLine(msg))
	}
	l.raw(level, line)
}

// LevelWriter receives each log line together with the level that produced
// it. A writer installed with SetOutput that implements it is handed the
// severity as well, so a sink such as an OTLP log exporter never has to
// parse K8G's own output. The bytes are exactly the bytes written locally:
// already one line, already escaped (oneLine) and already redacted by the
// caller, so a sink cannot receive more than the local log shows.
type LevelWriter interface {
	WriteLevel(level Level, p []byte) (n int, err error)
}

func (l *Logger) raw(level Level, s string) {
	l.core.mu.Lock()
	defer l.core.mu.Unlock()
	if lw, ok := l.core.out.(LevelWriter); ok {
		_, _ = lw.WriteLevel(level, []byte(s))
		return
	}
	_, _ = io.WriteString(l.core.out, s)
}

// oneLine keeps every event on a single line, so a multi-line error cannot
// break line-oriented log parsing or forge a following event, and makes
// every other control or format character visible (evidence.EscapeUnsafe),
// so text from a request (a URL path, a header) cannot drive the terminal
// showing the log: no escape sequences, no bidirectional overrides.
func oneLine(s string) string {
	if strings.ContainsAny(s, "\r\n") {
		s = strings.NewReplacer("\r\n", " | ", "\n", " | ", "\r", " | ").Replace(s)
	}
	return evidence.EscapeUnsafe(s)
}
