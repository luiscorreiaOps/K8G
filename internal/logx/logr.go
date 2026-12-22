package logx

import (
	"fmt"
	"strings"

	"github.com/go-logr/logr"
)

// Logr returns a logr.Logger writing through l, so libraries built on logr
// (controller-runtime, client-go) share K8G's format, level and output.
// logr verbosity 0 maps to info and 1 to MaxLogrVerbosity to debug.
func Logr(l *Logger) logr.Logger {
	return logr.New(&logrSink{l: l})
}

// MaxLogrVerbosity is the highest logr verbosity that is ever written.
// client-go logs request URLs from V(6) and full request and response bodies
// from V(8), which can include Secret data, so those levels are dropped even
// at debug.
const MaxLogrVerbosity = 5

type logrSink struct {
	l      *Logger
	name   string
	values []any
}

func (s *logrSink) Init(logr.RuntimeInfo) {}

func (s *logrSink) Enabled(v int) bool {
	if v > MaxLogrVerbosity {
		return false
	}
	if v > 0 {
		return s.l.Enabled(Debug)
	}
	return s.l.Enabled(Info)
}

func (s *logrSink) Info(v int, msg string, kv ...any) {
	if v > MaxLogrVerbosity {
		return
	}
	level := Info
	if v > 0 {
		level = Debug
	}
	s.logger().Log(level, msg, s.fields(kv)...)
}

func (s *logrSink) Error(err error, msg string, kv ...any) {
	fields := s.fields(kv)
	if err != nil {
		fields = append(fields, F("error", err.Error()))
	}
	s.logger().Log(Error, msg, fields...)
}

func (s *logrSink) WithValues(kv ...any) logr.LogSink {
	next := *s
	next.values = append(append([]any(nil), s.values...), kv...)
	return &next
}

func (s *logrSink) WithName(name string) logr.LogSink {
	next := *s
	if next.name == "" {
		next.name = name
	} else {
		next.name += "." + name
	}
	return &next
}

func (s *logrSink) logger() *Logger {
	if s.name == "" {
		return s.l
	}
	component := s.name
	if s.l != nil && s.l.component != "" {
		component = s.l.component + "/" + s.name
	}
	return s.l.Named(component)
}

func (s *logrSink) fields(kv []any) []Field {
	all := append(append([]any(nil), s.values...), kv...)
	fields := make([]Field, 0, (len(all)+1)/2)
	for i := 0; i < len(all); i += 2 {
		key := strings.TrimSpace(fmt.Sprint(all[i]))
		if i+1 >= len(all) {
			fields = append(fields, F(key, "(missing value)"))
			break
		}
		fields = append(fields, F(key, all[i+1]))
	}
	return fields
}
