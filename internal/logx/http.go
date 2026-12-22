package logx

import (
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// AccessLog wraps next so every request is logged at debug level as
// "METHOD /path -> status in duration (from IP)", and so requests rejected
// for credentials (401/403) and server errors (5xx) are also reported as
// rate-limited warnings at the default level. Query strings, headers and
// bodies are never logged: they can carry tokens or evidence.
func AccessLog(l *Logger, next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		from := r.RemoteAddr
		if host, _, err := net.SplitHostPort(from); err == nil {
			from = host
		}
		switch {
		case rec.status == http.StatusUnauthorized || rec.status == http.StatusForbidden:
			l.WarnEvery("auth", "%s %s rejected with %d (missing, invalid or unauthorized credential) from %s", r.Method, r.URL.Path, rec.status, from)
		case rec.status >= 500:
			l.WarnEvery("5xx", "%s %s answered %d; see the preceding lines for the cause", r.Method, r.URL.Path, rec.status)
		}
		l.Debugf("%s %s -> %d in %s (from %s)", r.Method, r.URL.Path, rec.status, Duration(time.Since(start)), from)
	})
}

// Duration rounds d for logs: microseconds below a millisecond,
// milliseconds below a minute, seconds above.
func Duration(d time.Duration) time.Duration {
	switch {
	case d < time.Millisecond:
		return d.Round(time.Microsecond)
	case d < time.Minute:
		return d.Round(time.Millisecond)
	default:
		return d.Round(time.Second)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if !r.wrote {
		r.status, r.wrote = status, true
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

// Flush keeps streaming responses (server-sent events) working.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// ServerErrorLog adapts l for http.Server.ErrorLog. TLS handshake errors
// (scanners, load balancer and kubelet probes that connect and leave) go to
// debug; anything else net/http reports, such as a recovered handler panic,
// is a warning.
func ServerErrorLog(l *Logger) *log.Logger {
	return log.New(serverErrorWriter{l}, "", 0)
}

type serverErrorWriter struct{ l *Logger }

func (w serverErrorWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(string(p))
	if strings.Contains(msg, "TLS handshake error") {
		w.l.Debugf("%s", msg)
	} else {
		w.l.Warnf("%s", msg)
	}
	return len(p), nil
}
