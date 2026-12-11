// Package podlogs fetches a single Pod container's current or previous
// logs directly from the Kubernetes API (the pods/log subresource) --
// distinct from internal/observability/loki, which only ever reads from
// an operator-configured, separately-deployed Loki backend. This is the
// read this project previously had no path to at all: an operator with
// no log aggregation stack running still has `kubectl logs`'s own exact
// data source, under the SAME explicit RBAC (pods/log, a distinct
// subresource from the plain "pods" get this project's collector
// already requires) as any other read.
//
// Bounded the same way every other external read in this project is:
// a hard byte cap, a hard tail-line cap, and an optional-but-capped time
// window, never an unbounded fetch. Sanitized the same way (strip
// control characters other than newline/tab, which is what makes
// terminal-escape-sequence injection from a malicious workload's own log
// output impossible) -- it does NOT redact secrets that might appear in
// application log text, the same stance internal/observability/loki
// already takes for log line content: this project has never attempted
// content-level secret detection in free-text evidence, only bounded
// size/time and structural sanitization.
package podlogs

import (
	"context"
	"errors"
	"strings"
	"unicode"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// MaxBytes hard-caps a single fetch's returned log size, well under the
// shared 16 MiB transport-level response bound
// (collect/kubernetes.Connect's getOnly transport) every read in this
// project already shares.
const MaxBytes = 256 << 10

// MaxTailLines bounds how many of a container's most recent lines a
// single fetch ever returns.
const MaxTailLines = 2000

// MaxSinceSeconds bounds how far back in time --since may reach.
const MaxSinceSeconds = 7 * 24 * 3600

type Options struct {
	Namespace, Pod, Container string
	// TailLines, when > 0 and <= MaxTailLines, requests exactly that
	// many of the container's most recent lines; anything else
	// (including 0) falls back to MaxTailLines, never an unbounded
	// fetch.
	TailLines int64
	// SinceSeconds, when > 0, requests only log lines newer than this
	// many seconds ago, capped at MaxSinceSeconds; 0 means no time
	// floor (still bounded by TailLines/MaxBytes).
	SinceSeconds int64
	// Previous requests the PRIOR terminated instance of this container
	// (e.g. the one that crashed) instead of the currently running
	// one -- "logs atuais e anteriores," current and previous, is
	// exactly this flag's two states, not two different code paths.
	Previous bool
}

// buildPodLogOptions is Fetch's entire bounding decision, pulled out on
// its own so the actual limits applied are testable without any network
// call: TailLines/SinceSeconds/LimitBytes are computed the same way
// regardless of whether the API call behind Fetch ever succeeds.
func buildPodLogOptions(o Options) *corev1.PodLogOptions {
	tail := o.TailLines
	if tail <= 0 || tail > MaxTailLines {
		tail = MaxTailLines
	}
	limitBytes := int64(MaxBytes)
	opts := &corev1.PodLogOptions{Container: o.Container, Previous: o.Previous, TailLines: &tail, LimitBytes: &limitBytes}
	if o.SinceSeconds > 0 {
		since := o.SinceSeconds
		if since > MaxSinceSeconds {
			since = MaxSinceSeconds
		}
		opts.SinceSeconds = &since
	}
	return opts
}

// Fetch reads one container's logs via the Kubernetes API's pods/log
// subresource and returns bounded, sanitized text. cfg is reused as-is
// from whatever already-configured, already-trusted rest.Config the
// caller holds (see collect/kubernetes.Connect) -- this package builds
// no credentials or connection of its own.
func Fetch(ctx context.Context, cfg *rest.Config, o Options) (string, error) {
	if o.Namespace == "" || o.Pod == "" {
		return "", errors.New("namespace and pod are required")
	}
	opts := buildPodLogOptions(o)
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return "", err
	}
	raw, err := clientset.CoreV1().Pods(o.Namespace).GetLogs(o.Pod, opts).DoRaw(ctx)
	if err != nil {
		return "", err
	}
	if len(raw) > MaxBytes {
		raw = raw[:MaxBytes]
	}
	return sanitize(string(raw)), nil
}

// sanitize strips every control character except newline and tab (this
// is what makes a malicious workload's own log output unable to inject
// terminal escape sequences into whatever later renders this text) --
// deliberately NOT a truncation to a short fixed length the way
// evidence.Safe is for single-field strings; Fetch's own MaxBytes
// already bounds total size at a scale appropriate for multi-line log
// bodies.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, s)
}
