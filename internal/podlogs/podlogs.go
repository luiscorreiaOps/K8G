// Package podlogs fetches one container's current or previous logs from the
// Kubernetes pods/log subresource, which needs its own RBAC grant separate
// from "get pods". Unlike internal/observability/loki it needs no log backend.
//
// Every fetch is bounded by byte, tail-line and time-window caps, and the
// output is stripped of control characters to block terminal escape
// injection. Secrets inside log text are not redacted.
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

// MaxBytes caps the log size returned by one fetch, well under the 16 MiB
// response bound of the collect/kubernetes transport.
const MaxBytes = 256 << 10

// MaxTailLines bounds how many recent lines one fetch returns.
const MaxTailLines = 2000

// MaxSinceSeconds bounds how far back in time --since may reach.
const MaxSinceSeconds = 7 * 24 * 3600

type Options struct {
	Namespace, Pod, Container string
	// TailLines in (0, MaxTailLines] requests that many recent lines; any
	// other value falls back to MaxTailLines.
	TailLines int64
	// SinceSeconds, when > 0, limits output to lines newer than this many
	// seconds, capped at MaxSinceSeconds; 0 means no time floor.
	SinceSeconds int64
	// Previous requests the logs of the previous terminated instance of
	// the container (for example, one that crashed).
	Previous bool
}

// buildPodLogOptions applies Fetch's limits; it is separate so the limits
// can be tested without a network call.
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

// Fetch reads one container's logs via the pods/log subresource and returns
// bounded, sanitized text. cfg is the caller's rest.Config (see
// collect/kubernetes.Connect); this package builds no credentials of its own.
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

// sanitize removes control and Unicode format characters except newline and
// tab, so workload log output cannot inject terminal escape sequences. It
// does not truncate; Fetch's MaxBytes bounds the size.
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
