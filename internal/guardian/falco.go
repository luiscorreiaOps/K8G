package guardian

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// This file consumes Falco's own JSON alert output (falco.json_output:
// true), never re-implements syscall-level detection itself: exactly the
// same "read a caller-supplied log FILE, no node agent or elevated
// privilege inside THIS process" exception audit.go already documents, now
// applied to a second external, privileged sensor this project does not
// and should not run itself. Getting Falco's JSON alerts onto a file this
// process can read (Falco's own file_output, or a sidecar/log-shipping
// pipeline redirecting its stdout) is explicitly left to the operator's
// own infrastructure, exactly like audit.go leaves the audit log there.
//
// Falco already classifies every event against its own curated rule set
// before it is ever written out, so unlike DetectFromAudit this file does
// not re-classify raw syscalls -- it only decides which of Falco's own
// priorities are worth surfacing as a Signal (Warning and more severe;
// Notice/Informational/Debug are deliberately dropped as too noisy for an
// OBSERVATION signal feed) and maps Falco's own k8s.ns.name/k8s.pod.name
// output fields to this package's Resource identity.

const MaxFalcoBytes = 64 << 20
const MaxFalcoEvents = 100000

// FalcoEvent is the subset of Falco's JSON output schema
// (https://falco.org/docs/outputs/formats/) this project reads: the
// formatted Output string, the Rule and Priority that produced it, the
// event Time, and OutputFields -- a free-form map because Falco's own
// field set differs per rule (syscall args, k8s.*, container.*, ...) and
// this project only ever reaches into the handful of keys it needs (see
// field below), never the whole map.
type FalcoEvent struct {
	Output       string         `json:"output"`
	Priority     string         `json:"priority"`
	Rule         string         `json:"rule"`
	Time         string         `json:"time"`
	Source       string         `json:"source,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	Hostname     string         `json:"hostname,omitempty"`
	OutputFields map[string]any `json:"output_fields,omitempty"`
}

func (e FalcoEvent) field(name string) string {
	v, _ := e.OutputFields[name].(string)
	return v
}

// ParseFalcoLog reads Falco's newline-delimited JSON alert log, bounded to
// MaxFalcoBytes/MaxFalcoEvents and truncation-tolerant exactly like
// ParseAuditLog -- see its doc comment for the exact rules this mirrors.
func ParseFalcoLog(r io.Reader) (events []FalcoEvent, truncated bool, err error) {
	return parseJSONLines(r, MaxFalcoBytes, MaxFalcoEvents, func(line []byte, e *FalcoEvent) error {
		return json.Unmarshal(line, e)
	})
}

// falcoPriorityRank orders Falco's own priority names from most (0) to
// least (7) severe; an unrecognized priority ranks unknown and is dropped
// rather than defaulting to always-report, so a future Falco priority
// string this project does not yet know about fails closed, not open.
var falcoPriorityRank = map[string]int{
	"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4,
	"notice": 5, "informational": 6, "debug": 7,
}

const falcoMinRank = 4 // Warning and more severe; Notice/Informational/Debug are dropped as too noisy for a Signal.

// falcoCategory turns Falco's own free-text rule name into a stable,
// specific Signal Category (e.g. "falco:read-sensitive-file-untrusted"),
// the same role classifyPrivilegedAction's fixed category strings play for
// DetectFromAudit -- except here the category comes from Falco's own
// already-curated rule set rather than from a list this package maintains
// itself, since Falco ships well over a hundred built-in rules.
func falcoCategory(rule string) string {
	slug := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == ' ' || r == '-' || r == '_':
			return '-'
		default:
			return -1
		}
	}, rule)
	for strings.Contains(slug, "--") {
		slug = strings.ReplaceAll(slug, "--", "-")
	}
	return "falco:" + strings.Trim(slug, "-")
}

// DetectFromFalco reports one OBSERVATION-only Signal per Falco alert at
// Warning severity or above, carrying Falco's own rule text verbatim and
// its output text through the same secret/PII redaction pass
// (evidence.RedactLine) this project's other untrusted-free-text source
// (external observability probe lines, see internal/planner) already
// gets -- Falco's output commonly embeds the offending syscall's own
// command line, which can carry exactly the same secret shapes. This
// package's own Resource identity is derived from Falco's
// k8s.ns.name/k8s.pod.name output fields -- exactly the same "detected,
// never blocks or mutates" contract every other Detect* in this package
// already makes. DetectedAt is populated from Falco's own
// nanosecond-precision Time so Correlate (correlate.go) can group these
// with Tetragon/other signals for the same resource by time.
func DetectFromFalco(events []FalcoEvent) []Signal {
	var signals []Signal
	seen := map[string]bool{}
	for _, e := range events {
		rank, known := falcoPriorityRank[strings.ToLower(e.Priority)]
		if !known || rank > falcoMinRank {
			continue
		}
		ns, pod := e.field("k8s.ns.name"), e.field("k8s.pod.name")
		id := domain.Hash([]string{"guardian-falco", e.Rule, ns, pod, e.Time, e.field("container.id")})
		if seen[id] {
			continue
		}
		seen[id] = true
		var resource *domain.ResourceRef
		if ns != "" && pod != "" {
			resource = &domain.ResourceRef{Kind: "Pod", Namespace: ns, Name: pod}
		}
		var detectedAt *time.Time
		if t, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
			detectedAt = &t
		}
		signals = append(signals, Signal{
			ID:          id,
			Category:    falcoCategory(e.Rule),
			Status:      "detected",
			Resource:    resource,
			Explanation: fmt.Sprintf("Falco rule %q (priority %s) at %s: %s -- could be routine operation or a genuine security event; inspect before treating as either", e.Rule, e.Priority, e.Time, evidence.RedactLine(e.Output)),
			DetectedAt:  detectedAt,
		})
	}
	sort.Slice(signals, func(i, j int) bool { return signals[i].ID < signals[j].ID })
	return signals
}
