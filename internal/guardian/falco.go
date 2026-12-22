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

// Falco signals, read from Falco's JSON alert output (json_output: true)
// in a caller-supplied file, under the same exception as audit.go: this
// process runs no sensor. Getting the alerts into a file (file_output, a
// log shipper) is left to the operator.
//
// Falco has already applied its rules, so this file only filters by
// priority (Warning and above) and maps k8s.ns.name/k8s.pod.name to a
// Resource.

const MaxFalcoBytes = 64 << 20
const MaxFalcoEvents = 100000

// FalcoEvent is the subset of Falco's JSON output
// (https://falco.org/docs/outputs/formats/) this project reads.
// OutputFields is free-form because its keys vary per rule.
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

// ParseFalcoLog reads Falco's JSON-lines alert log, bounded by
// MaxFalcoBytes and MaxFalcoEvents (see parseJSONLines).
func ParseFalcoLog(r io.Reader) (events []FalcoEvent, truncated bool, err error) {
	return parseJSONLines(r, MaxFalcoBytes, MaxFalcoEvents, func(line []byte, e *FalcoEvent) error {
		return json.Unmarshal(line, e)
	})
}

// falcoPriorityRank orders Falco priorities from most (0) to least (7)
// severe. Unrecognized priorities are dropped.
var falcoPriorityRank = map[string]int{
	"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warning": 4,
	"notice": 5, "informational": 6, "debug": 7,
}

const falcoMinRank = 4 // Warning and more severe; Notice/Informational/Debug are dropped as too noisy for a Signal.

// falcoCategory slugs a Falco rule name into a stable Signal Category,
// e.g. "falco:read-sensitive-file-untrusted".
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

// DetectFromFalco reports one observation-only Signal per alert at Warning
// or above, with DetectedAt from the event time (used by Correlate). The
// output text is passed through evidence.RedactLine because it often
// embeds command lines that may carry secrets.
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
