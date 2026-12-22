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

// Tetragon signals, read from Tetragon's JSON export file
// (tetragon.exportFilename). This process loads no eBPF program; it only
// reads what Tetragon's DaemonSet wrote.
//
// The default export carries raw process_exec events with no rule
// evaluation, so this file classifies them into a small fixed set of
// categories. process_kprobe/uprobe/tracepoint events, which require a
// custom TracingPolicy, are not handled.

const MaxTetragonBytes = 64 << 20
const MaxTetragonEvents = 100000

type tetragonPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type tetragonProcess struct {
	Binary    string       `json:"binary"`
	Arguments string       `json:"arguments"`
	StartTime string       `json:"start_time"`
	Pod       *tetragonPod `json:"pod,omitempty"`
}

// TetragonEvent is the subset of Tetragon's JSON export
// (https://tetragon.io/docs/reference/json-logs/) this project reads: the
// process_exec events present in a default export.
type TetragonEvent struct {
	ProcessExec *struct {
		Process *tetragonProcess `json:"process"`
	} `json:"process_exec,omitempty"`
	Time string `json:"time"`
}

// ParseTetragonLog reads Tetragon's JSON-lines export, bounded by
// MaxTetragonBytes and MaxTetragonEvents (see parseJSONLines).
func ParseTetragonLog(r io.Reader) (events []TetragonEvent, truncated bool, err error) {
	return parseJSONLines(r, MaxTetragonBytes, MaxTetragonEvents, func(line []byte, e *TetragonEvent) error {
		return json.Unmarshal(line, e)
	})
}

// sensitivePathSubstrings follows Falco's "Read sensitive file" rules but
// is matched against process arguments, since process_exec carries
// arguments rather than opened paths.
var sensitivePathSubstrings = []string{"/etc/shadow", "/etc/sudoers", "/etc/pam.d", "id_rsa", ".aws/credentials", ".kube/config", "serviceaccount/token"}
var shellBinaries = map[string]bool{"/bin/sh": true, "/bin/bash": true, "/bin/dash": true, "/bin/zsh": true, "/bin/ash": true, "/usr/bin/sh": true, "/usr/bin/bash": true}
var packageManagerBinaries = map[string]bool{"apt": true, "apt-get": true, "yum": true, "dnf": true, "apk": true, "pip": true, "pip3": true, "npm": true}
var networkToolBinaries = map[string]bool{"nc": true, "ncat": true, "netcat": true, "nmap": true, "socat": true, "curl": true, "wget": true, "ssh": true, "telnet": true}

func baseName(path string) string {
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		return path[i+1:]
	}
	return path
}

func sensitivePathHit(arguments string) bool {
	for _, s := range sensitivePathSubstrings {
		if strings.Contains(arguments, s) {
			return true
		}
	}
	return false
}

// classifyTetragonExec reports which category, if any, a process_exec
// event matches.
func classifyTetragonExec(binary, arguments string) (category string, matched bool) {
	switch {
	case sensitivePathHit(arguments):
		return "tetragon-sensitive-file-read", true
	case shellBinaries[binary] && strings.TrimSpace(arguments) == "":
		// Only argument-less shells, the closest match to Falco's "Terminal
		// shell in container"; `sh -c` from entrypoints, probes and cron
		// would flood this category.
		return "tetragon-terminal-shell-exec", true
	case packageManagerBinaries[baseName(binary)]:
		return "tetragon-package-manager-exec", true
	case networkToolBinaries[baseName(binary)]:
		return "tetragon-network-tool-exec", true
	}
	return "", false
}

// DetectFromTetragon reports one observation-only Signal per matching
// process_exec event, with the Pod from process.pod and DetectedAt from
// process.start_time (used by Correlate). Classification and the ID use
// the raw arguments; the copy in Explanation is passed through
// evidence.RedactLine because command lines often carry secrets.
func DetectFromTetragon(events []TetragonEvent) []Signal {
	var signals []Signal
	seen := map[string]bool{}
	for _, e := range events {
		if e.ProcessExec == nil || e.ProcessExec.Process == nil {
			continue
		}
		p := e.ProcessExec.Process
		category, matched := classifyTetragonExec(p.Binary, p.Arguments)
		if !matched {
			continue
		}
		var ns, pod string
		if p.Pod != nil {
			ns, pod = p.Pod.Namespace, p.Pod.Name
		}
		id := domain.Hash([]string{"guardian-tetragon", category, ns, pod, p.StartTime, p.Binary, p.Arguments})
		if seen[id] {
			continue
		}
		seen[id] = true
		var resource *domain.ResourceRef
		if ns != "" && pod != "" {
			resource = &domain.ResourceRef{Kind: "Pod", Namespace: ns, Name: pod}
		}
		var detectedAt *time.Time
		if t, err := time.Parse(time.RFC3339Nano, p.StartTime); err == nil {
			detectedAt = &t
		}
		signals = append(signals, Signal{
			ID:          id,
			Category:    category,
			Status:      "detected",
			Resource:    resource,
			Explanation: fmt.Sprintf("Tetragon observed %s (%s) exec at %s for pod %s/%s (category %s) -- could be routine operation or a genuine security event; inspect before treating as either", p.Binary, evidence.RedactLine(p.Arguments), p.StartTime, ns, pod, category),
			DetectedAt:  detectedAt,
		})
	}
	sort.Slice(signals, func(i, j int) bool { return signals[i].ID < signals[j].ID })
	return signals
}
