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

// This file consumes Tetragon's own JSON process-visibility export
// (tetragon.exportFilename), the same external-log-file exception audit.go
// and falco.go already document: this process never loads an eBPF program
// or touches the kernel itself, it only reads a file Tetragon's own
// DaemonSet already wrote.
//
// Unlike Falco, Tetragon's DEFAULT export (no custom TracingPolicy CRDs
// applied) carries no built-in rule evaluation at all -- process_exec and
// process_exit are raw process-lifecycle visibility, not already-
// classified alerts. So this file does its OWN classification over that
// raw stream, the same way audit.go's classifyPrivilegedAction classifies
// raw audit events: a small, deliberately bounded set of named categories,
// not an attempt to reimplement Tetragon's own TracingPolicy/kprobe rule
// engine. process_kprobe/uprobe/tracepoint events (which only exist once
// an operator applies a custom TracingPolicy on top of the default
// DaemonSet) are intentionally out of scope for this first pass -- the
// same "divide a big item so a genuinely finished slice ships instead of
// an everything-at-once half-measure" scoping this project already applies
// elsewhere.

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

// TetragonEvent is the subset of Tetragon's JSON export schema
// (https://tetragon.io/docs/reference/json-logs/) this project reads: only
// the process_exec event kind, since that is what a default Tetragon
// DaemonSet export already carries without any additional TracingPolicy.
type TetragonEvent struct {
	ProcessExec *struct {
		Process *tetragonProcess `json:"process"`
	} `json:"process_exec,omitempty"`
	Time string `json:"time"`
}

// ParseTetragonLog reads Tetragon's newline-delimited JSON event export,
// bounded to MaxTetragonBytes/MaxTetragonEvents and truncation-tolerant
// exactly like ParseAuditLog -- see its doc comment for the exact rules
// this mirrors.
func ParseTetragonLog(r io.Reader) (events []TetragonEvent, truncated bool, err error) {
	return parseJSONLines(r, MaxTetragonBytes, MaxTetragonEvents, func(line []byte, e *TetragonEvent) error {
		return json.Unmarshal(line, e)
	})
}

// sensitivePathSubstrings mirrors the file list Falco's own built-in
// "Read sensitive file" rules use, applied here to a process's full
// argument string rather than a syscall's fd.name, since Tetragon's
// default process_exec event carries arguments, not opened file paths.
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

// classifyTetragonExec mirrors classifyPrivilegedAction's role for audit
// events: it reports which category, if any, one process_exec event
// matches. Tetragon's default export carries no outcome/exit-code concept
// to gate on the way audit events do -- a process either exec'd or it
// didn't -- so every category here is unconditional on the exec itself.
func classifyTetragonExec(binary, arguments string) (category string, matched bool) {
	switch {
	case sensitivePathHit(arguments):
		return "tetragon-sensitive-file-read", true
	case shellBinaries[binary] && strings.TrimSpace(arguments) == "":
		// An interactive-looking shell (no arguments at all) is Tetragon's
		// closest equivalent to Falco's "Terminal shell in container"
		// rule; a SCRIPTED shell (almost always invoked as `sh -c "..."`
		// by an entrypoint, liveness probe, or cron) is deliberately
		// excluded here, or every container's own routine startup would
		// flood this category.
		return "tetragon-terminal-shell-exec", true
	case packageManagerBinaries[baseName(binary)]:
		return "tetragon-package-manager-exec", true
	case networkToolBinaries[baseName(binary)]:
		return "tetragon-network-tool-exec", true
	}
	return "", false
}

// DetectFromTetragon reports one OBSERVATION-only Signal per process_exec
// event matching classifyTetragonExec, with Resource identity from
// Tetragon's own process.pod.{namespace,name} -- the same "detected, never
// blocks or mutates" contract every other Detect* in this package makes.
// Classification (classifyTetragonExec) and the signal's own dedup ID
// still use the real process.arguments text; only the copy embedded in
// Explanation goes through the same secret/PII redaction pass
// (evidence.RedactLine) this project's other untrusted-free-text source
// (external observability probe lines, see internal/planner) already
// gets -- a real exec's own arguments commonly carry exactly the same
// secret shapes (a token or password passed on the command line, say).
// DetectedAt is populated from Tetragon's own nanosecond-precision
// process.start_time so Correlate (correlate.go) can group these with
// Falco/other signals for the same resource by time.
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
