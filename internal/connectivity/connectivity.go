// Package connectivity implements C2-class pod-to-pod/network reachability
// probing (planner.ExternalProbe implementations named "connectivity-exec",
// "connectivity-ephemeral", "connectivity-pod").
//
// This is the one collection-adjacent area of k8g that is deliberately NOT
// read-only: confirming whether host:port is reachable from inside the
// cluster's own network requires either executing a command in an existing
// container, patching a Pod to add an ephemeral debug container, or
// creating a short-lived dedicated probe Pod. Each mechanism is its own
// struct here, each gated by its own default-false
// connectivityProbe.<mechanism>.enabled chart value, each using
// internal/collect/kubernetes.ConnectForConnectivityProbe's narrowly-scoped,
// separately-audited client rather than the hardened read-only transport
// every other collector in this project uses.
//
// All three mechanisms report through the same single-line, machine
// parseable result format ("k8g-probe-result:<status>:<detail>") so a
// finding never has to guess at the shape of free-text command output --
// ParseResultLine is the one place that format is interpreted, and an
// output line that does not match it is always treated as inconclusive,
// never silently promoted into a false "reachable" or "refused".
package connectivity

import (
	"strconv"
	"strings"
)

// Status is the outcome of one TCP reachability probe. It is deliberately a
// closed, small set: callers (analyzers) must never branch on free-text
// detail, only on Status.
type Status string

const (
	// StatusReachable means a TCP connection to host:port was established.
	StatusReachable Status = "reachable"
	// StatusRefused means the destination actively refused the
	// connection (e.g. ECONNREFUSED) -- the network path itself works,
	// but nothing is listening on that port.
	StatusRefused Status = "refused"
	// StatusTimeout means no response was received within the probe's
	// own bounded deadline -- consistent with a NetworkPolicy or
	// firewall silently dropping the packets, but also with simple
	// network congestion; callers must not treat this as conclusive
	// proof of a block.
	StatusTimeout Status = "timeout"
	// StatusInconclusive means the probe could not run a reachability
	// check at all (e.g. no bash/nc/python3 available in a distroless
	// exec target) -- never promoted into reachable/refused/timeout.
	StatusInconclusive Status = "inconclusive"
	// StatusError means the probe mechanism itself failed (exec stream
	// error, Pod never scheduled, log fetch failed) -- distinct from
	// StatusInconclusive, which means the probe ran but could not test
	// the network.
	StatusError Status = "error"
)

// ResultLinePrefix is the literal marker every probe mechanism's payload
// writes to stdout. Kept exported so internal/cli's hidden probe-tcp
// subcommand (the ephemeral-container/dedicated-pod payload) and the exec
// mechanism's shell fallback chain (its payload is constructed in-process,
// not via this constant, since it must remain valid POSIX sh) both target
// the exact same literal string.
const ResultLinePrefix = "k8g-probe-result:"

// FormatResultLine renders the one line of output every mechanism's payload
// prints, in the exact form ParseResultLine expects back.
func FormatResultLine(status Status, detail string) string {
	detail = strings.ReplaceAll(detail, "\n", " ")
	return ResultLinePrefix + string(status) + ":" + detail
}

// ParseResultLine extracts the Status and detail from a mechanism's raw
// captured output (stdout, possibly with other noise lines mixed in, e.g.
// shell startup banners or a container runtime's own log lines). It scans
// every line for the last occurrence of ResultLinePrefix -- the last, not
// the first, since a fallback chain may print intermediate informational
// lines before its final, authoritative result -- and never trusts
// anything else in the output as a status signal. A line whose status word
// does not match one of the known constants, or no matching line at all, is
// always reported as StatusInconclusive: this function must never invent a
// reachable/refused/timeout verdict out of unrecognized text.
func ParseResultLine(output string) (Status, string) {
	var lastStatus Status
	var lastDetail string
	found := false
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, ResultLinePrefix)
		if idx == -1 {
			continue
		}
		rest := line[idx+len(ResultLinePrefix):]
		parts := strings.SplitN(rest, ":", 2)
		status := Status(parts[0])
		detail := ""
		if len(parts) == 2 {
			detail = parts[1]
		}
		switch status {
		case StatusReachable, StatusRefused, StatusTimeout, StatusInconclusive, StatusError:
			lastStatus, lastDetail = status, detail
			found = true
		}
	}
	if !found {
		return StatusInconclusive, "probe produced no recognizable result line"
	}
	return lastStatus, lastDetail
}

// ConnectivityPathHopPrefix + a 1-based index is the literal
// planner.NamedProbe.Name convention internal/cli's --probe-connectivity-path
// flag uses for each ordered hop's probe, and
// internal/evaluator.CorrelateConnectivityPath filters on -- kept here,
// not duplicated, so producer (cli) and consumer (evaluator) can never
// drift out of sync on the prefix string itself.
const ConnectivityPathHopPrefix = "connectivity-path-hop-"

// FormatQueryLine renders the NamedProbe.Query string every mechanism's
// Query method expects: the probe target, as host:port. Kept as its own
// function (trivial today) so every call site constructs this the same way
// and a future mechanism-specific prefix has one place to change.
func FormatQueryLine(hostPort string) string { return hostPort }

// SplitHostPort validates query as a plain "host:port" pair (no scheme, no
// path) and returns the parts, erroring on anything that is not a
// syntactically valid TCP destination -- this is the one validation gate
// every mechanism's Query method runs before it ever reaches a shell
// command or exec payload argument, so a malformed query can never reach
// cluster-side execution.
func SplitHostPort(query string) (host, port string, err error) {
	i := strings.LastIndex(query, ":")
	if i < 0 {
		return "", "", errMalformedHostPort
	}
	host, port = query[:i], query[i+1:]
	if host == "" || port == "" {
		return "", "", errMalformedHostPort
	}
	if _, convErr := strconv.ParseUint(port, 10, 16); convErr != nil {
		return "", "", errMalformedHostPort
	}
	for _, r := range host {
		if r == '/' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == 0 {
			return "", "", errMalformedHostPort
		}
	}
	return host, port, nil
}

var errMalformedHostPort = strError("connectivity: query must be a plain host:port destination")

type strError string

func (e strError) Error() string { return string(e) }
