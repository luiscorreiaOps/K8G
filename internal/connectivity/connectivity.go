// Package connectivity implements in-cluster TCP reachability probes
// (planner.ExternalProbe implementations "connectivity-exec",
// "connectivity-ephemeral" and "connectivity-pod").
//
// Unlike the rest of collection this is not read-only: a probe execs into an
// existing container, adds an ephemeral container to a Pod, or creates a
// short-lived probe Pod. Each mechanism is gated by its own default-false
// connectivityProbe.<mechanism>.enabled chart value and uses the client from
// collect/kubernetes.ConnectForConnectivityProbe instead of the read-only
// transport.
//
// All mechanisms print one result line, "k8g-probe-result:<status>:<detail>",
// interpreted only by ParseResultLine; unrecognized output is inconclusive.
package connectivity

import (
	"strconv"
	"strings"
)

// Status is the outcome of one TCP reachability probe. Callers branch on
// Status only, never on the free-text detail.
type Status string

const (
	// StatusReachable means a TCP connection to host:port was established.
	StatusReachable Status = "reachable"
	// StatusRefused means the connection attempt failed, typically with
	// ECONNREFUSED (nothing listening). The exec script's bash and nc
	// paths also report timeouts as refused.
	StatusRefused Status = "refused"
	// StatusTimeout means no response arrived before the deadline. It is
	// consistent with a NetworkPolicy or firewall dropping packets but is
	// not proof of a block.
	StatusTimeout Status = "timeout"
	// StatusInconclusive means the probe ran but could not test the
	// network (for example, no bash, nc or python3 in the exec target).
	StatusInconclusive Status = "inconclusive"
	// StatusError means the probe mechanism itself failed (exec stream
	// error, Pod lookup or creation failed, log fetch failed).
	StatusError Status = "error"
)

// ResultLinePrefix marks the result line every probe payload writes to
// stdout. execProbeScript repeats the literal because it is a static shell
// script.
const ResultLinePrefix = "k8g-probe-result:"

// FormatResultLine renders a result line in the form ParseResultLine reads.
func FormatResultLine(status Status, detail string) string {
	detail = strings.ReplaceAll(detail, "\n", " ")
	return ResultLinePrefix + string(status) + ":" + detail
}

// ParseResultLine extracts the Status and detail from a probe's captured
// output, which may contain unrelated lines. The last line with a known
// status wins, since a fallback chain may print earlier results. Without a
// recognized result line it returns StatusInconclusive.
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

// ConnectivityPathHopPrefix followed by a 1-based index names each hop probe
// of --probe-connectivity-path (planner.NamedProbe.Name). It is shared by
// internal/cli, which produces the names, and
// internal/evaluator.CorrelateConnectivityPath, which filters on them.
const ConnectivityPathHopPrefix = "connectivity-path-hop-"

// FormatQueryLine renders a probe target as the host:port query string.
func FormatQueryLine(hostPort string) string { return hostPort }

// SplitHostPort validates query as a plain "host:port" pair (no scheme or
// path, numeric port) and returns its parts. Every Query method calls it
// before the target reaches a command argument in the cluster.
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
