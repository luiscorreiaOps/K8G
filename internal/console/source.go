// Package console is the interactive K8G console: a read-only view of one
// snapshot with screens for the overview, findings, incidents, a topology
// map and coverage, plus finding details and investigations.
//
// Every action works four ways: mouse click, typed number, arrow keys with
// Enter, and a typed command (":investigate ns/kind/name"). The same core
// (state) drives the full-screen terminal UI and a plain numbered line mode
// for terminals without cursor control.
//
// Security: the console has no write path. It collects and analyzes through
// the same read-only code as scan, runs investigations in-process (no model,
// no external probe unless the caller wires one in), never runs a shell, and
// accepts only the fixed commands below. Text from the cluster is passed
// through evidence.Safe before it is shown, so object names or messages
// cannot inject terminal escapes.
package console

import (
	"context"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Snapshot is one collection and its analysis.
type Snapshot struct {
	Bundle domain.Bundle
	// Report carries Findings, Incidents, Topology and Coverage.
	Report domain.Report
	Took   time.Duration
	// Notes are the collection's warnings (partial coverage, denied lists).
	Notes []string
	// Cluster names the cluster for people; empty fields are not shown.
	Cluster ClusterInfo
	// History is what the console's --db recorded about this snapshot's
	// incidents, by incident ID; nil without --db. An incident missing
	// from it was never recorded there, which is not proof it is new.
	History map[string]IncidentSeen
}

// IncidentSeen is one incident's record in the --db that 'k8g watch
// --db' and 'k8g incidents --db' write: the incident ID is the hash of
// the owning workload and its UID, so it is the same in every snapshot.
type IncidentSeen struct {
	FirstSeen, LastSeen time.Time
	Occurrences         int
	Lifecycle           string
}

// ClusterInfo is what people call a cluster, shown beside its ID: the
// kubeconfig cluster name and the Kubernetes version. The ID stays the
// identity K8G uses; these are display only.
type ClusterInfo struct {
	Name    string
	Version string
}

// Source supplies snapshots and investigations.
type Source interface {
	// Label names where evidence comes from: a context or a replay file.
	Label() string
	// Scope is the current namespace scope ("*" for all namespaces).
	Scope() string
	// SetScope changes the namespace scope for the next snapshot: one
	// namespace, a comma-separated list, or "all". It validates the value.
	SetScope(scope string) error
	Snapshot(ctx context.Context) (*Snapshot, error)
	// Investigate runs a bounded, read-only investigation of target
	// ([namespace/]kind/name) on snap.
	Investigate(ctx context.Context, snap *Snapshot, target string) (domain.Report, error)
}
