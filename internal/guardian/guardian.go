// Package guardian implements the OBSERVATION layer only of the master
// spec's Runtime Guardian (section 10): it compares two same-scope snapshots
// and reports risky-looking changes as signals. It never blocks, denies or
// mutates anything, has no admission path and no kill switch -- it can only
// ever report "detected", matching the spec's explicit distinction between
// enforcement and observation.
//
// Detect's detection is bounded by what the read-only evidence schema
// already captures: desired/available replica counts, resource presence,
// and each Pod's own spec -- hostNetwork/hostPID/hostIPC, hostPath volumes,
// container privileged mode and a small deny-list of dangerous added
// capabilities.
//
// DetectFromAudit (audit.go) covers the signals from spec 10.2 that
// genuinely cannot be built from Kubernetes API objects alone -- RBAC rule
// changes, impersonation, exec/attach/port-forward, sensitive Secret access
// and ServiceAccount token issuance -- plus denied attempts at any of them,
// since those only ever appear in the API server's own audit log. Reading
// an operator-supplied audit log FILE is a deliberate, narrow exception to
// this project's "API client only" design: see audit.go's own doc comment
// for exactly what is and is not implied by that exception.
package guardian

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

type Signal struct {
	ID           string              `json:"id"`
	Category     string              `json:"category"`
	Status       string              `json:"status"`
	Resource     *domain.ResourceRef `json:"resource,omitempty"`
	Explanation  string              `json:"explanation"`
	EvidenceRefs []string            `json:"evidenceRefs,omitempty"`
	// DetectedAt is the source event's own timestamp, when the source
	// carries one in a structured (not just prose-embedded) form -- Falco
	// and Tetragon signals always set it; Detect/DetectFromAudit leave it
	// nil, since Correlate (correlate.go) only needs it on the sources it
	// is actually meant to tie together. Optional and omitted from JSON
	// when nil, so adding it here is not a breaking change to any existing
	// consumer of this struct's shape.
	DetectedAt *time.Time `json:"detectedAt,omitempty"`
}

var scalableKinds = map[string]bool{"deployment": true, "statefulset": true}
var trackedKinds = map[string]bool{"pod": true, "deployment": true, "statefulset": true, "daemonset": true, "service": true}

// templatedWorkloadKinds are the controller kinds whose own pod template
// (collect/kubernetes.Normalize's "spec.template.spec") can itself be
// edited to request host namespace access, a hostPath volume, privileged
// mode or a dangerous added capability -- the "workload-template-
// security-escalated" check below.
var templatedWorkloadKinds = map[string]bool{"deployment": true, "statefulset": true, "daemonset": true}

// Detect compares two bundles of the same cluster/namespace scope. Both must
// already be validated evidence (callers already validate before analysis
// elsewhere in this codebase); Detect does not re-collect or re-authorize
// anything.
func Detect(before, after domain.Bundle) ([]Signal, error) {
	if before.Cluster == "" || before.Cluster != after.Cluster || before.ClusterIdentity != after.ClusterIdentity || before.Namespace != after.Namespace {
		return nil, errors.New("snapshots must share cluster identity and namespace scope")
	}
	if after.CollectedAt.Before(before.CollectedAt) {
		return nil, errors.New("after snapshot predates before snapshot")
	}
	beforeByKey := map[string]domain.Evidence{}
	for _, e := range before.Evidence {
		beforeByKey[e.Observation.Ref.Key()] = e
	}
	afterByKey := map[string]domain.Evidence{}
	for _, e := range after.Evidence {
		afterByKey[e.Observation.Ref.Key()] = e
	}
	var signals []Signal
	for key, b := range beforeByKey {
		kind := strings.ToLower(b.Observation.Ref.Kind)
		if !scalableKinds[kind] {
			continue
		}
		a, ok := afterByKey[key]
		if !ok || b.Observation.Desired <= 0 || a.Observation.Desired != 0 {
			continue
		}
		signals = append(signals, Signal{
			ID:           domain.Hash([]string{"guardian", "scale-to-zero", key}),
			Category:     "scale-to-zero",
			Status:       "detected",
			Resource:     &a.Observation.Ref,
			Explanation:  fmt.Sprintf("%s desired replica count changed from %d to 0 between snapshots; could be an intentional scale-down, an incident, or an unauthorized change -- inspect before treating as either", b.Observation.Ref.Kind, b.Observation.Desired),
			EvidenceRefs: []string{b.ID, a.ID},
		})
	}
	for key, a := range afterByKey {
		if strings.ToLower(a.Observation.Ref.Kind) != "pod" || !a.Observation.RiskySecurityContext {
			continue
		}
		if _, existedBefore := beforeByKey[key]; existedBefore {
			continue
		}
		signals = append(signals, Signal{
			ID:           domain.Hash([]string{"guardian", "privileged-pod-appeared", key}),
			Category:     "privileged-pod-appeared",
			Status:       "detected",
			Resource:     &a.Observation.Ref,
			Explanation:  fmt.Sprintf("newly observed Pod %s requests host namespace access, a hostPath volume, privileged mode or a dangerous added capability -- could be a legitimate system/CNI/monitoring workload or an unauthorized escalation; inspect before treating as either", a.Observation.Ref.Name),
			EvidenceRefs: []string{a.ID},
		})
	}
	// Unlike privileged-pod-appeared (a genuinely NEW Pod, new UID), this
	// compares the SAME Deployment/StatefulSet/DaemonSet object (key
	// includes UID) across both snapshots: its own pod template going
	// from safe to risky is detected the moment it is edited, not only
	// once new Pods eventually roll out from it -- which might never
	// happen at all (0 replicas, a paused or stuck rollout) while the
	// dangerous template already sits declared and ready to spawn one
	// the instant it can.
	for key, a := range afterByKey {
		if !templatedWorkloadKinds[strings.ToLower(a.Observation.Ref.Kind)] || !a.Observation.RiskySecurityContext {
			continue
		}
		b, existedBefore := beforeByKey[key]
		if !existedBefore || b.Observation.RiskySecurityContext {
			continue
		}
		signals = append(signals, Signal{
			ID:           domain.Hash([]string{"guardian", "workload-template-security-escalated", key}),
			Category:     "workload-template-security-escalated",
			Status:       "detected",
			Resource:     &a.Observation.Ref,
			Explanation:  fmt.Sprintf("%s %s's own pod template now requests host namespace access, a hostPath volume, privileged mode or a dangerous added capability, which it did not at the prior snapshot -- could be a legitimate change or an unauthorized escalation; inspect before treating as either. Detected from the template itself, independent of whether any Pod has rolled out from it yet.", a.Observation.Ref.Kind, a.Observation.Ref.Name),
			EvidenceRefs: []string{b.ID, a.ID},
		})
	}
	disappeared, trackedBefore := 0, 0
	for key, b := range beforeByKey {
		if !trackedKinds[strings.ToLower(b.Observation.Ref.Kind)] {
			continue
		}
		trackedBefore++
		if _, ok := afterByKey[key]; !ok {
			disappeared++
		}
	}
	// The ratio heuristic only means anything over a large-enough population;
	// with fewer than 4 tracked resources a single churn event would
	// otherwise look like "half the namespace vanished".
	if trackedBefore > 0 {
		ratio := float64(disappeared) / float64(trackedBefore)
		if disappeared >= 5 || (trackedBefore >= 4 && ratio >= 0.5) {
			signals = append(signals, Signal{
				ID:          domain.Hash([]string{"guardian", "mass-disappearance", before.Namespace, after.CollectedAt.String()}),
				Category:    "mass-resource-disappearance",
				Status:      "detected",
				Explanation: fmt.Sprintf("%d of %d previously observed Pods/workloads/Services are no longer observed in this namespace between snapshots; this can be deletion, relabeling, RBAC loss or a namespace teardown -- not necessarily malicious, but worth a human looking at it", disappeared, trackedBefore),
			})
		}
	}
	sort.Slice(signals, func(i, j int) bool { return signals[i].ID < signals[j].ID })
	return signals, nil
}
