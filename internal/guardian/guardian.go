// Package guardian implements the observation layer of the Runtime
// Guardian: it reports risky-looking changes as signals with status
// "detected" and never blocks or mutates anything (enforcement lives in
// internal/guardianwebhook).
//
// Detect compares two snapshots using what the evidence schema captures:
// replica counts, resource presence, and Pod or pod-template security
// settings (host namespaces, hostPath, privileged, dangerous capabilities).
// DetectFromAudit, DetectFromFalco and DetectFromTetragon read
// operator-supplied log files for signals the Kubernetes API cannot show
// (see audit.go). Correlate groups signals by resource and time.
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
	// DetectedAt is the source event's own timestamp when the source
	// carries one in structured form (Falco, Tetragon and audit events);
	// Detect leaves it nil. Correlate uses it with Resource to group
	// signals about the same object.
	DetectedAt *time.Time `json:"detectedAt,omitempty"`
}

var scalableKinds = map[string]bool{"deployment": true, "statefulset": true}
var trackedKinds = map[string]bool{"pod": true, "deployment": true, "statefulset": true, "daemonset": true, "service": true}

// templatedWorkloadKinds are the controllers whose pod template is checked
// by "workload-template-security-escalated".
var templatedWorkloadKinds = map[string]bool{"deployment": true, "statefulset": true, "daemonset": true}

// Detect compares two bundles of the same cluster and namespace scope.
// Both must already be validated.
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
	// Compare the same workload (key includes UID) across snapshots so a
	// template turning risky is caught when edited, even if no Pod rolls
	// out (0 replicas, paused or stuck rollout).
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
