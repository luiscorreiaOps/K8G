package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// EngineGroupName is the group of the operational objects
// (Incident/Investigation/RemediationPlan), separate from GuardianPolicy's
// admission-policy group. Both share Version and AddToScheme.
const EngineGroupName = "k8g.io"

var EngineSchemeGroupVersion = schema.GroupVersion{Group: EngineGroupName, Version: Version}

// ResourceTarget identifies the Kubernetes resource an Incident,
// Investigation or RemediationPlan concerns.
type ResourceTarget struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	// ClusterRef names a cluster in the operator's --clusters-config; empty
	// means the default cluster. It is only a name: credentials are given to
	// the operator at startup and never read from a Secret a namespaced CR
	// could reference, which would let anyone able to create a
	// RemediationPlan point the engine at other credentials.
	ClusterRef string `json:"clusterRef,omitempty"`
}

func (in *ResourceTarget) DeepCopyInto(out *ResourceTarget) { *out = *in }

// Incident phases. Investigated and Failed are terminal for an
// ObservedGeneration; a spec change bumps Generation and reopens
// reconciliation.
const (
	IncidentPhaseInvestigating = "Investigating"
	IncidentPhaseInvestigated  = "Investigated"
	IncidentPhaseFailed        = "Failed"
)

type IncidentSpec struct {
	Target ResourceTarget `json:"target"`
	// Reason is a free-text note from the creator (a human or an alert
	// integration). Informational only; the reconciler ignores it.
	Reason string `json:"reason,omitempty"`
}

type IncidentStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Phase              string `json:"phase,omitempty"`
	// InvestigationRef names the owned child Investigation, in the same
	// namespace.
	InvestigationRef string `json:"investigationRef,omitempty"`
	Message          string `json:"message,omitempty"`
}

type Incident struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              IncidentSpec   `json:"spec,omitempty"`
	Status            IncidentStatus `json:"status,omitempty"`
}

type IncidentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Incident `json:"items"`
}

// Investigation phases: InvestigationPhaseCompleted and
// InvestigationPhaseFailed are terminal for a given ObservedGeneration.
const (
	InvestigationPhaseCompleted = "Completed"
	InvestigationPhaseFailed    = "Failed"
)

type InvestigationSpec struct {
	Target ResourceTarget `json:"target"`
	// MaxSteps is the planner's probe budget: 1-2, or 1-3 when telemetry
	// probes are configured. Zero means 2.
	MaxSteps int `json:"maxSteps,omitempty"`
}

// InvestigationSummary is a bounded summary of the planner result. The full
// result (every Hypothesis and step) is not stored because Status lives in
// etcd and is sent to every watcher.
type InvestigationSummary struct {
	StopReason              string  `json:"stopReason,omitempty"`
	RunbookID               string  `json:"runbookID,omitempty"`
	HypothesesCount         int     `json:"hypothesesCount,omitempty"`
	StepsRun                int     `json:"stepsRun,omitempty"`
	TopHypothesis           string  `json:"topHypothesis,omitempty"`
	TopHypothesisConfidence float64 `json:"topHypothesisConfidence,omitempty"`
	// ExternalProbes records each telemetry probe (Loki, Prometheus, Tempo)
	// the investigation queried, when the operator has any configured.
	ExternalProbes []ProbeSummary `json:"externalProbes,omitempty"`
}

// ProbeSummary is one telemetry probe's outcome: how many results it
// returned, or why it failed. The results themselves stay out of the Status.
type ProbeSummary struct {
	Probe   string `json:"probe"`
	Results int    `json:"results"`
	Error   string `json:"error,omitempty"`
}

func (in *InvestigationSummary) DeepCopyInto(out *InvestigationSummary) {
	*out = *in
	if in.ExternalProbes != nil {
		out.ExternalProbes = append([]ProbeSummary(nil), in.ExternalProbes...)
	}
}

type InvestigationStatus struct {
	ObservedGeneration int64                `json:"observedGeneration,omitempty"`
	Phase              string               `json:"phase,omitempty"`
	Summary            InvestigationSummary `json:"summary,omitempty"`
	Message            string               `json:"message,omitempty"`
	CompletedAt        *metav1.Time         `json:"completedAt,omitempty"`
}

type Investigation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              InvestigationSpec   `json:"spec,omitempty"`
	Status            InvestigationStatus `json:"status,omitempty"`
}

type InvestigationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Investigation `json:"items"`
}

// RemediationPlan phases. Executed, Failed and Rejected are terminal for an
// ObservedGeneration: once recorded, no requeue, restart or resync calls
// remediation.Execute for that generation again. Retrying requires editing
// Spec, which bumps Generation.
const (
	RemediationPhaseExecuted = "Executed"
	RemediationPhaseFailed   = "Failed"
	RemediationPhaseRejected = "Rejected"
)

// RemediationPlanSpec names the Operation explicitly instead of deriving it
// from an Investigation: the planner is advisory, and choosing a remediation
// is left to a human or to the Policy's pre-approved Target.AutoRemediate
// list.
type RemediationPlanSpec struct {
	Target ResourceTarget `json:"target"`
	// Operation is one of "restart", "scale-up", "fix-probe",
	// "bump-memory-limit", "bump-cpu-request", "bump-memory-request" or
	// "raise-hpa-max" (Target.Kind HorizontalPodAutoscaler).
	Operation string `json:"operation"`
	// Replicas is required only for "scale-up".
	Replicas int64 `json:"replicas,omitempty"`
	// ContainerName is required only for "fix-probe", "bump-memory-limit",
	// "bump-cpu-request" and "bump-memory-request".
	ContainerName string `json:"containerName,omitempty"`
	// IncidentRef optionally names the Incident (same namespace) this plan
	// addresses. Informational only; authorization is decided by
	// remediation.AutoApprove.
	IncidentRef string `json:"incidentRef,omitempty"`
}

type RemediationPlanStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Phase              string `json:"phase,omitempty"`
	// Digest is actionplan.Digest of the drafted plan, recorded even when
	// approval or execution failed so the attempt can be matched against the
	// remediation.State audit chain.
	Digest     string       `json:"digest,omitempty"`
	ExecutedAt *metav1.Time `json:"executedAt,omitempty"`
	Message    string       `json:"message,omitempty"`
}

type RemediationPlan struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              RemediationPlanSpec   `json:"spec,omitempty"`
	Status            RemediationPlanStatus `json:"status,omitempty"`
}

type RemediationPlanList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []RemediationPlan `json:"items"`
}

func (in *IncidentSpec) DeepCopyInto(out *IncidentSpec) {
	*out = *in
	in.Target.DeepCopyInto(&out.Target)
}
func (in *IncidentStatus) DeepCopyInto(out *IncidentStatus) { *out = *in }
func (in *Incident) DeepCopyInto(out *Incident) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	out.Status = in.Status
}
func (in *Incident) DeepCopy() *Incident {
	if in == nil {
		return nil
	}
	out := new(Incident)
	in.DeepCopyInto(out)
	return out
}
func (in *Incident) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
func (in *IncidentList) DeepCopyInto(out *IncidentList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]Incident, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *IncidentList) DeepCopy() *IncidentList {
	if in == nil {
		return nil
	}
	out := new(IncidentList)
	in.DeepCopyInto(out)
	return out
}
func (in *IncidentList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *InvestigationSpec) DeepCopyInto(out *InvestigationSpec) {
	*out = *in
	in.Target.DeepCopyInto(&out.Target)
}
func (in *InvestigationStatus) DeepCopyInto(out *InvestigationStatus) {
	*out = *in
	in.Summary.DeepCopyInto(&out.Summary)
	if in.CompletedAt != nil {
		out.CompletedAt = in.CompletedAt.DeepCopy()
	}
}
func (in *Investigation) DeepCopyInto(out *Investigation) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}
func (in *Investigation) DeepCopy() *Investigation {
	if in == nil {
		return nil
	}
	out := new(Investigation)
	in.DeepCopyInto(out)
	return out
}
func (in *Investigation) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
func (in *InvestigationList) DeepCopyInto(out *InvestigationList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]Investigation, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *InvestigationList) DeepCopy() *InvestigationList {
	if in == nil {
		return nil
	}
	out := new(InvestigationList)
	in.DeepCopyInto(out)
	return out
}
func (in *InvestigationList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *RemediationPlanSpec) DeepCopyInto(out *RemediationPlanSpec) {
	*out = *in
	in.Target.DeepCopyInto(&out.Target)
}
func (in *RemediationPlanStatus) DeepCopyInto(out *RemediationPlanStatus) {
	*out = *in
	if in.ExecutedAt != nil {
		out.ExecutedAt = in.ExecutedAt.DeepCopy()
	}
}
func (in *RemediationPlan) DeepCopyInto(out *RemediationPlan) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	in.Status.DeepCopyInto(&out.Status)
}
func (in *RemediationPlan) DeepCopy() *RemediationPlan {
	if in == nil {
		return nil
	}
	out := new(RemediationPlan)
	in.DeepCopyInto(out)
	return out
}
func (in *RemediationPlan) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
func (in *RemediationPlanList) DeepCopyInto(out *RemediationPlanList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]RemediationPlan, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}
func (in *RemediationPlanList) DeepCopy() *RemediationPlanList {
	if in == nil {
		return nil
	}
	out := new(RemediationPlanList)
	in.DeepCopyInto(out)
	return out
}
func (in *RemediationPlanList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
