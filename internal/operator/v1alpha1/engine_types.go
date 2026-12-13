// Incident/Investigation/RemediationPlan are this project's second CRD
// family (see guardian_types.go/GuardianPolicy for the first): a genuinely
// active engine, not a projection of the CLI's own incidentstore/
// remediation.State. internal/operator's reconcilers for these types drive
// real investigation (internal/planner) and real remediation
// (internal/actionplan + internal/remediation) from Kubernetes objects
// directly, using each object's own persisted Status as the sole source of
// truth for restart-safety and duplicate-execution avoidance -- the exact
// same idiom GuardianPolicyReconciler already uses (an idempotent early
// return once Status already reflects the current Generation), extended
// here with a notion of a TERMINAL phase for objects whose reconciliation
// performs a real, one-shot side effect (Investigation's planner run,
// RemediationPlan's approve+execute) rather than just a stateless
// validation.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// EngineGroupName is deliberately a different, narrower group than
// GuardianPolicy's ("guardian.k8g.io"): GuardianPolicy is an admission
// policy document; Incident/Investigation/RemediationPlan are this
// engine's own operational objects. Both groups share the same Version
// and are registered into the same scheme by AddToScheme below, so a
// single operator process (see cmd/k8g-operator) reconciles both families.
const EngineGroupName = "k8g.io"

var EngineSchemeGroupVersion = schema.GroupVersion{Group: EngineGroupName, Version: Version}

// ResourceTarget identifies the one Kubernetes resource an Incident,
// Investigation or RemediationPlan concerns -- deliberately the same three
// fields (Namespace/Kind/Name) internal/actionplan.Build* and
// internal/planner's own target resolution already key on, so no new
// identification scheme is invented here.
type ResourceTarget struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	// ClusterRef names the cluster this target lives in, matching a name
	// in the operator's own --clusters-config (see
	// internal/operator.ClustersConfig); empty means whichever cluster
	// the operator treats as its default (the only cluster that exists
	// at all when --clusters-config is not set, preserving this project's
	// original single-cluster behavior unchanged). Deliberately a plain
	// name, not a credential or endpoint of its own -- credentials for
	// every cluster are supplied once, to the operator process itself, at
	// startup (see cmd/k8g-operator/main.go), never read live from an
	// arbitrary Secret a namespaced CR could reference; that would let
	// any principal able to create a RemediationPlan in one namespace
	// point this engine at credentials it was never meant to use.
	ClusterRef string `json:"clusterRef,omitempty"`
}

func (in *ResourceTarget) DeepCopyInto(out *ResourceTarget) { *out = *in }

// Incident phases. IncidentPhaseInvestigated and IncidentPhaseFailed are
// the only terminal phases for a given ObservedGeneration -- a spec change
// bumps Generation, which re-opens reconciliation for the new generation
// (see IncidentReconciler.Reconcile).
const (
	IncidentPhaseInvestigating = "Investigating"
	IncidentPhaseInvestigated  = "Investigated"
	IncidentPhaseFailed        = "Failed"
)

type IncidentSpec struct {
	Target ResourceTarget `json:"target"`
	// Reason is a free-text note from whoever created this Incident (a
	// human, or an external alert integration) about why this resource is
	// suspected of a problem -- advisory only, never consulted by
	// IncidentReconciler's own logic.
	Reason string `json:"reason,omitempty"`
}

type IncidentStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Phase              string `json:"phase,omitempty"`
	// InvestigationRef is the name of the child Investigation object this
	// Incident owns (see IncidentReconciler) -- always in the same
	// namespace as this Incident.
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
	// MaxSteps bounds planner.RunBounded's own compiled-probe budget (1 or
	// 2); zero means InvestigationReconciler's own default (2).
	MaxSteps int `json:"maxSteps,omitempty"`
}

// InvestigationSummary is a condensed, bounded view of the real
// planner.Result (domain.Investigation) InvestigationReconciler produces --
// deliberately NOT the full struct (which includes, among other things,
// every Hypothesis and InvestigationStep): a CRD Status is stored in etcd
// on every object and watched by every client, so it stays small and
// summary-shaped rather than mirroring a potentially large RCA result
// verbatim.
type InvestigationSummary struct {
	StopReason              string  `json:"stopReason,omitempty"`
	RunbookID               string  `json:"runbookID,omitempty"`
	HypothesesCount         int     `json:"hypothesesCount,omitempty"`
	StepsRun                int     `json:"stepsRun,omitempty"`
	TopHypothesis           string  `json:"topHypothesis,omitempty"`
	TopHypothesisConfidence float64 `json:"topHypothesisConfidence,omitempty"`
}

func (in *InvestigationSummary) DeepCopyInto(out *InvestigationSummary) { *out = *in }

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

// RemediationPlan phases. RemediationPhaseExecuted, RemediationPhaseFailed
// and RemediationPhaseRejected are all terminal for a given
// ObservedGeneration -- see RemediationPlanReconciler.Reconcile's own
// early-return gate, the central mechanism this whole CRD family exists
// for: once one of these is recorded for the CURRENT Generation, nothing
// -- not a requeue, not an operator restart, not a cache resync -- ever
// calls internal/remediation.Execute for this object again. A real re-
// attempt requires a human to edit Spec (bumping Generation), the same
// re-open semantics IncidentPhaseFailed/InvestigationPhaseFailed use.
const (
	RemediationPhaseExecuted = "Executed"
	RemediationPhaseFailed   = "Failed"
	RemediationPhaseRejected = "Rejected"
)

// RemediationPlanSpec is deliberately explicit about Operation (one of
// "restart", "scale-up", "fix-probe", "bump-memory-limit",
// "bump-cpu-request" -- the exact set internal/actionplan.Build/
// BuildRestart/BuildProbeFix/BuildBumpMemoryLimit/BuildBumpCPURequest
// already implement) rather than inferred from an Investigation's own
// Hypotheses: this project's planner is deliberately advisory-only (see
// internal/domain.Investigation's own doc comments), and deciding WHICH
// remediation fixes a given root cause is exactly the judgment call this
// project leaves to a human or to a Policy's own pre-approved
// Target.AutoRemediate list -- never auto-derived from RCA text.
type RemediationPlanSpec struct {
	Target ResourceTarget `json:"target"`
	// Operation is one of "restart", "scale-up", "fix-probe",
	// "bump-memory-limit", "bump-cpu-request".
	Operation string `json:"operation"`
	// Replicas is required only for "scale-up".
	Replicas int64 `json:"replicas,omitempty"`
	// ContainerName is required only for "fix-probe", "bump-memory-limit"
	// and "bump-cpu-request".
	ContainerName string `json:"containerName,omitempty"`
	// IncidentRef, if set, names the Incident (same namespace) this plan
	// addresses -- advisory cross-reference only, never consulted by
	// RemediationPlanReconciler's own authorization logic, which goes
	// entirely through internal/remediation.AutoApprove/Execute's own
	// Policy/Target.AutoRemediate/cooldown/budget machinery.
	IncidentRef string `json:"incidentRef,omitempty"`
}

type RemediationPlanStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Phase              string `json:"phase,omitempty"`
	// Digest is internal/actionplan.Digest(plan) for the plan this
	// reconciler drafted, present even when authorization or execution
	// failed, so a failed/rejected attempt is still independently
	// auditable against internal/remediation.State's own audit chain.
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
