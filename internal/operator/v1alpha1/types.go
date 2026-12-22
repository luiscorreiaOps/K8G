// Package v1alpha1 defines the operator's CRD types, with hand-written
// DeepCopy methods:
//
//   - GuardianPolicy (guardian.k8g.io): the guardian-webhook admission rule
//     set as a Kubernetes object.
//   - Incident, Investigation and RemediationPlan (k8g.io): objects whose
//     reconciliation runs an investigation or a remediation. Each object's
//     Status is the record that makes this restart-safe: once Status holds a
//     terminal Phase for the current Generation, the side effect is not
//     repeated.
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const GroupName = "guardian.k8g.io"
const Version = "v1alpha1"

var SchemeGroupVersion = schema.GroupVersion{Group: GroupName, Version: Version}

// AddToScheme registers both API groups (guardian.k8g.io and k8g.io) with
// scheme.
func AddToScheme(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(SchemeGroupVersion, &GuardianPolicy{}, &GuardianPolicyList{})
	metav1.AddToGroupVersion(scheme, SchemeGroupVersion)
	scheme.AddKnownTypes(EngineSchemeGroupVersion, &Incident{}, &IncidentList{}, &Investigation{}, &InvestigationList{}, &RemediationPlan{}, &RemediationPlanList{})
	metav1.AddToGroupVersion(scheme, EngineSchemeGroupVersion)
	return nil
}

// RuleSpec mirrors guardianwebhook.Rule field for field; matching semantics
// are defined there.
type RuleSpec struct {
	Name           string   `json:"name"`
	APIGroups      []string `json:"apiGroups,omitempty"`
	Resources      []string `json:"resources"`
	Operations     []string `json:"operations"`
	Namespaces     []string `json:"namespaces,omitempty"`
	Names          []string `json:"names,omitempty"`
	Subresources   []string `json:"subresources,omitempty"`
	Users          []string `json:"users,omitempty"`
	Groups         []string `json:"groups,omitempty"`
	DiffPredicates []string `json:"diffPredicates,omitempty"`
	Reason         string   `json:"reason"`
}

type GuardianPolicySpec struct {
	Version string     `json:"version,omitempty"`
	Rules   []RuleSpec `json:"rules"`
}

// GuardianPolicyStatus is written by the reconciler. Valid/Message/RuleCount
// come from guardianwebhook.ValidatePolicy, the same validation the
// standalone webhook applies to its policy file.
type GuardianPolicyStatus struct {
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	Valid              bool   `json:"valid"`
	Message            string `json:"message,omitempty"`
	RuleCount          int    `json:"ruleCount"`
}

type GuardianPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              GuardianPolicySpec   `json:"spec,omitempty"`
	Status            GuardianPolicyStatus `json:"status,omitempty"`
}

type GuardianPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []GuardianPolicy `json:"items"`
}

func (in *RuleSpec) DeepCopyInto(out *RuleSpec) {
	*out = *in
	if in.APIGroups != nil {
		out.APIGroups = append([]string(nil), in.APIGroups...)
	}
	if in.Resources != nil {
		out.Resources = append([]string(nil), in.Resources...)
	}
	if in.Operations != nil {
		out.Operations = append([]string(nil), in.Operations...)
	}
	if in.Namespaces != nil {
		out.Namespaces = append([]string(nil), in.Namespaces...)
	}
	if in.Names != nil {
		out.Names = append([]string(nil), in.Names...)
	}
	if in.Subresources != nil {
		out.Subresources = append([]string(nil), in.Subresources...)
	}
	if in.Users != nil {
		out.Users = append([]string(nil), in.Users...)
	}
	if in.Groups != nil {
		out.Groups = append([]string(nil), in.Groups...)
	}
	if in.DiffPredicates != nil {
		out.DiffPredicates = append([]string(nil), in.DiffPredicates...)
	}
}

func (in *GuardianPolicySpec) DeepCopyInto(out *GuardianPolicySpec) {
	*out = *in
	if in.Rules != nil {
		out.Rules = make([]RuleSpec, len(in.Rules))
		for i := range in.Rules {
			in.Rules[i].DeepCopyInto(&out.Rules[i])
		}
	}
}

func (in *GuardianPolicyStatus) DeepCopyInto(out *GuardianPolicyStatus) { *out = *in }

func (in *GuardianPolicy) DeepCopyInto(out *GuardianPolicy) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	in.Spec.DeepCopyInto(&out.Spec)
	out.Status = in.Status
}

func (in *GuardianPolicy) DeepCopy() *GuardianPolicy {
	if in == nil {
		return nil
	}
	out := new(GuardianPolicy)
	in.DeepCopyInto(out)
	return out
}

func (in *GuardianPolicy) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}

func (in *GuardianPolicyList) DeepCopyInto(out *GuardianPolicyList) {
	*out = *in
	out.TypeMeta = in.TypeMeta
	in.ListMeta.DeepCopyInto(&out.ListMeta)
	if in.Items != nil {
		out.Items = make([]GuardianPolicy, len(in.Items))
		for i := range in.Items {
			in.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
}

func (in *GuardianPolicyList) DeepCopy() *GuardianPolicyList {
	if in == nil {
		return nil
	}
	out := new(GuardianPolicyList)
	in.DeepCopyInto(out)
	return out
}

func (in *GuardianPolicyList) DeepCopyObject() runtime.Object {
	if c := in.DeepCopy(); c != nil {
		return c
	}
	return nil
}
