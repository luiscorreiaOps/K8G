package guardianwebhook

import (
	"context"
	"fmt"
	"sort"

	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// PolicyCRDReader is the client surface LoadPolicyFromCRD needs, satisfied
// by a controller-runtime client.Client.
type PolicyCRDReader interface {
	Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error
}

// LoadPolicyFromCRD reads the named GuardianPolicy, converts its spec to a
// Policy and validates it like LoadPolicy, so a malformed spec is a load
// failure regardless of what the operator's reconciler reported. The
// conversion duplicates internal/operator's toWebhookPolicy because
// importing it would create a cycle.
func LoadPolicyFromCRD(ctx context.Context, c PolicyCRDReader, namespace, name string) (Policy, error) {
	var obj guardianv1alpha1.GuardianPolicy
	if err := c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, &obj); err != nil {
		return Policy{}, err
	}
	rules := make([]Rule, len(obj.Spec.Rules))
	for i, r := range obj.Spec.Rules {
		rules[i] = Rule{
			Name:           r.Name,
			APIGroups:      r.APIGroups,
			Resources:      r.Resources,
			Operations:     r.Operations,
			Namespaces:     r.Namespaces,
			Names:          r.Names,
			Subresources:   r.Subresources,
			Users:          r.Users,
			Groups:         r.Groups,
			DiffPredicates: r.DiffPredicates,
			Reason:         r.Reason,
		}
	}
	p := Policy{Version: obj.Spec.Version, Rules: rules}
	if problems := ValidatePolicy(p); len(problems) > 0 {
		sort.Strings(problems)
		return p, fmt.Errorf("invalid policy in GuardianPolicy %s/%s: %v", namespace, name, problems)
	}
	return p, nil
}
