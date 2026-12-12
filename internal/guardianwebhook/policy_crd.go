package guardianwebhook

import (
	"context"
	"fmt"
	"sort"

	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// PolicyCRDReader is the minimal client surface LoadPolicyFromCRD needs --
// satisfied by a real sigs.k8s.io/controller-runtime/pkg/client.Client in
// production and a fake in tests. Building that real client (in-cluster
// config, scheme registration) is left to the CLI layer, the same way
// LoadPolicy leaves getting the policy file onto disk to its caller.
type PolicyCRDReader interface {
	Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error
}

// LoadPolicyFromCRD reads one specific, named GuardianPolicy object --
// this is the connection FALTA.md's "the CRD is only ever validated and
// given a status" gap calls for: the exact same object
// internal/operator's GuardianPolicyReconciler already validates and
// reports Status for, now also readable as the LIVE policy this webhook
// actually enforces, instead of those two systems only ever agreeing by
// coincidence. Converts GuardianPolicySpec to Policy field for field (the
// same mapping internal/operator/controller.go's unexported
// toWebhookPolicy does for Status purposes; duplicated here rather than
// imported because internal/operator already imports this package, so
// the reverse import would cycle) and runs it through the exact same
// ValidatePolicy the file-based LoadPolicy already does, so a malformed
// CRD Spec is reported as a load failure here too -- never silently
// enforced as-is just because some other process's Reconcile has not
// run yet or disagrees.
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
