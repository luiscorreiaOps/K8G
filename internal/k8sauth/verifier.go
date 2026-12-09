// Package k8sauth authenticates a bearer token as a real, currently-valid
// Kubernetes identity (via the TokenReview API) and -- critically --
// separately authorizes that identity for this process's own read scope
// (via SubjectAccessReview). Authentication alone would NOT be safe to
// wire in as a drop-in replacement for a shared static token: every server
// mode this project ships always collects using its OWN ServiceAccount
// regardless of who is calling, so without the SubjectAccessReview check,
// ANY currently-valid Kubernetes credential in the whole cluster -- even
// one with zero RBAC grants of its own -- would gain this process's own,
// potentially much broader, read access. That is a confused-deputy
// privilege escalation, not a security improvement. Verify refuses to
// authenticate a caller it has not also separately confirmed is itself
// authorized to read Pods in this process's own configured namespace.
package k8sauth

import (
	"context"
	"errors"
	"fmt"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Verifier wraps a real Kubernetes clientset. Namespace is this process's
// own configured read scope ("" means cluster-wide, matching
// --all-namespaces) -- never the caller-supplied value, since the whole
// point is confirming the CALLER is independently authorized for the
// SAME scope this process itself was already configured to read.
type Verifier struct {
	Client    kubernetes.Interface
	Namespace string
}

func New(client kubernetes.Interface, namespace string) (*Verifier, error) {
	if client == nil {
		return nil, errors.New("k8sauth: a Kubernetes client is required")
	}
	return &Verifier{Client: client, Namespace: namespace}, nil
}

// Verify authenticates token as a real Kubernetes identity via
// TokenReview, then authorizes that exact identity (including its UID,
// groups and any authenticator-supplied extra attributes -- never just
// its username, which is not by itself a stable or sufficient subject)
// via SubjectAccessReview for "get pods" in v.Namespace. Returns the
// authenticated username on success; any failure at either step is
// returned as a plain error with no distinction exposed to the caller
// between "not authenticated" and "authenticated but not authorized" --
// that distinction is not this project's to leak to an untrusted caller.
func (v *Verifier) Verify(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", errors.New("k8sauth: empty token")
	}
	review, err := v.Client.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("k8sauth: token review failed: %w", err)
	}
	if review.Status.Error != "" {
		return "", fmt.Errorf("k8sauth: token review error: %s", review.Status.Error)
	}
	if !review.Status.Authenticated {
		return "", errors.New("k8sauth: not a currently-valid Kubernetes identity")
	}
	user := review.Status.User
	if user.Username == "" {
		return "", errors.New("k8sauth: token review returned no username")
	}
	sar, err := v.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user.Username,
			UID:    user.UID,
			Groups: user.Groups,
			Extra:  convertExtra(user.Extra),
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: v.Namespace,
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("k8sauth: subject access review failed: %w", err)
	}
	if !sar.Status.Allowed {
		return "", fmt.Errorf("k8sauth: identity %q is not independently authorized to read pods in namespace %q", user.Username, v.Namespace)
	}
	return user.Username, nil
}

func convertExtra(in map[string]authenticationv1.ExtraValue) map[string]authorizationv1.ExtraValue {
	if in == nil {
		return nil
	}
	out := make(map[string]authorizationv1.ExtraValue, len(in))
	for k, v := range in {
		out[k] = authorizationv1.ExtraValue(v)
	}
	return out
}
