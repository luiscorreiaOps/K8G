// Package k8sauth authenticates a bearer token through the TokenReview API
// and then authorizes that identity through SubjectAccessReview. The
// authorization step is required: server modes always collect with their own
// ServiceAccount, so authentication alone would let any valid cluster
// credential borrow this process's read access (a confused deputy). Verify
// therefore also requires the caller to be allowed to read Pods in this
// process's configured namespace.
package k8sauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Verifier checks bearer tokens against the Kubernetes API. Namespace is
// this process's configured read scope ("" means cluster-wide, a
// comma-separated list means each of those namespaces), never a
// caller-supplied value, so the caller is checked against the same scope the
// process reads.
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

// Verify authenticates token via TokenReview, then authorizes the full
// identity (username, UID, groups and extra attributes) via
// SubjectAccessReview for "get pods" in v.Namespace, and in every namespace
// of a list: a response can carry data from any of them, so one denial
// rejects the caller. It returns the username
// on success. The error text says which step failed, so callers should not
// pass it on to an untrusted client.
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
	namespaces := domain.SplitNamespaces(v.Namespace)
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}
	for _, namespace := range namespaces {
		sar, err := v.Client.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User:   user.Username,
				UID:    user.UID,
				Groups: user.Groups,
				Extra:  convertExtra(user.Extra),
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: namespace,
					Verb:      "get",
					Resource:  "pods",
				},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			return "", fmt.Errorf("k8sauth: subject access review failed: %w", err)
		}
		if !sar.Status.Allowed {
			return "", fmt.Errorf("k8sauth: identity %q is not independently authorized to read pods in namespace %q", user.Username, namespace)
		}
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
