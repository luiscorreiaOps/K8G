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
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"golang.org/x/time/rate"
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

	once     sync.Once
	reviews  *rate.Limiter
	inFlight chan struct{}
	mu       sync.Mutex
	allowed  map[[sha256.Size]byte]allowedIdentity
}

// An unauthenticated client chooses the bearer token, so every request with
// a fresh random token would otherwise become a TokenReview and a
// SubjectAccessReview against the API server, spending this process's own
// API priority-and-fairness share. Reviews are therefore rate-limited and
// bounded in flight; an identity that passed both is remembered for
// allowedTTL, so its own requests do not compete with that budget.
const (
	reviewsPerSecond = 5
	reviewBurst      = 20
	maxInFlight      = 4
	maxTokenBytes    = 16 << 10
	allowedTTL       = 10 * time.Second
	maxAllowed       = 512
)

type allowedIdentity struct {
	username string
	expires  time.Time
}

// ErrReviewBudget is returned, without contacting the API server, when the
// review rate or concurrency budget is spent.
var ErrReviewBudget = errors.New("k8sauth: token review budget exhausted")

func (v *Verifier) init() {
	v.once.Do(func() {
		v.reviews = rate.NewLimiter(reviewsPerSecond, reviewBurst)
		v.inFlight = make(chan struct{}, maxInFlight)
		v.allowed = map[[sha256.Size]byte]allowedIdentity{}
	})
}

func (v *Verifier) remembered(key [sha256.Size]byte, now time.Time) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	a, ok := v.allowed[key]
	if !ok || now.After(a.expires) {
		delete(v.allowed, key)
		return "", false
	}
	return a.username, true
}

func (v *Verifier) remember(key [sha256.Size]byte, username string, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.allowed) >= maxAllowed {
		for k, a := range v.allowed {
			if now.After(a.expires) {
				delete(v.allowed, k)
			}
		}
		if len(v.allowed) >= maxAllowed {
			return
		}
	}
	v.allowed[key] = allowedIdentity{username: username, expires: now.Add(allowedTTL)}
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
	if len(token) > maxTokenBytes {
		return "", errors.New("k8sauth: token too large")
	}
	v.init()
	key := sha256.Sum256([]byte(token))
	if username, ok := v.remembered(key, time.Now()); ok {
		return username, nil
	}
	if !v.reviews.Allow() {
		return "", ErrReviewBudget
	}
	select {
	case v.inFlight <- struct{}{}:
		defer func() { <-v.inFlight }()
	default:
		return "", ErrReviewBudget
	}
	username, err := v.review(ctx, token)
	if err != nil {
		return "", err
	}
	v.remember(key, username, time.Now())
	return username, nil
}

func (v *Verifier) review(ctx context.Context, token string) (string, error) {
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
