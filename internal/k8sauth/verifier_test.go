package k8sauth

import (
	"context"
	"testing"

	authenticationv1 "k8s.io/api/authentication/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func fakeTokenReview(client *fake.Clientset, authenticated bool, user authenticationv1.UserInfo, reviewErr string) {
	client.PrependReactor("create", "tokenreviews", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: authenticated, User: user, Error: reviewErr}}, nil
	})
}

func fakeSubjectAccessReview(client *fake.Clientset, allowed bool, wantUser string) {
	client.PrependReactor("create", "subjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		create := action.(ktesting.CreateAction)
		sar := create.GetObject().(*authorizationv1.SubjectAccessReview)
		if wantUser != "" && sar.Spec.User != wantUser {
			return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: false}}, nil
		}
		if sar.Spec.ResourceAttributes == nil || sar.Spec.ResourceAttributes.Verb != "get" || sar.Spec.ResourceAttributes.Resource != "pods" {
			return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: false}}, nil
		}
		return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: allowed}}, nil
	})
}

func TestNewRequiresAClient(t *testing.T) {
	if _, err := New(nil, "demo"); err == nil {
		t.Fatal("expected a nil client to be rejected")
	}
}

func TestVerifyRejectsEmptyToken(t *testing.T) {
	v, err := New(fake.NewClientset(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), ""); err == nil {
		t.Fatal("expected an empty token to be rejected")
	}
}

func TestVerifySucceedsWhenAuthenticatedAndAuthorized(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, true, authenticationv1.UserInfo{Username: "system:serviceaccount:demo:reader", UID: "u-1", Groups: []string{"system:serviceaccounts"}}, "")
	fakeSubjectAccessReview(client, true, "system:serviceaccount:demo:reader")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	user, err := v.Verify(context.Background(), "real-looking-token")
	if err != nil {
		t.Fatal(err)
	}
	if user != "system:serviceaccount:demo:reader" {
		t.Fatalf("unexpected username: %s", user)
	}
}

func TestVerifyRejectsUnauthenticatedToken(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, false, authenticationv1.UserInfo{}, "")
	fakeSubjectAccessReview(client, true, "")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "garbage-token"); err == nil {
		t.Fatal("expected an unauthenticated token to be rejected")
	}
}

func TestVerifyRejectsTokenReviewError(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, true, authenticationv1.UserInfo{Username: "whoever"}, "webhook unavailable")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "token"); err == nil {
		t.Fatal("expected a TokenReview-reported error to be rejected even if Authenticated is true")
	}
}

// This is the test that matters most: a token that genuinely belongs to a
// real, currently-valid Kubernetes identity must still be rejected if that
// identity is not independently authorized to read Pods in this process's
// own namespace -- otherwise any valid credential anywhere in the cluster
// (even a totally unrelated, unprivileged one) would inherit this
// process's own, potentially much broader, read access.
func TestVerifyRejectsAuthenticatedButUnauthorizedIdentity(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, true, authenticationv1.UserInfo{Username: "system:serviceaccount:other-namespace:unrelated-pod"}, "")
	fakeSubjectAccessReview(client, false, "")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "a-real-but-unprivileged-token"); err == nil {
		t.Fatal("expected an authenticated-but-unauthorized identity to be rejected")
	}
}

func TestVerifyRejectsTokenReviewWithNoUsername(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, true, authenticationv1.UserInfo{}, "")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "token"); err == nil {
		t.Fatal("expected a TokenReview with no username to be rejected")
	}
}

func TestVerifyChecksAuthorizationForThisProcessOwnNamespaceNotTheCallers(t *testing.T) {
	client := fake.NewClientset()
	fakeTokenReview(client, true, authenticationv1.UserInfo{Username: "system:serviceaccount:demo:reader"}, "")
	client.PrependReactor("create", "subjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		create := action.(ktesting.CreateAction)
		sar := create.GetObject().(*authorizationv1.SubjectAccessReview)
		if sar.Spec.ResourceAttributes.Namespace != "demo" {
			t.Fatalf("expected the SubjectAccessReview to check this process's own namespace 'demo', got %q", sar.Spec.ResourceAttributes.Namespace)
		}
		return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: true}}, nil
	})
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), "token"); err != nil {
		t.Fatal(err)
	}
}
