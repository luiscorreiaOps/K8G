package k8sauth

import (
	"context"
	"fmt"
	"strings"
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

// A valid identity without its own permission to read Pods in the
// configured namespace must be rejected; otherwise any cluster credential
// would inherit this process's read access.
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

// TestVerifyRequiresEveryListedNamespace: a process reading several
// namespaces answers with data from all of them, so the caller must be
// authorized in each; access to some of them is not enough.
func TestVerifyRequiresEveryListedNamespace(t *testing.T) {
	for _, tc := range []struct {
		allowed map[string]bool
		ok      bool
	}{
		{map[string]bool{"team-a": true, "team-b": true}, true},
		{map[string]bool{"team-a": true}, false},
		{map[string]bool{"team-b": true}, false},
	} {
		client := fake.NewClientset()
		fakeTokenReview(client, true, authenticationv1.UserInfo{Username: "alice"}, "")
		var checked []string
		client.PrependReactor("create", "subjectaccessreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
			ns := action.(ktesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview).Spec.ResourceAttributes.Namespace
			checked = append(checked, ns)
			return true, &authorizationv1.SubjectAccessReview{Status: authorizationv1.SubjectAccessReviewStatus{Allowed: tc.allowed[ns]}}, nil
		})
		v, err := New(client, "team-a,team-b")
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(context.Background(), "token")
		if (err == nil) != tc.ok {
			t.Fatalf("allowed=%v: err=%v, checked %v", tc.allowed, err, checked)
		}
		if tc.ok && strings.Join(checked, ",") != "team-a,team-b" {
			t.Fatalf("every namespace must be checked, got %v", checked)
		}
	}
}

// TestRandomTokensCannotFloodTheAPIServer: an unauthenticated client picks
// the token, so a stream of fresh tokens must stop reaching the API server
// once the review budget is spent, while an identity that already passed
// keeps working from memory.
func TestRandomTokensCannotFloodTheAPIServer(t *testing.T) {
	client := fake.NewClientset()
	reviews := 0
	client.PrependReactor("create", "tokenreviews", func(action ktesting.Action) (bool, runtime.Object, error) {
		reviews++
		token := action.(ktesting.CreateAction).GetObject().(*authenticationv1.TokenReview).Spec.Token
		ok := token == "good"
		return true, &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: ok, User: authenticationv1.UserInfo{Username: "alice"}}}, nil
	})
	fakeSubjectAccessReview(client, true, "alice")
	v, err := New(client, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if user, err := v.Verify(context.Background(), "good"); err != nil || user != "alice" {
		t.Fatalf("a valid identity was refused: %q %v", user, err)
	}
	for i := range 500 {
		_, _ = v.Verify(context.Background(), fmt.Sprintf("random-%d", i))
	}
	if reviews > reviewBurst+5 {
		t.Fatalf("500 random tokens caused %d TokenReviews; the budget is a burst of %d", reviews, reviewBurst)
	}
	if user, err := v.Verify(context.Background(), "good"); err != nil || user != "alice" {
		t.Fatalf("the remembered identity was refused while the budget was spent: %q %v", user, err)
	}
	if _, err := v.Verify(context.Background(), strings.Repeat("x", maxTokenBytes+1)); err == nil {
		t.Fatal("an oversized token was reviewed")
	}
}
