package prprovider

import (
	"context"
	"errors"
	"testing"
)

func TestAmbiguousNilIsNil(t *testing.T) {
	if err := Ambiguous("create", nil); err != nil {
		t.Fatalf("Ambiguous(nil) = %v, want nil", err)
	}
}

func TestAmbiguousWrapsAndUnwraps(t *testing.T) {
	base := context.DeadlineExceeded
	err := Ambiguous("create pull request", base)
	var amb *AmbiguousError
	if !errors.As(err, &amb) {
		t.Fatalf("errors.As did not find AmbiguousError in %T", err)
	}
	if amb.Op != "create pull request" {
		t.Fatalf("Op = %q", amb.Op)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("wrapped cause not reachable through errors.Is")
	}
	if got, want := err.Error(), "create pull request: context deadline exceeded"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestDefiniteErrorIsNotAmbiguous(t *testing.T) {
	var amb *AmbiguousError
	if errors.As(errors.New("422 unprocessable"), &amb) {
		t.Fatal("a plain error must not be classified as ambiguous")
	}
}
