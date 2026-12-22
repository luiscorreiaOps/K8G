// Package prprovider defines the small contract for creating a reviewable
// pull request after a caller has pushed a branch to its Git host.
package prprovider

import "context"

type Request struct {
	Owner, Repository, Head, Base, Title, Body string
}

type PullRequest struct {
	Number int
	URL    string
}

// Provider creates a pull request only; branch creation/push and merge
// approval remain the caller's and Git host's separate responsibilities.
type Provider interface {
	CreatePullRequest(context.Context, Request) (PullRequest, error)
}

// Finder is an optional Provider capability: it looks up the open pull
// request for a head branch, so a caller can recover after an ambiguous
// CreatePullRequest failure. It does not resolve races between concurrent
// creators on the same branch.
type Finder interface {
	FindOpenPullRequest(ctx context.Context, owner, repository, head string) (PullRequest, bool, error)
}

// AmbiguousError wraps a CreatePullRequest failure where the host may have
// processed the request (timeout, reset connection, unreadable body), as
// opposed to a definite answer such as an error status. Callers with a
// Finder can check whether the pull request was created.
type AmbiguousError struct {
	Op  string
	Err error
}

func (e *AmbiguousError) Error() string { return e.Op + ": " + e.Err.Error() }
func (e *AmbiguousError) Unwrap() error { return e.Err }

// Ambiguous wraps err as an AmbiguousError, or returns nil if err is nil.
func Ambiguous(op string, err error) error {
	if err == nil {
		return nil
	}
	return &AmbiguousError{Op: op, Err: err}
}
