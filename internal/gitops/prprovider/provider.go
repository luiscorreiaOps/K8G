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

// Finder is an optional capability a Provider may also implement: looking
// up an already-open pull/merge request for a branch, so a caller whose
// CreatePullRequest attempt failed ambiguously (see AmbiguousError) can
// recover the real result instead of assuming nothing was created. It
// only ever reports what the host currently has open for that exact head
// branch, and it does not resolve a race between two independent
// creators acting on the same branch at the same time -- that remains a
// separate, unsolved problem.
type Finder interface {
	FindOpenPullRequest(ctx context.Context, owner, repository, head string) (PullRequest, bool, error)
}

// AmbiguousError wraps a CreatePullRequest failure that does not tell the
// caller whether the Git host actually received and processed the
// request -- a transport failure (timeout, connection reset, a response
// body that could not be read) -- as opposed to a request the host
// definitely answered (a non-success status code, a malformed response).
// A caller holding a Finder can use this to check whether the pull/merge
// request was in fact created before reporting a hard failure.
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
