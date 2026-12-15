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
