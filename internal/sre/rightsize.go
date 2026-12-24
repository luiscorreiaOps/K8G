package sre

import (
	"context"

	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
)

// Rightsize recommends CPU and memory requests, limits and autoscaling
// settings for the workloads of scope from their usage history, with the
// facts, coverage and confidence behind each value. It is read-only and
// pure apart from src: see internal/sre/rightsize for the method and
// rightsize.Run for the contract. A read-only AI tool can call it as is.
func Rightsize(ctx context.Context, src rightsize.Source, scope rightsize.Scope) (rightsize.Report, error) {
	return rightsize.Run(ctx, src, scope)
}
