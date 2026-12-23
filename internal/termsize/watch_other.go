//go:build !unix

package termsize

import (
	"context"
	"os"
	"time"
)

// Watch sends on the returned channel when f's size changed, polling
// (there is no SIGWINCH), until ctx ends.
func Watch(ctx context.Context, f *os.File) <-chan struct{} {
	ch := make(chan struct{}, 1)
	go poll(ctx, f, ch, 250*time.Millisecond)
	return ch
}
