//go:build unix

package termsize

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Watch sends on the returned channel when f's size may have changed,
// until ctx ends. SIGWINCH is the signal; a slow poll covers terminals
// (and multiplexers) that miss it.
func Watch(ctx context.Context, f *os.File) <-chan struct{} {
	ch := make(chan struct{}, 1)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(sig)
		for {
			select {
			case <-ctx.Done():
				return
			case <-sig:
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()
	go poll(ctx, f, ch, time.Second)
	return ch
}
