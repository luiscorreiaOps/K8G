// Package termsize reports terminal resizes: on Unix through SIGWINCH,
// elsewhere by polling the size.
package termsize

import (
	"context"
	"os"
	"time"

	"golang.org/x/term"
)

// Size returns f's size, or 0, 0.
func Size(f *os.File) (int, int) {
	w, h, err := term.GetSize(int(f.Fd()))
	if err != nil {
		return 0, 0
	}
	return w, h
}

// poll sends on ch when f's size changes, checking every interval.
func poll(ctx context.Context, f *os.File, ch chan<- struct{}, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	w, h := Size(f)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if nw, nh := Size(f); nw != w || nh != h {
				w, h = nw, nh
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}
}
