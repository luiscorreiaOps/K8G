// Package httpserve runs an http.Server until its context ends and then
// drains it, returning only after in-flight requests have finished or the
// grace period has run out.
package httpserve

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// Run calls serve (for example server.Serve(listener)) and, when ctx ends,
// shuts server down with the given grace period. http.Server.Serve returns
// as soon as Shutdown starts, so Run waits for Shutdown itself before
// returning: a process that exits on Run's return never cuts off a request
// it already accepted. A clean shutdown returns nil.
func Run(ctx context.Context, server *http.Server, grace time.Duration, serve func() error) error {
	stop := make(chan struct{})
	drained := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
			defer cancel()
			drained <- server.Shutdown(shutdown)
		case <-stop:
			drained <- nil
		}
	}()
	err := serve()
	if errors.Is(err, http.ErrServerClosed) {
		return <-drained
	}
	close(stop)
	<-drained
	return err
}
