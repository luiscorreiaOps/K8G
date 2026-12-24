// Package httpserve runs an http.Server until its context ends and then
// drains it, returning only after in-flight requests have finished or the
// grace period has run out.
package httpserve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// ErrAddressInUse is wrapped by Listen when another process already
// listens on the address.
var ErrAddressInUse = errors.New("address already in use")

// Listen opens a TCP listener on address. Ports are never shared (no
// SO_REUSEPORT), so a second server asking for an address another process
// holds, for example a second 'k8g serve' started in another terminal,
// fails at once with ErrAddressInUse and a message naming the flag to
// change, rather than splitting the requests with the first.
func Listen(address string) (net.Listener, error) {
	ln, err := net.Listen("tcp", address)
	if errors.Is(err, syscall.EADDRINUSE) {
		return nil, fmt.Errorf("cannot listen on %s: %w by another process (another k8g server or another program); stop it or pass --listen with a free port", address, ErrAddressInUse)
	}
	return ln, err
}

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
