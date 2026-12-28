package extanalyzer

import (
	"context"
	"errors"
	"fmt"
	"net"
)

// untrustedError is a Unix socket K8G refuses to talk to: its file, its
// directory or the process serving it is not the one the operator
// declared.
type untrustedError struct{ err error }

func (u *untrustedError) Error() string { return u.err.Error() }
func (u *untrustedError) Unwrap() error { return u.err }

func untrusted(format string, args ...any) error {
	return &untrustedError{err: fmt.Errorf(format, args...)}
}

// unixPeer is the Unix socket of a gRPC analyzer and the UID its server
// must run as (nil: not declared).
type unixPeer struct {
	path string
	uid  *uint32
}

// dial connects to the socket after checkSocketFile and, where the
// platform reports peer credentials, refuses a server whose UID is not
// the declared one. gRPC uses it for every connection, so a socket
// replaced after the first call is checked again.
func (p unixPeer) dial(ctx context.Context) (net.Conn, error) {
	path, err := checkSocketFile(p.path, p.uid)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if p.uid != nil && peerCredentials {
		uid, err := peerUID(c)
		if err == nil && uid != *p.uid {
			err = untrusted("socket %s is served by UID %d, not the declared UID %d", p.path, uid, *p.uid)
		} else if err != nil {
			err = untrusted("cannot read the credentials of the process serving %s: %v", p.path, err)
		}
		if err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	return c, nil
}

// verify dials once before a call so that a refused socket fails the call
// at once, with reason untrusted-peer, instead of gRPC waiting for a
// connection until the deadline. Any other error (no socket yet, refused,
// not yet connectable) is left to gRPC, which waits for the sidecar.
func (p unixPeer) verify(ctx context.Context) error {
	c, err := p.dial(ctx)
	if err == nil {
		return c.Close()
	}
	if u := (*untrustedError)(nil); errors.As(err, &u) {
		return fail(reasonUntrustedPeer, err)
	}
	return nil
}
