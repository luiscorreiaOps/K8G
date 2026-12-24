//go:build !unix

package learnedplugin

import (
	"errors"
	"net"
	"os"
)

func listenRestricted(string) (net.Listener, error) {
	return nil, errors.New("unix sockets are served only on Unix; use a loopback host:port")
}

func ownedBySelf(os.FileInfo) bool { return false }

func lockSocketPath(string) (func(), error) { return func() {}, nil }
