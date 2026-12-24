package learnedplugin

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
)

// Listen opens address, which must be unix:///absolute/path.sock or a
// loopback host:port: the plugin serves only processes on the same host or
// in the same Pod. A socket is created 0660 (owner and group: in the Helm
// chart the scanner runs as another UID that shares the Pod's group), in a
// directory group and others cannot write, which is created 0750 when
// missing so that group can reach the socket; an existing path is replaced
// only when it is a socket this user owns.
func Listen(address string) (net.Listener, error) {
	if err := CheckAddress(address); err != nil {
		return nil, err
	}
	if path, ok := strings.CutPrefix(address, "unix://"); ok {
		return listenUnix(path)
	}
	return net.Listen("tcp", address)
}

// CheckAddress reports whether address has a form Listen accepts, before
// anything is opened.
func CheckAddress(address string) error {
	if path, ok := strings.CutPrefix(address, "unix://"); ok {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return errors.New("the unix socket path must be absolute and clean")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return errors.New("--listen must be unix:///path.sock or a loopback host:port")
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("--listen must be a loopback address (127.0.0.1, ::1, localhost) or a unix socket: the plugin is not served over the network")
	}
	return nil
}

func listenUnix(path string) (net.Listener, error) {
	// A missing socket directory is created writable by the owner only: a
	// Pod's emptyDir is world-writable, a directory of its own is not. The
	// group may traverse it to connect.
	if err := os.Mkdir(filepath.Dir(path), 0o750); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if err := learnedpack.CheckDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 || !ownedBySelf(st) {
			return nil, fmt.Errorf("%s exists and is not a socket of this user; refusing to replace it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	return listenRestricted(path)
}
